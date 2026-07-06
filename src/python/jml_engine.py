#!/usr/bin/env python3
"""
JML lifecycle engine (Python variant) - Bayline Logistics IAM lab.

Reads an HR feed CSV, diffs it against the directory (Entra ID via Microsoft
Graph + Okta via its REST API), and executes joiner / mover / leaver actions.

Safety model, in order:
  1. Dry-run is the DEFAULT. Nothing mutates until you pass --apply.
  2. --offline runs the identical logic against data/mock_directory_state.json,
     so the whole engine is testable with zero tenants and zero credentials.
  3. Online mode refuses to start if config.json still contains placeholders.
  4. Group changes are constrained to managed prefixes (SG-, APP-, BL-) from
     role-mapping.json. The engine cannot touch groups it doesn't own.

Every action - planned or applied - is written to a JSONL audit log with a
run ID, before/after values, and a result code. Leavers additionally get an
offboarding evidence report (markdown + JSON, self-hashed with SHA-256).

Usage:
  python3 src/python/jml_engine.py --feed data/hr_feed_day1.csv --offline            # dry-run
  python3 src/python/jml_engine.py --feed data/hr_feed_day1.csv --offline --apply    # mutate mock state
  python3 src/python/jml_engine.py --feed data/hr_feed_day1.csv --config config.json --apply   # real tenants

The PowerShell variant (src/powershell/) is the primary implementation; this
one exists because half the IAM teams I've talked to run Python for feed
processing and PowerShell for directory work, and I wanted both muscles.
"""

import argparse
import base64
import csv
import hashlib
import json
import os
import secrets
import string
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PLACEHOLDER_MARKERS = ("YOUR-", "YOURTENANT", "dev-00000000")


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# Audit logging - JSONL, one event per line, audit-trail quality.
# --------------------------------------------------------------------------
class AuditLog:
    def __init__(self, log_dir, run_id, dry_run):
        self.run_id = run_id
        self.dry_run = dry_run
        self.seq = 0
        self.events = []
        log_dir = Path(log_dir)
        log_dir.mkdir(parents=True, exist_ok=True)
        self.path = log_dir / f"jml-run-{run_id}.jsonl"
        self._fh = open(self.path, "a")

    def write(self, system, action, target, result, detail=None, error=None):
        self.seq += 1
        evt = {
            "ts": utcnow(),
            "run_id": self.run_id,
            "seq": self.seq,
            "mode": "dry-run" if self.dry_run else "apply",
            "system": system,          # entra | okta | engine
            "action": action,          # e.g. user.create, group.member.remove
            "target": target,          # UPN or object the action affects
            "result": result,          # planned | ok | skipped | error
            "detail": detail or {},
        }
        if error:
            evt["error"] = str(error)
        self._fh.write(json.dumps(evt) + "\n")
        self._fh.flush()
        self.events.append(evt)
        return evt

    def close(self):
        self._fh.close()


# --------------------------------------------------------------------------
# Role mapping resolution
# --------------------------------------------------------------------------
class RoleMapping:
    def __init__(self, path):
        with open(path) as f:
            self.m = json.load(f)
        scopes = self.m["managed_scopes"]
        self.entra_prefix = scopes["entra_group_prefix"]
        self.okta_prefixes = tuple(scopes["okta_group_prefixes"])

    def is_managed_entra(self, group):
        return group.startswith(self.entra_prefix)

    def is_managed_okta(self, group):
        return group.startswith(self.okta_prefixes)

    def target_access(self, department, job_title):
        entra, okta, lic = set(), set(), set()
        d = self.m["defaults"]
        entra.update(d["entra_groups"]); okta.update(d["okta_groups"]); lic.update(d["licenses"])
        dept = self.m["departments"].get(department)
        if dept:
            entra.update(dept["entra_groups"]); okta.update(dept["okta_groups"])
            lic.update(dept["licenses"])
        for ov in self.m["title_overlays"]:
            if ov.get("match", "").lower() in (job_title or "").lower():
                if ov.get("departments") and department not in ov["departments"]:
                    continue
                entra.update(ov["entra_groups"]); okta.update(ov["okta_groups"])
                lic.update(ov["licenses"])
        return sorted(entra), sorted(okta), sorted(lic)


# --------------------------------------------------------------------------
# Mock directory clients (offline mode)
# --------------------------------------------------------------------------
class MockEntra:
    def __init__(self, state, apply_changes):
        self.s = state["entra"]
        self.apply = apply_changes

    def get_user(self, upn):
        return self.s["users"].get(upn)

    def create_user(self, attrs):
        if self.apply:
            upn = attrs["userPrincipalName"]
            self.s["users"][upn] = {
                "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, upn)), "accountEnabled": True,
                "licenses": [], "sessionsRevokedAt": None, "managerUpn": None, **attrs,
            }
        return {"id": str(uuid.uuid5(uuid.NAMESPACE_DNS, attrs["userPrincipalName"]))}

    def update_user(self, upn, patch):
        if self.apply:
            self.s["users"][upn].update(patch)

    def disable_user(self, upn):
        if self.apply:
            self.s["users"][upn]["accountEnabled"] = False

    def revoke_sessions(self, upn):
        if self.apply:
            self.s["users"][upn]["sessionsRevokedAt"] = utcnow()

    def set_manager(self, upn, manager_upn):
        if self.apply:
            self.s["users"][upn]["managerUpn"] = manager_upn

    def get_user_groups(self, upn):
        return sorted(g for g, spec in self.s["groups"].items() if upn in spec["members"])

    def group_exists(self, group):
        return group in self.s["groups"]

    def add_to_group(self, upn, group):
        if self.apply and upn not in self.s["groups"][group]["members"]:
            self.s["groups"][group]["members"].append(upn)

    def remove_from_group(self, upn, group):
        if self.apply and upn in self.s["groups"][group]["members"]:
            self.s["groups"][group]["members"].remove(upn)

    def get_licenses(self, upn):
        return list(self.s["users"][upn].get("licenses", []))

    def assign_license(self, upn, sku):
        if self.apply and sku not in self.s["users"][upn]["licenses"]:
            self.s["users"][upn]["licenses"].append(sku)

    def remove_all_licenses(self, upn):
        if self.apply:
            self.s["users"][upn]["licenses"] = []


class MockOkta:
    def __init__(self, state, apply_changes):
        self.s = state["okta"]
        self.apply = apply_changes

    def get_user(self, login):
        return self.s["users"].get(login)

    def create_user(self, profile):
        if self.apply:
            self.s["users"][profile["login"]] = {
                "id": "00u" + uuid.uuid5(uuid.NAMESPACE_DNS, "okta-" + profile["login"]).hex[:17],
                "status": "ACTIVE", "profile": profile,
            }
        return {"id": "00u-mock"}

    def update_profile(self, login, patch):
        if self.apply:
            self.s["users"][login]["profile"].update(patch)

    def deactivate_user(self, login):
        if self.apply:
            self.s["users"][login]["status"] = "DEPROVISIONED"

    def clear_sessions(self, login):
        if self.apply:
            self.s["users"][login]["sessionsClearedAt"] = utcnow()

    def get_user_groups(self, login):
        return sorted(g for g, spec in self.s["groups"].items() if login in spec["members"])

    def group_exists(self, group):
        return group in self.s["groups"]

    def add_to_group(self, login, group):
        if self.apply and login not in self.s["groups"][group]["members"]:
            self.s["groups"][group]["members"].append(login)

    def remove_from_group(self, login, group):
        if self.apply and login in self.s["groups"][group]["members"]:
            self.s["groups"][group]["members"].remove(login)


# --------------------------------------------------------------------------
# Live clients. Imports are lazy so offline mode needs zero third-party deps.
# --------------------------------------------------------------------------
def build_client_assertion(tenant_id, client_id, pfx_path, pfx_password):
    """
    Builds the signed JWT for OAuth 2.0 client-credentials with certificate
    auth (RFC 7523 private_key_jwt). Walkthrough in docs/CERT-AUTH-DEEP-DIVE.md.
    """
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    with open(pfx_path, "rb") as f:
        key, cert, _ = pkcs12.load_key_and_certificates(
            f.read(), pfx_password.encode() if pfx_password else None)

    def b64url(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    # x5t = base64url SHA-1 thumbprint of the DER cert. Graph matches the
    # assertion to the uploaded cert with this - wrong thumbprint encoding is
    # the #1 reason hand-rolled assertions fail.
    from cryptography.hazmat.primitives.serialization import Encoding
    thumbprint = hashlib.sha1(cert.public_bytes(Encoding.DER)).digest()
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT", "x5t": b64url(thumbprint)}
    claims = {
        "aud": f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
        "iss": client_id,
        "sub": client_id,
        "jti": str(uuid.uuid4()),
        "nbf": now - 60,
        "exp": now + 600,
    }
    signing_input = b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(claims).encode())
    signature = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signing_input + "." + b64url(signature)


class LiveEntra:
    def __init__(self, cfg, apply_changes):
        import requests  # lazy: offline mode never needs it
        self.requests = requests
        self.apply = apply_changes
        self.cfg = cfg
        self.base = cfg["graph_base_url"]
        self.token = self._get_token()
        self._uid_cache = {}

    def _get_token(self):
        cfg = self.cfg
        pfx_pw = os.environ.get(cfg["auth"]["pfx_password_env_var"], "")
        assertion = build_client_assertion(cfg["tenant_id"], cfg["client_id"],
                                           cfg["auth"]["pfx_path"], pfx_pw)
        resp = self.requests.post(
            cfg["token_endpoint"].replace("{tenant_id}", cfg["tenant_id"]),
            data={
                "client_id": cfg["client_id"],
                "scope": "https://graph.microsoft.com/.default",
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion,
                "grant_type": "client_credentials",
            }, timeout=30)
        resp.raise_for_status()
        return resp.json()["access_token"]

    def _call(self, method, path, payload=None, ok_codes=(200, 201, 204)):
        for attempt in range(5):
            r = self.requests.request(
                method, f"{self.base}{path}",
                headers={"Authorization": f"Bearer {self.token}",
                         "Content-Type": "application/json"},
                json=payload, timeout=30)
            if r.status_code == 429:  # Graph throttling - honor Retry-After
                time.sleep(int(r.headers.get("Retry-After", 2 ** attempt)))
                continue
            if r.status_code == 404:
                return None
            if r.status_code not in ok_codes:
                raise RuntimeError(f"Graph {method} {path} -> {r.status_code}: {r.text[:300]}")
            return r.json() if r.text else {}
        raise RuntimeError(f"Graph {method} {path}: throttled after 5 retries")

    def _uid(self, upn):
        if upn not in self._uid_cache:
            u = self.get_user(upn)
            self._uid_cache[upn] = u["id"] if u else None
        return self._uid_cache[upn]

    def get_user(self, upn):
        return self._call("GET", f"/users/{upn}?$select=id,displayName,userPrincipalName,"
                                 "employeeId,department,jobTitle,accountEnabled,usageLocation")

    def create_user(self, attrs):
        pw = "".join(secrets.choice(string.ascii_letters + string.digits + "!#%*") for _ in range(24))
        body = {
            "accountEnabled": True,
            "displayName": attrs["displayName"],
            "mailNickname": attrs["userPrincipalName"].split("@")[0],
            "userPrincipalName": attrs["userPrincipalName"],
            "employeeId": attrs.get("employeeId"),
            "department": attrs.get("department"),
            "jobTitle": attrs.get("jobTitle"),
            "usageLocation": attrs.get("usageLocation", "US"),
            "passwordProfile": {"forceChangePasswordNextSignIn": True, "password": pw},
        }
        if not self.apply:
            return {"id": "dry-run"}
        return self._call("POST", "/users", body)

    def update_user(self, upn, patch):
        if self.apply:
            self._call("PATCH", f"/users/{self._uid(upn)}", patch)

    def disable_user(self, upn):
        self.update_user(upn, {"accountEnabled": False})

    def revoke_sessions(self, upn):
        if self.apply:
            self._call("POST", f"/users/{self._uid(upn)}/revokeSignInSessions", {})

    def set_manager(self, upn, manager_upn):
        if self.apply:
            mid = self._uid(manager_upn)
            if mid:
                self._call("PUT", f"/users/{self._uid(upn)}/manager/$ref",
                           {"@odata.id": f"{self.base}/users/{mid}"})

    def _group_id(self, name):
        r = self._call("GET", f"/groups?$filter=displayName eq '{name}'&$select=id")
        vals = (r or {}).get("value", [])
        return vals[0]["id"] if vals else None

    def group_exists(self, group):
        return self._group_id(group) is not None

    def get_user_groups(self, upn):
        r = self._call("GET", f"/users/{self._uid(upn)}/memberOf?$select=displayName")
        return sorted(g["displayName"] for g in (r or {}).get("value", [])
                      if g.get("displayName"))

    def add_to_group(self, upn, group):
        if self.apply:
            self._call("POST", f"/groups/{self._group_id(group)}/members/$ref",
                       {"@odata.id": f"{self.base}/directoryObjects/{self._uid(upn)}"})

    def remove_from_group(self, upn, group):
        if self.apply:
            self._call("DELETE", f"/groups/{self._group_id(group)}/members/{self._uid(upn)}/$ref")

    def get_licenses(self, upn):
        r = self._call("GET", f"/users/{self._uid(upn)}/licenseDetails")
        return [d["skuPartNumber"] for d in (r or {}).get("value", [])]

    def _sku_id(self, sku_part):
        r = self._call("GET", "/subscribedSkus")
        for s in (r or {}).get("value", []):
            if s["skuPartNumber"] == sku_part:
                return s["skuId"]
        return None

    def assign_license(self, upn, sku_part):
        if not self.apply:
            return
        sku_id = self._sku_id(sku_part)
        if not sku_id:
            raise RuntimeError(f"SKU {sku_part} not in tenant (free tenants usually lack it - "
                               "this is handled as a soft failure upstream)")
        self._call("POST", f"/users/{self._uid(upn)}/assignLicense",
                   {"addLicenses": [{"skuId": sku_id}], "removeLicenses": []})

    def remove_all_licenses(self, upn):
        if not self.apply:
            return
        current = self._call("GET", f"/users/{self._uid(upn)}/licenseDetails")
        ids = [d["skuId"] for d in (current or {}).get("value", [])]
        if ids:
            self._call("POST", f"/users/{self._uid(upn)}/assignLicense",
                       {"addLicenses": [], "removeLicenses": ids})


class LiveOkta:
    def __init__(self, cfg, apply_changes):
        import requests
        self.requests = requests
        self.apply = apply_changes
        self.base = cfg["org_url"].rstrip("/") + "/api/v1"
        token = os.environ.get(cfg["api_token_env_var"], "")
        if not token:
            raise RuntimeError(f"Set {cfg['api_token_env_var']} in the environment "
                               "(never in config files)")
        self.headers = {"Authorization": f"SSWS {token}", "Accept": "application/json",
                        "Content-Type": "application/json"}
        self._gid_cache = {}

    def _call(self, method, path, payload=None):
        for attempt in range(5):
            r = self.requests.request(method, f"{self.base}{path}", headers=self.headers,
                                      json=payload, timeout=30)
            if r.status_code == 429:
                reset = int(r.headers.get("x-rate-limit-reset", time.time() + 2 ** attempt))
                time.sleep(max(1, reset - int(time.time())))
                continue
            if r.status_code == 404:
                return None
            if r.status_code >= 400:
                raise RuntimeError(f"Okta {method} {path} -> {r.status_code}: {r.text[:300]}")
            return r.json() if r.text else {}
        raise RuntimeError(f"Okta {method} {path}: rate-limited after 5 retries")

    def get_user(self, login):
        return self._call("GET", f"/users/{login}")

    def create_user(self, profile):
        if not self.apply:
            return {"id": "dry-run"}
        return self._call("POST", "/users?activate=true", {"profile": profile})

    def update_profile(self, login, patch):
        if self.apply:
            self._call("POST", f"/users/{login}", {"profile": patch})

    def deactivate_user(self, login):
        if self.apply:
            self._call("POST", f"/users/{login}/lifecycle/deactivate?sendEmail=false")

    def clear_sessions(self, login):
        if self.apply:
            u = self.get_user(login)
            if u:
                self._call("DELETE", f"/users/{u['id']}/sessions")

    def _group_id(self, name):
        if name not in self._gid_cache:
            r = self._call("GET", f"/groups?q={name}&limit=10") or []
            self._gid_cache[name] = next((g["id"] for g in r
                                          if g["profile"]["name"] == name), None)
        return self._gid_cache[name]

    def group_exists(self, group):
        return self._group_id(group) is not None

    def get_user_groups(self, login):
        u = self.get_user(login)
        if not u:
            return []
        r = self._call("GET", f"/users/{u['id']}/groups") or []
        return sorted(g["profile"]["name"] for g in r if g["type"] == "OKTA_GROUP")

    def add_to_group(self, login, group):
        if self.apply:
            u = self.get_user(login)
            self._call("PUT", f"/groups/{self._group_id(group)}/users/{u['id']}")

    def remove_from_group(self, login, group):
        if self.apply:
            u = self.get_user(login)
            self._call("DELETE", f"/groups/{self._group_id(group)}/users/{u['id']}")


# --------------------------------------------------------------------------
# The engine
# --------------------------------------------------------------------------
class JmlEngine:
    def __init__(self, args):
        self.args = args
        self.run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
        with open(args.config) as f:
            self.cfg = json.load(f)
        eng = self.cfg["engine"]
        self.mapping = RoleMapping(REPO_ROOT / eng["role_mapping_path"].lstrip("./")
                                   if not Path(eng["role_mapping_path"]).is_absolute()
                                   else eng["role_mapping_path"])
        self.log = AuditLog(REPO_ROOT / "logs", self.run_id, dry_run=not args.apply)
        self.out_dir = REPO_ROOT / "out" / self.run_id
        self.counts = {"joiner": 0, "mover": 0, "leaver": 0, "noop": 0, "errors": 0}

        if args.offline:
            self.state_path = REPO_ROOT / eng["mock_state_path"].lstrip("./")
            with open(self.state_path) as f:
                self.state = json.load(f)
            self.entra = MockEntra(self.state, args.apply)
            self.okta = MockOkta(self.state, args.apply)
            self.log.write("engine", "session.start", "offline",
                           "ok", {"state": str(self.state_path.name), "apply": args.apply})
        else:
            blob = json.dumps(self.cfg)
            if any(m in blob for m in PLACEHOLDER_MARKERS):
                sys.exit("Refusing online mode: config.json still contains placeholder values. "
                         "Fill in your lab tenant per docs/EXECUTION-GUIDE.md, or use --offline.")
            self.entra = LiveEntra(self.cfg["entra"], args.apply)
            self.okta = LiveOkta(self.cfg["okta"], args.apply)
            self.log.write("engine", "session.start", "online", "ok", {"apply": args.apply})

    # -- helpers ------------------------------------------------------------
    def act(self, system, action, target, fn, detail=None):
        """Runs (or plans) a mutating action with uniform logging + error capture."""
        if not self.args.apply:
            return self.log.write(system, action, target, "planned", detail)
        try:
            fn()
            return self.log.write(system, action, target, "ok", detail)
        except Exception as e:  # noqa: BLE001 - audit log must capture everything
            self.counts["errors"] += 1
            return self.log.write(system, action, target, "error", detail, error=e)

    def load_feed(self):
        with open(self.args.feed) as f:
            rows = list(csv.DictReader(f))
        required = {"employee_id", "user_principal_name", "department", "job_title",
                    "employment_status", "display_name", "manager_id"}
        missing = required - set(rows[0].keys())
        if missing:
            sys.exit(f"Feed is missing required columns: {sorted(missing)}")
        self.log.write("engine", "feed.load", Path(self.args.feed).name, "ok",
                       {"rows": len(rows)})
        return rows

    def classify(self, feed):
        """Feed vs directory -> joiner/mover/leaver/noop. Entra is the anchor
        directory: if a user exists there, they exist. Okta converges to match."""
        actions = []
        by_emp = {r["employee_id"]: r for r in feed}
        for r in feed:
            upn = r["user_principal_name"]
            existing = self.entra.get_user(upn)
            if r["employment_status"].lower() == "terminated":
                if existing and existing.get("accountEnabled", True):
                    actions.append(("leaver", r, existing))
                else:
                    self.counts["noop"] += 1
            elif existing is None:
                actions.append(("joiner", r, None))
            elif (existing.get("department") != r["department"]
                  or existing.get("jobTitle") != r["job_title"]):
                actions.append(("mover", r, existing))
            else:
                self.counts["noop"] += 1
        # deliberate ordering: leavers first (kill access before adding any),
        # then movers, then joiners
        order = {"leaver": 0, "mover": 1, "joiner": 2}
        actions.sort(key=lambda a: order[a[0]])
        self.log.write("engine", "classify", "feed", "ok",
                       {"leavers": sum(1 for a in actions if a[0] == "leaver"),
                        "movers": sum(1 for a in actions if a[0] == "mover"),
                        "joiners": sum(1 for a in actions if a[0] == "joiner"),
                        "noop": self.counts["noop"]})
        return actions, by_emp

    def resolve_manager_upn(self, row, by_emp):
        mgr = by_emp.get(row.get("manager_id", ""))
        return mgr["user_principal_name"] if mgr else None

    def write_notification(self, kind, row, body_lines):
        ndir = self.out_dir / "notifications"
        ndir.mkdir(parents=True, exist_ok=True)
        p = ndir / f"{kind}-{row['user_principal_name'].split('@')[0]}.md"
        p.write_text("\n".join(body_lines) + "\n")
        self.log.write("engine", f"notify.{kind}", row["user_principal_name"],
                       "planned" if not self.args.apply else "ok", {"file": str(p.name)})

    # -- joiner ---------------------------------------------------------------
    def do_joiner(self, row, by_emp):
        upn = row["user_principal_name"]
        entra_g, okta_g, lic = self.mapping.target_access(row["department"], row["job_title"])
        mgr_upn = self.resolve_manager_upn(row, by_emp)

        self.act("entra", "user.create", upn, lambda: self.entra.create_user({
            "displayName": row["display_name"], "userPrincipalName": upn,
            "employeeId": row["employee_id"], "department": row["department"],
            "jobTitle": row["job_title"], "usageLocation": "US"}),
            {"department": row["department"], "jobTitle": row["job_title"]})
        if mgr_upn:
            self.act("entra", "user.manager.set", upn,
                     lambda: self.entra.set_manager(upn, mgr_upn), {"manager": mgr_upn})
        for g in entra_g:
            if not self.entra.group_exists(g):
                self.counts["errors"] += 1
                self.log.write("entra", "group.member.add", upn, "error", {"group": g},
                               error=f"group '{g}' not found - role mapping references a "
                                     "group that doesn't exist; fix the mapping or create the group")
                continue
            self.act("entra", "group.member.add", upn,
                     lambda g=g: self.entra.add_to_group(upn, g), {"group": g})
        for sku in lic:
            self.act("entra", "license.assign", upn,
                     lambda sku=sku: self.entra.assign_license(upn, sku), {"sku": sku})

        self.act("okta", "user.create", upn, lambda: self.okta.create_user({
            "login": upn, "email": upn, "firstName": row["first_name"],
            "lastName": row["last_name"], "department": row["department"],
            "title": row["job_title"], "employeeNumber": row["employee_id"]}))
        for g in okta_g:
            if not self.okta.group_exists(g):
                self.counts["errors"] += 1
                self.log.write("okta", "group.member.add", upn, "error", {"group": g},
                               error=f"group '{g}' not found in Okta")
                continue
            self.act("okta", "group.member.add", upn,
                     lambda g=g: self.okta.add_to_group(upn, g), {"group": g})

        self.write_notification("joiner", row, [
            f"# New starter provisioned: {row['display_name']}",
            "",
            f"- **Role:** {row['job_title']}, {row['department']}",
            f"- **Manager:** {mgr_upn or 'unassigned - HR feed had no manager'}",
            f"- **Sign-in:** {upn} (temporary password delivered via the separate "
            "first-day channel, never email)",
            f"- **Access granted (Entra):** {', '.join(entra_g)}",
            f"- **Access granted (Okta):** {', '.join(okta_g)}",
            f"- **Licenses:** {', '.join(lic) or 'none'}",
            "",
            "Anything beyond birthright access goes through the access request process.",
        ])
        self.counts["joiner"] += 1

    # -- mover ----------------------------------------------------------------
    def do_mover(self, row, existing, by_emp):
        upn = row["user_principal_name"]
        old_dept, old_title = existing.get("department"), existing.get("jobTitle")
        target_entra, target_okta, lic = self.mapping.target_access(row["department"], row["job_title"])

        cur_entra = [g for g in self.entra.get_user_groups(upn) if self.mapping.is_managed_entra(g)]
        cur_okta = [g for g in self.okta.get_user_groups(upn) if self.mapping.is_managed_okta(g)]
        add_e = sorted(set(target_entra) - set(cur_entra))
        rem_e = sorted(set(cur_entra) - set(target_entra))
        add_o = sorted(set(target_okta) - set(cur_okta))
        rem_o = sorted(set(cur_okta) - set(target_okta))

        self.act("entra", "user.update", upn, lambda: self.entra.update_user(
            upn, {"department": row["department"], "jobTitle": row["job_title"]}),
            {"before": {"department": old_dept, "jobTitle": old_title},
             "after": {"department": row["department"], "jobTitle": row["job_title"]}})
        mgr_upn = self.resolve_manager_upn(row, by_emp)
        if mgr_upn:
            self.act("entra", "user.manager.set", upn,
                     lambda: self.entra.set_manager(upn, mgr_upn), {"manager": mgr_upn})
        for g in rem_e:
            self.act("entra", "group.member.remove", upn,
                     lambda g=g: self.entra.remove_from_group(upn, g),
                     {"group": g, "reason": "stale after move"})
        for g in add_e:
            self.act("entra", "group.member.add", upn,
                     lambda g=g: self.entra.add_to_group(upn, g), {"group": g})
        self.act("okta", "user.profile.update", upn, lambda: self.okta.update_profile(
            upn, {"department": row["department"], "title": row["job_title"]}))
        for g in rem_o:
            self.act("okta", "group.member.remove", upn,
                     lambda g=g: self.okta.remove_from_group(upn, g),
                     {"group": g, "reason": "stale after move"})
        for g in add_o:
            self.act("okta", "group.member.add", upn,
                     lambda g=g: self.okta.add_to_group(upn, g), {"group": g})

        self.log.write("engine", "mover.delta", upn, "ok", {
            "from": f"{old_title}, {old_dept}", "to": f"{row['job_title']}, {row['department']}",
            "entra_added": add_e, "entra_removed": rem_e,
            "okta_added": add_o, "okta_removed": rem_o})
        self.write_notification("mover", row, [
            f"# Access recalculated after role change: {row['display_name']}",
            "",
            f"- **From:** {old_title}, {old_dept}",
            f"- **To:** {row['job_title']}, {row['department']}",
            f"- **Added:** {', '.join(add_e + add_o) or 'nothing'}",
            f"- **Removed (stale access):** {', '.join(rem_e + rem_o) or 'nothing'}",
            "",
            "Removals are the point. A mover process that only adds access is how "
            "ten-year employees end up with five departments' worth of entitlements.",
        ])
        self.counts["mover"] += 1

    # -- leaver ---------------------------------------------------------------
    def do_leaver(self, row, existing, by_emp):
        upn = row["user_principal_name"]
        before = {
            "entra_enabled": existing.get("accountEnabled"),
            "entra_groups": self.entra.get_user_groups(upn),
            "okta_status": (self.okta.get_user(upn) or {}).get("status"),
            "okta_groups": self.okta.get_user_groups(upn),
            "licenses": self.entra.get_licenses(upn) if hasattr(self.entra, "get_licenses") else [],
        }
        steps = [
            ("entra", "user.disable", lambda: self.entra.disable_user(upn), {}),
            ("entra", "sessions.revoke", lambda: self.entra.revoke_sessions(upn),
             {"why": "kills refresh tokens; access tokens die at natural expiry (~1h)"}),
            ("okta", "sessions.clear", lambda: self.okta.clear_sessions(upn), {}),
            ("okta", "user.deactivate", lambda: self.okta.deactivate_user(upn), {}),
        ]
        for system, action, fn, detail in steps:
            self.act(system, action, upn, fn, detail)
        for g in [g for g in before["entra_groups"] if self.mapping.is_managed_entra(g)]:
            self.act("entra", "group.member.remove", upn,
                     lambda g=g: self.entra.remove_from_group(upn, g),
                     {"group": g, "reason": "offboarding"})
        for g in [g for g in before["okta_groups"] if self.mapping.is_managed_okta(g)]:
            self.act("okta", "group.member.remove", upn,
                     lambda g=g: self.okta.remove_from_group(upn, g),
                     {"group": g, "reason": "offboarding"})
        self.act("entra", "licenses.remove_all", upn,
                 lambda: self.entra.remove_all_licenses(upn),
                 {"note": "license reclaim - also the cost-savings line item"})
        self.act("entra", "user.archive_flag", upn,
                 lambda: self.entra.update_user(upn, {"employeeType": "ARCHIVED-PENDING-DELETION"}),
                 {"retention": "30 days disabled, then deletion per policy"})

        mgr_upn = self.resolve_manager_upn(row, by_emp)
        self.write_notification("leaver", row, [
            f"# Offboarding executed: {row['display_name']}",
            "",
            f"- **Separation date:** {row.get('termination_date', 'per feed')}",
            f"- **Manager:** {mgr_upn or 'n/a'}",
            "- **Mailbox:** convert to shared + set auto-reply within 24h "
            "(requires Exchange admin action; tracked as follow-up)",
            "- **Access:** all managed groups removed, sessions revoked, "
            "account disabled in Entra and deactivated in Okta.",
        ])

        # evidence report - the artifact an auditor actually wants
        after = {
            "entra_enabled": (self.entra.get_user(upn) or {}).get("accountEnabled"),
            "entra_groups_managed": [g for g in self.entra.get_user_groups(upn)
                                     if self.mapping.is_managed_entra(g)],
            "okta_status": (self.okta.get_user(upn) or {}).get("status"),
        }
        edir = self.out_dir / "evidence"
        edir.mkdir(parents=True, exist_ok=True)
        actions = [e for e in self.log.events if e["target"] == upn]
        report = {
            "report_type": "offboarding-evidence",
            "run_id": self.run_id,
            "mode": "dry-run" if not self.args.apply else "apply",
            "subject": {"upn": upn, "display_name": row["display_name"],
                        "employee_id": row["employee_id"],
                        "department": row["department"], "job_title": row["job_title"],
                        "termination_date": row.get("termination_date", "")},
            "generated": utcnow(),
            "before_state": before,
            "actions": actions,
            "after_state": after,
        }
        blob = json.dumps(report, indent=2, sort_keys=True)
        digest = hashlib.sha256(blob.encode()).hexdigest()
        stem = f"offboarding-{upn.split('@')[0]}-{self.run_id}"
        (edir / f"{stem}.json").write_text(blob)
        md = [
            f"# Offboarding evidence: {row['display_name']} ({upn})",
            "",
            f"Run `{self.run_id}` | mode: **{'DRY-RUN' if not self.args.apply else 'APPLY'}** | "
            f"generated {report['generated']}",
            "",
            "## Before",
            f"- Entra enabled: `{before['entra_enabled']}` | Okta status: `{before['okta_status']}`",
            f"- Groups: {len(before['entra_groups'])} Entra, {len(before['okta_groups'])} Okta | "
            f"Licenses: {', '.join(before['licenses']) or 'none'}",
            "",
            "## Actions executed",
        ]
        for a in actions:
            d = f" ({a['detail'].get('group')})" if a["detail"].get("group") else ""
            md.append(f"- [{a['result']}] `{a['system']}` {a['action']}{d}")
        md += ["", "## After",
               f"- Entra enabled: `{after['entra_enabled']}` | Okta status: `{after['okta_status']}` | "
               f"managed groups remaining: {len(after['entra_groups_managed'])}",
               "",
               f"Integrity: SHA-256 of the JSON evidence file: `{digest}`",
               "",
               "_The hash lets an auditor confirm this report wasn't edited after generation. "
               "Recompute with `sha256sum` over the .json file._"]
        (edir / f"{stem}.md").write_text("\n".join(md) + "\n")
        self.log.write("engine", "evidence.report", upn, "ok",
                       {"file": f"{stem}.json", "sha256": digest})
        self.counts["leaver"] += 1

    # -- run ------------------------------------------------------------------
    def run(self):
        feed = self.load_feed()
        actions, by_emp = self.classify(feed)
        if self.args.mode != "auto":
            actions = [a for a in actions if a[0] == self.args.mode]
        for kind, row, existing in actions:
            try:
                if kind == "joiner":
                    self.do_joiner(row, by_emp)
                elif kind == "mover":
                    self.do_mover(row, existing, by_emp)
                elif kind == "leaver":
                    self.do_leaver(row, existing, by_emp)
            except Exception as e:  # noqa: BLE001
                self.counts["errors"] += 1
                self.log.write("engine", f"{kind}.failed", row["user_principal_name"],
                               "error", error=e)
        if self.args.offline and self.args.apply:
            with open(self.state_path, "w") as f:
                json.dump(self.state, f, indent=1)
            self.log.write("engine", "state.persist", str(self.state_path.name), "ok")
        self.log.write("engine", "session.end", "summary", "ok", dict(self.counts))
        self.log.close()

        mode = "DRY-RUN (no changes made)" if not self.args.apply else "APPLY"
        print(f"\n=== JML run {self.run_id} [{mode}] ===")
        print(f"  joiners: {self.counts['joiner']}  movers: {self.counts['mover']}  "
              f"leavers: {self.counts['leaver']}  no-op: {self.counts['noop']}  "
              f"errors: {self.counts['errors']}")
        print(f"  audit log: logs/{self.log.path.name}")
        if (self.out_dir / "notifications").exists():
            print(f"  notifications: out/{self.run_id}/notifications/")
        if (self.out_dir / "evidence").exists():
            print(f"  evidence: out/{self.run_id}/evidence/")
        return 1 if self.counts["errors"] else 0


def main():
    p = argparse.ArgumentParser(description="JML lifecycle engine (dry-run by default)")
    p.add_argument("--feed", required=True, help="HR feed CSV path")
    p.add_argument("--mode", choices=["auto", "joiner", "mover", "leaver"], default="auto")
    p.add_argument("--config", default=str(REPO_ROOT / "config.example.json"),
                   help="config file (default: config.example.json, fine for --offline)")
    p.add_argument("--offline", action="store_true",
                   help="run against data/mock_directory_state.json instead of live tenants")
    p.add_argument("--apply", action="store_true",
                   help="actually make changes (default is dry-run)")
    args = p.parse_args()
    sys.exit(JmlEngine(args).run())


if __name__ == "__main__":
    main()
