#!/usr/bin/env python3
"""
Builds data/mock_directory_state.json from the day-0 HR feed and role-mapping.json.

The mock state is a faithful miniature of what the engine would find in a real
Entra tenant + Okta org that had been provisioned according to the role mapping:
every active day-0 user exists in both directories, holding exactly their
birthright groups. That gives offline mode real work to do when you throw the
day-1 feed at it - movers hold their OLD department's groups, leavers are
enabled, joiners don't exist yet.

User object IDs are deterministic (uuid5 of the UPN) so logs are comparable
across runs.

Run: python3 tools/build_mock_state.py
"""

import csv
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_mapping():
    with open(ROOT / "role-mapping.json") as f:
        return json.load(f)


def compute_target_access(user, mapping):
    """Union of defaults + department base + title overlays. Mirrors engine logic."""
    entra, okta, lic = set(), set(), set()
    d = mapping["defaults"]
    entra.update(d["entra_groups"]); okta.update(d["okta_groups"]); lic.update(d["licenses"])
    dept = mapping["departments"].get(user["department"])
    if dept:
        entra.update(dept["entra_groups"]); okta.update(dept["okta_groups"]); lic.update(dept["licenses"])
    for ov in mapping["title_overlays"]:
        if ov.get("match", "").lower() in user["job_title"].lower():
            if ov.get("departments") and user["department"] not in ov["departments"]:
                continue
            entra.update(ov["entra_groups"]); okta.update(ov["okta_groups"]); lic.update(ov["licenses"])
    return sorted(entra), sorted(okta), sorted(lic)


def main():
    mapping = load_mapping()
    with open(ROOT / "data" / "hr_feed_day0.csv") as f:
        users = [u for u in csv.DictReader(f) if u["employment_status"] == "Active"]

    state = {
        "_comment": "Synthetic directory state for offline mode. Regenerate with tools/build_mock_state.py.",
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "entra": {"users": {}, "groups": {}},
        "okta": {"users": {}, "groups": {}},
    }

    # seed every group named anywhere in the mapping, even if empty
    all_entra_groups, all_okta_groups = set(), set()
    all_entra_groups.update(mapping["defaults"]["entra_groups"])
    all_okta_groups.update(mapping["defaults"]["okta_groups"])
    for dspec in mapping["departments"].values():
        all_entra_groups.update(dspec["entra_groups"]); all_okta_groups.update(dspec["okta_groups"])
    for ov in mapping["title_overlays"]:
        all_entra_groups.update(ov["entra_groups"]); all_okta_groups.update(ov["okta_groups"])
    for g in sorted(all_entra_groups):
        state["entra"]["groups"][g] = {"id": str(uuid.uuid5(uuid.NAMESPACE_DNS, "entra-group-" + g)),
                                       "members": []}
    for g in sorted(all_okta_groups):
        state["okta"]["groups"][g] = {"id": str(uuid.uuid5(uuid.NAMESPACE_DNS, "okta-group-" + g)),
                                      "members": []}

    id_by_emp = {u["employee_id"]: u for u in users}
    for u in users:
        upn = u["user_principal_name"]
        entra_g, okta_g, lic = compute_target_access(u, mapping)
        mgr = id_by_emp.get(u["manager_id"])
        state["entra"]["users"][upn] = {
            "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, upn)),
            "displayName": u["display_name"],
            "userPrincipalName": upn,
            "employeeId": u["employee_id"],
            "department": u["department"],
            "jobTitle": u["job_title"],
            "accountEnabled": True,
            "usageLocation": "US",
            "managerUpn": mgr["user_principal_name"] if mgr else None,
            "licenses": lic,
            "sessionsRevokedAt": None,
        }
        for g in entra_g:
            state["entra"]["groups"][g]["members"].append(upn)
        state["okta"]["users"][upn] = {
            "id": "00u" + uuid.uuid5(uuid.NAMESPACE_DNS, "okta-" + upn).hex[:17],
            "status": "ACTIVE",
            "profile": {"login": upn, "email": upn, "firstName": u["first_name"],
                        "lastName": u["last_name"], "department": u["department"],
                        "title": u["job_title"], "employeeNumber": u["employee_id"]},
        }
        for g in okta_g:
            state["okta"]["groups"][g]["members"].append(upn)

    out = ROOT / "data" / "mock_directory_state.json"
    with open(out, "w") as f:
        json.dump(state, f, indent=1)
    print(f"mock state: {len(state['entra']['users'])} entra users, "
          f"{len(state['entra']['groups'])} entra groups, "
          f"{len(state['okta']['users'])} okta users, "
          f"{len(state['okta']['groups'])} okta groups -> {out.name}")


if __name__ == "__main__":
    main()
