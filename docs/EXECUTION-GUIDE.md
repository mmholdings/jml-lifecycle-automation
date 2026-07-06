# Execution Guide

Two ways to run this. Path A needs nothing but PowerShell 7 (or Python 3.10+) and five
minutes. Path B wires the engine to a real free Entra tenant and a real Okta Developer
org. Do A first even if you're headed for B — it proves the logic before any credential
exists, which is the same order I'd de-risk this in at work.

## Path A — Offline mode (no tenants, no credentials)

Prereqs: PowerShell 7+ (`pwsh`) or Python 3.10+. Nothing else. Offline mode is pure
stdlib on both engines.

```
git clone <this repo> && cd jml-lifecycle-automation

# 1. Build the mock directory (250 users provisioned per role-mapping.json)
python3 tools/build_mock_state.py

# 2. Dry-run the day-1 feed - see the plan, change nothing
pwsh ./src/powershell/Invoke-JmlEngine.ps1 -Feed ./data/hr_feed_day1.csv -Offline

# 3. Apply it
pwsh ./src/powershell/Invoke-JmlEngine.ps1 -Feed ./data/hr_feed_day1.csv -Offline -Apply

# 4. Run it again - this is the idempotency check. Expect 0/0/0 and 256 no-op.
pwsh ./src/powershell/Invoke-JmlEngine.ps1 -Feed ./data/hr_feed_day1.csv -Offline -Apply
```

Python variant, identical semantics:

```
python3 src/python/jml_engine.py --feed data/hr_feed_day1.csv --offline           # dry-run
python3 src/python/jml_engine.py --feed data/hr_feed_day1.csv --offline --apply
```

Expected result on the first apply: 6 joiners, 5 movers, 4 leavers, 241 no-op, 0 errors.
Then look at what it produced:

- `logs/jml-run-<id>.jsonl` — every action, one JSON event per line
- `out/<run>/notifications/` — manager notifications (joiner/mover/leaver)
- `out/<run>/evidence/` — offboarding evidence reports with SHA-256 integrity hashes

To reset the lab to day zero at any time, rerun `tools/build_mock_state.py`.

## Path B — Live mode (free Entra tenant + Okta Developer Edition)

### B1. Entra ID side (~20 minutes)

1. **Tenant.** If you don't have one: sign up for a free Azure account, or create a
   standalone tenant at entra.microsoft.com > Overview > Manage tenants > Create.
   No paid licenses needed for users/groups; license assignment steps soft-fail
   gracefully on free tenants (the engine logs it and moves on).
2. **App registration.** Entra admin center > App registrations > New registration.
   Name it `jml-lifecycle-engine`, single tenant, no redirect URI (this is a daemon).
3. **Permissions.** API permissions > Add > Microsoft Graph > **Application permissions**
   (not delegated — there's no signed-in user):
   - `User.ReadWrite.All` — create/update/disable users
   - `Group.ReadWrite.All` — group membership changes
   - `Directory.Read.All` — reads for classification and idempotency checks
   Then **Grant admin consent**. The engine deliberately doesn't ask for
   `Directory.ReadWrite.All` — it's broader than needed, and scoping tight is the habit
   that matters.
4. **Certificate.** Run `pwsh ./src/powershell/New-JmlAppCertificate.ps1`. Upload the
   generated `certs/jml-graph-client.cer` under Certificates & secrets > Certificates.
   Set the PFX password in your shell: `export JML_PFX_PASSWORD='...'`.
   (Why a certificate and not a client secret: docs/CERT-AUTH-DEEP-DIVE.md.)
5. **Groups.** The engine treats missing groups as errors, not things it silently
   creates (group creation is an owner decision, not a lifecycle side effect). Create
   the SG-* groups named in role-mapping.json, or trim the mapping to the groups you
   want to test with.

### B2. Okta side (~10 minutes)

1. Sign up at developer.okta.com (Developer Edition org, free).
2. Admin console > Security > API > Tokens > Create token. Export it:
   `export OKTA_API_TOKEN='...'`. Never put it in a file.
3. Create the APP-* / BL-* groups from role-mapping.json (Directory > Groups), or trim
   the mapping.

### B3. Wire it up

```
cp config.example.json config.json     # config.json is gitignored
# fill in: tenant_id, client_id, upn_domain (yourtenant.onmicrosoft.com), okta org_url
```

The feed's UPNs use `bayline.example` (a reserved, non-routable TLD — deliberate, so
the committed dataset can never collide with a real org). For live mode, rewrite the
domain to your tenant's:

```
sed 's/@bayline\.example/@YOURTENANT.onmicrosoft.com/g' data/hr_feed_day1.csv > data/hr_feed_day1_live.csv
```

Then, always in this order:

```
pwsh ./src/powershell/Invoke-JmlEngine.ps1 -Feed ./data/hr_feed_day1_live.csv -ConfigPath ./config.json          # dry-run first. Always.
pwsh ./src/powershell/Invoke-JmlEngine.ps1 -Feed ./data/hr_feed_day1_live.csv -ConfigPath ./config.json -Apply
```

Note: live mode classifies feed users against the directory, so on an empty tenant
every Active row is a joiner. That's correct behavior — day-0 bulk provisioning through
the same engine is the demo. Feed it `hr_feed_day0_live.csv` first, then day 1.

### B4. Troubleshooting the auth, because you'll hit at least one of these

| Symptom | Cause | Fix |
|---|---|---|
| `AADSTS700027 invalid signature` | x5t thumbprint encoding wrong, or cert not uploaded | Re-upload .cer; confirm assertion header x5t is base64url of the SHA-1 DER hash |
| `AADSTS700024 assertion expired` | Clock skew or reused assertion | Assertions are minted per token call here; check system clock |
| `Authorization_RequestDenied` | Admin consent not granted, or delegated perms added instead of application | Re-check step B1.3 |
| Okta `401` | Token env var not set in this shell | `export OKTA_API_TOKEN=...` |
| Okta `403` on user create | Dev org rate/feature limits | Dev orgs cap at 100 users; trim the feed |

## Before you push anything (pre-commit checklist)

- [ ] `git status` shows no `config.json`, no `certs/`, no `.env`
- [ ] `grep -rEi '(tenant_id|client_id)' --include='*.json' .` returns only placeholder values
- [ ] No real GUIDs in code, logs, or docs (`grep -rE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'` over anything you touched — the mock state's deterministic UUIDs are fine, they're derived from synthetic UPNs)
- [ ] Screenshots redact tenant GUIDs, org URLs, and any real email addresses
- [ ] `logs/` and `out/` are untracked (they're in .gitignore; keep them that way)
