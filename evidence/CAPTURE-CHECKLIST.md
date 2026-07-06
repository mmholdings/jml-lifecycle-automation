# Evidence Capture Checklist

## Already committed (local execution proof)

`local-runs/` holds transcripts of the engines actually running — dry-run, apply, and
the idempotency rerun — as raw `.txt` plus a rendered `.png` of each. The PNG is a
styled rendering of the real transcript (raw text committed alongside so anyone can
diff them); nothing in it is mocked up.

## To capture once the live tenants are up (Path B of the execution guide)

Rules first: **redact tenant GUIDs, org URLs (`dev-XXXXXXXX.okta.com`), and any real
UPN before committing.** Blur or crop; don't rely on image compression. GUIDs in
screenshots are the #1 way lab portfolios leak identifiers.

- [ ] `entra-app-registration.png` — app registration overview, API permissions tab
      showing the three application permissions with admin consent granted (green checks)
- [ ] `entra-app-certificate.png` — Certificates & secrets showing the uploaded cert
      (no client secrets present — that's the point of the shot)
- [ ] `entra-joiner-created.png` — a day-1 joiner's user object: department, title,
      manager populated
- [ ] `entra-joiner-groups.png` — same user's group memberships matching role-mapping.json
- [ ] `entra-leaver-disabled.png` — leaver's account showing sign-in blocked
- [ ] `entra-audit-log.png` — Entra audit log filtered to the app's service principal,
      showing the engine's writes
- [ ] `okta-user-provisioned.png` — joiner in Okta with profile attributes
- [ ] `okta-leaver-deprovisioned.png` — leaver in DEPROVISIONED status
- [ ] `okta-api-token-scoped.png` — the API token page (name visible, token value NEVER)
- [ ] `run-terminal-live.png` — live-mode engine run, same shape as the offline captures
