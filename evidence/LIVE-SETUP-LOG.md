# Live Tenant Setup Log — jml-lifecycle-engine app registration

This records the real Microsoft Entra ID configuration stood up for this project against
a live lab tenant. Tenant-specific identifiers (Application/client ID, Object ID,
Directory/tenant ID, domain, admin UPN) are intentionally **omitted from this public
repo** per the security-hygiene rule — they live only in the lab tenant. The screenshots
referenced below are captured separately into this folder (see `CAPTURE-CHECKLIST.md`)
with those identifiers redacted.

## What was configured (verified on screen)

**App registration:** `jml-lifecycle-engine`
- Supported account types: **Single tenant** ("My organization only") — correct for a
  daemon; this app has no signed-in user and no business in other tenants.
- Redirect URI: none — deliberately. A client-credentials daemon does not use a
  redirect flow.
- State: Activated.

**API permissions (Microsoft Graph, Application type — not Delegated):**

| Permission | Type | Purpose in the engine |
|---|---|---|
| `User.ReadWrite.All` | Application | create / update / disable user objects (joiner, leaver) |
| `Group.ReadWrite.All` | Application | add/remove group memberships (all three flows) |
| `Directory.Read.All` | Application | reads for classification + idempotency checks |
| `User.Read` | Delegated | default; unused by the daemon |

- **Admin consent: granted** — all four permissions show the green
  "Granted for <tenant>" status.
- Application permissions were chosen over Delegated because the engine runs headless
  with no signed-in user. `Directory.ReadWrite.All` was deliberately **not** requested —
  it is broader than the engine needs, and scoping tight is the habit that matters.

## Next steps to make it fully live (per docs/EXECUTION-GUIDE.md Path B)

1. Certificates & secrets → upload the public cert from
   `src/powershell/New-JmlAppCertificate.ps1` (client-credential auth is
   certificate-based, never a client secret — see docs/CERT-AUTH-DEEP-DIVE.md).
2. Create the `SG-*` groups the role mapping references.
3. `cp config.example.json config.json`, fill in the tenant-specific values (which stay
   out of git), and run the engine against the live tenant.

## Attestation

The app registration, the three application permissions, and the admin-consent grant
above were configured interactively in the live Entra admin center for this portfolio,
not mocked. The reproducible steps are in `docs/EXECUTION-GUIDE.md`; this log plus the
redacted screenshots in this folder are the evidence that they were actually performed.
