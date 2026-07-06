# jml-lifecycle-automation

Joiner / Mover / Leaver engine for a hybrid Entra ID + Okta environment: an HR feed
goes in, correct access comes out, and every action lands in an audit trail a SOX
auditor could work from.

![Status](https://img.shields.io/badge/status-complete-brightgreen)
![PowerShell](https://img.shields.io/badge/PowerShell-7%2B-blue)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)

**Proof:** real execution transcripts + rendered captures in [`evidence/local-runs/`](evidence/local-runs/),
sample audit log and offboarding evidence in [`docs/sample-output/`](docs/sample-output/).
Everything below is reproducible in ~5 minutes with no tenant at all ([execution guide](docs/EXECUTION-GUIDE.md)).

## The business problem

Every departure that doesn't immediately lose its access is an open door with a valid
key, and nobody calls the help desk about a door being open. Manual JML is slow on the
joiner side (new hires idle for days) and silently unreliable on the leaver side
(ex-employees keep VPN and mail for weeks). At Bayline Logistics — my synthetic but
deliberately messy 250-person lab org — HR events flow daily from the HRIS, and
identity lives in two places at once: Entra ID for M365 and Okta for SaaS SSO. This
engine makes the HR feed the single trigger for both directories, makes deprovisioning
provably complete, and produces the evidence trail that turns "we think we removed it"
into "here's the signed report."

## Architecture

```mermaid
flowchart LR
    HR[HRIS export\nhr_feed CSV] --> CL[Classifier\nfeed vs directory diff]
    RM[role-mapping.json\nRBAC source of truth] --> EN
    CL -->|leavers first,\nthen movers,\nthen joiners| EN[JML engine\npwsh or python]
    EN -->|Graph API\ncert-based client creds| ENTRA[(Entra ID)]
    EN -->|Okta API| OKTA[(Okta)]
    EN --> LOG[JSONL audit log]
    EN --> NOT[manager notifications]
    EN --> EV[offboarding evidence\nreports, SHA-256 sealed]
```

The classifier diffs each feed row against the directory: not in directory + active in
feed = joiner; department/title drift = mover; terminated in feed + enabled in
directory = leaver; everything else is a logged no-op. The directory itself is the
state store — there's no side database to drift out of sync — which is what makes
reruns idempotent. Access resolution comes from `role-mapping.json` (defaults +
department base + title overlays), and group writes are hard-scoped to managed
prefixes so the engine can never touch access it doesn't own.

## What I built

Two full implementations with identical behavior — PowerShell primary
([`src/powershell/`](src/powershell/)), Python variant ([`src/python/`](src/python/)) —
sharing one config, one role mapping, one audit schema. Auth to Graph is OAuth 2.0
client credentials with a **certificate-signed JWT assertion built by hand** (no MSAL
dependency; annotated walkthrough in [CERT-AUTH-DEEP-DIVE.md](docs/CERT-AUTH-DEEP-DIVE.md)).
Okta uses an SSWS token from env vars, with the production alternative documented.

Design decisions worth reading before the code, all argued in
[DESIGN-DECISIONS.md](docs/DESIGN-DECISIONS.md): dry-run as the default with `-Apply`
opt-in; leavers ordered before movers before joiners so access removal wins any race;
per-user error isolation so row 12's bad data can't strand row 13; missing groups as
loud errors rather than silent auto-creates; and JSONL audit events flushed per action
with before/after values.

The leaver flow is the part I'd defend hardest: disable in both IdPs, revoke
sessions/refresh tokens in both, strip managed groups one logged removal at a time,
reclaim licenses, set an archive/retention flag, and emit an evidence report
(before-state, actions, after-state) sealed with a SHA-256 hash —
[the rationale](docs/WHY-FAILED-DEPROVISIONING.md) is one page and worth the read.

## Evidence

- [`evidence/local-runs/powershell-engine-run.txt`](evidence/local-runs/powershell-engine-run.txt) / [`.png`](evidence/local-runs/powershell-engine-run.png) — dry-run → apply (6 joiners / 5 movers / 4 leavers / 241 no-ops / 0 errors) → idempotent rerun (256 no-ops)
- [`evidence/local-runs/python-engine-run.txt`](evidence/local-runs/python-engine-run.txt) / [`.png`](evidence/local-runs/python-engine-run.png) — same sequence, same results, different runtime
- [`docs/sample-output/sample-audit-log.jsonl`](docs/sample-output/sample-audit-log.jsonl) — a full apply run, 166 events
- [`docs/sample-output/sample-offboarding-evidence.md`](docs/sample-output/sample-offboarding-evidence.md) — a terminated sysadmin's evidence report, `ACTIVE` → `DEPROVISIONED`, hash included
- Live-tenant screenshots land in `evidence/` per the [capture checklist](evidence/CAPTURE-CHECKLIST.md) once pointed at a real Entra tenant + Okta dev org

## How to reproduce

[docs/EXECUTION-GUIDE.md](docs/EXECUTION-GUIDE.md). Path A (offline mock directory,
zero credentials, ~5 min) or Path B (free Entra tenant + Okta Developer Edition,
~30 min including the app registration and cert upload).

## What I learned / what I'd do differently in production

The mover flow taught me the most: computing the group delta is easy, but deciding
*which* groups the engine is allowed to remove is the actual design problem. The
managed-prefix scope was my answer, and I think it's the right one, but it means
unmanaged legacy access survives moves — that's what access certifications are for
(see my `access-certification-workflow` repo).

In production I would not run this as a CSV-triggered script. I'd want event-driven
triggers from the HRIS (webhook or at minimum hourly delta files), Graph batch
requests and delta queries once the population passes a few thousand, a change-freeze
window mechanism, secrets out of env vars and into Key Vault, the audit stream shipped
to Sentinel rather than local JSONL, and a reconciliation report that runs nightly and
pages someone when directory state drifts from feed state. I'd also want the engine
behind a service identity with Conditional Access applied to it, because workload
identities get phished too. None of that changes the core loop you see here; it
changes the plumbing around it — and knowing which is which is most of the job.

## Related concepts

`JML / identity lifecycle` · `RBAC & birthright access` · `OAuth 2.0 client credentials + certificate auth`
· `Microsoft Graph API` · `Okta Users/Groups API` · `deprovisioning & orphaned accounts`
· `audit evidence / SOX ITGC`
