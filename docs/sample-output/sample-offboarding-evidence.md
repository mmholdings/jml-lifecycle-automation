# Offboarding evidence: Diane Ruiz (druiz@bayline.example)

Run `20260706T040039Z-f1853c` | mode: **APPLY** | generated 2026-07-06T04:00:39+00:00

## Before
- Entra enabled: `True` | Okta status: `ACTIVE`
- Groups: 4 Entra, 3 Okta | Licenses: SPE_E3, SPE_E5

## Actions executed
- [ok] `entra` user.disable
- [ok] `entra` sessions.revoke
- [ok] `okta` sessions.clear
- [ok] `okta` user.deactivate
- [ok] `entra` group.member.remove (SG-AllStaff)
- [ok] `entra` group.member.remove (SG-IT)
- [ok] `entra` group.member.remove (SG-IT-Helpdesk)
- [ok] `entra` group.member.remove (SG-VPN-Users)
- [ok] `okta` group.member.remove (APP-Jira-Admins)
- [ok] `okta` group.member.remove (APP-Jira-Users)
- [ok] `okta` group.member.remove (BL-Everyone)
- [ok] `entra` licenses.remove_all
- [ok] `entra` user.archive_flag
- [ok] `engine` notify.leaver

## After
- Entra enabled: `False` | Okta status: `DEPROVISIONED` | managed groups remaining: 0

Integrity: SHA-256 of the JSON evidence file: `0d51dbbe64ffbe50e0d3d656a0d842897bd27f75d9aae94212bb9afbb0fb4c11`

_The hash lets an auditor confirm this report wasn't edited after generation. Recompute with `sha256sum` over the .json file._
