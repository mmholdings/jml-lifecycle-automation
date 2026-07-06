# Why Failed Deprovisioning Is the Biggest IAM Risk

One page, because it deserves to be said plainly.

## The problem

When onboarding breaks, a new hire can't work and calls the help desk within the hour.
The failure is loud, visible, and self-reporting. When *off*boarding breaks, nothing
happens. No ticket, no complaint, no alarm. The account just sits there — authenticated
to nothing, entitled to everything — until someone uses it. Every incentive in the
system pushes toward fixing joiners and letting leavers rot.

That asymmetry is why orphaned accounts show up in essentially every audit and every
serious breach retrospective. An ex-employee's live account is an attacker's dream:
valid credentials, established access, no active human to notice the anomalous logins.
It's also the disgruntled-insider path — the fired admin whose VPN still works. And
even with zero malice, it's audit debt: a SOX or ISO auditor sampling terminated users
against active accounts *will* find the gap, and now you're writing remediation plans
instead of running a program.

The window that matters is measured in minutes, not days. Sessions and refresh tokens
outlive a password change; a disabled account with live sessions is only half disabled.

## How the leaver flow here closes it

The leaver path in this engine executes, in order and with each step logged:

1. **Disable in Entra + deactivate in Okta** — both IdPs, because a hybrid shop that
   only kills one has kept a working SSO path alive.
2. **Revoke sessions and refresh tokens in both** — `revokeSignInSessions` on Graph,
   session clear on Okta. This is the step most manual offboardings skip, and it's the
   one that actually ends live access. Access tokens already issued die at natural
   expiry (~1h); that residual window is documented rather than pretended away.
3. **Strip every managed group** — entitlement removal, not just sign-in blocking,
   so a mistaken re-enable doesn't resurrect full access.
4. **Reclaim licenses** — the CFO-legible line item. Seats go back to the pool.
5. **Archive flag + retention note** — disabled 30 days, then deletion, so mailbox and
   files survive handover without the identity surviving with them.
6. **Evidence report** — before-state, every action with result, after-state, SHA-256
   over the JSON so the report itself is tamper-evident. When the auditor asks "prove
   this person lost access on their term date," this file *is* the answer.

Two design properties do the heavy lifting: leavers run **first** in every cycle
(before any adds, so a partial run fails safe), and the whole flow is **idempotent**
(a leaver processed twice is a no-op, so you can rerun a suspect cycle without fear).

The orphan detector in `identity-threat-detection` is the compensating control for
feed gaps — anyone the HR feed forgot to terminate still surfaces as directory-active /
HR-missing within a day.
