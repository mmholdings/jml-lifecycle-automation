# Design Decisions

The choices that would come up in a design review, and why I made them.

## Dry-run is the default, apply is opt-in

Most scripts do this backwards — destructive by default with a `-WhatIf` you have to
remember. A lifecycle engine disables accounts and strips access; the failure mode of
"forgot a flag" must be *nothing happens*, not *four people got offboarded*. So the
engine plans by default and only mutates under an explicit `-Apply`. Same reasoning as
`terraform plan` vs `apply`, and I stole the mental model from there.

## Leavers run before movers, before joiners

If one feed both terminates a sysadmin and onboards their replacement, and the run dies
halfway through, I want the termination to have already happened. Access removal always
wins the race. This ordering is enforced in the classifier, not left to feed row order,
because HR feeds are sorted by whatever the HRIS felt like that day.

## The directory is the state store, not a database

The engine keeps no state of its own. Every run re-derives joiner/mover/leaver by
diffing the feed against what's actually in Entra. That's what makes it idempotent —
rerunning a completed feed does nothing because the directory already matches. The
alternative (tracking "processed" rows in a DB) drifts the moment anyone touches the
directory manually, and someone always touches the directory manually.

The cost: every run does a read per feed row. At 250 users that's nothing. At 50,000
I'd switch to Graph delta queries and batch reads — noted in the production section of
the README.

## Managed-prefix scoping on group changes

The engine will only ever add or remove groups matching the prefixes declared in
`role-mapping.json` (`SG-`, `APP-`, `BL-`). A user's manually curated access — the
security team's special groups, the legal hold group, whatever — is invisible to it.
This one constraint is what makes automated *removal* safe enough to run unattended,
and automated removal is the entire value of the mover flow. An engine that can touch
every group is an engine nobody will let run.

## Missing groups are errors, not auto-creates

If role-mapping.json names a group that doesn't exist, the engine logs an error for
that grant and continues with the rest of the user's provisioning. It does not create
the group. Group creation implies ownership decisions, review scoping, and naming
governance — a lifecycle run is the wrong place for all three. Fail loud, fix the
mapping or create the group deliberately.

## One user's failure never stops the run

Every per-user action is wrapped so that an exception becomes an audit event and an
incremented error counter, not a crashed run. A malformed row in position 12 must not
strand the 240 rows behind it. The run's exit code goes nonzero so the scheduler knows,
and the JSONL log says exactly which action on which user failed and why.

## JSONL for the audit log

One JSON object per line, flushed per event. Three reasons: a crashed run still has
every event up to the crash on disk (no in-memory buffer to lose); any log pipeline
(Sentinel, Splunk, `jq`) eats it natively; and diffing two runs is line-based. The log
carries before/after values on updates because "department changed" is useless in an
audit six months later — *from what, to what* is the actual evidence.

## Certificate auth, not client secrets

Covered in depth in CERT-AUTH-DEEP-DIVE.md. Short version: secrets end up in CI
variables, chat messages, and `config.json` files with depressing regularity. A
certificate's private key never leaves the box, never transits the wire (only the
signed assertion does), and expires on a schedule that forces rotation hygiene.

## Two implementations, one behavior

PowerShell is the primary because that's the language of the Microsoft identity world
and of most IAM job postings. The Python variant exists because feed processing at
actual companies is very often Python, and I wanted to prove the design carries across
runtimes: same config, same role mapping, same mock state, same log schema. During
testing this paid off in a way I didn't plan — I applied day 1 with the Python engine,
then pointed the PowerShell engine at the same state, and it correctly reported 256
no-ops. Two codebases agreeing the world is converged is a better integration test than
any unit test I could have written.

## What I deliberately left out

Mail sending (Graph `Mail.Send` is tenant-wide for daemons — too much permission for a
notification; files in `out/notifications/` carry the same content), automatic group
creation (above), password delivery (initial credentials belong in a first-day channel,
not in logs or email — the engine generates them and discards them), and admin-role
assignment (standing privilege is never birthright; that's the PIM/JIT repo's job).
