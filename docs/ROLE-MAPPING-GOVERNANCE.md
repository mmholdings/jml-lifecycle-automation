# How Role Mapping Tables Get Built and Governed

`role-mapping.json` looks simple — department plus title in, groups and licenses out.
The file is the easy part. The hard part is the process around it, because that JSON
file *is* an access policy, and whoever can merge to it can grant access to every
future hire.

## How the table gets built in a real org

Nobody sits down and writes a role model from scratch. The honest sequence:

1. **Mine what exists.** Pull every user's current entitlements and cluster by
   department/title. The overlap within a cluster is your candidate birthright; the
   scatter is your cleanup backlog. (This exact exercise, on this exact dataset, is
   the `rbac-role-engineering` repo.)
2. **Subtract, don't bless.** The mined common set includes access everyone has
   *wrongly* — the group someone added "everyone in Finance" to in 2019. Each candidate
   birthright needs a business owner to answer: does a brand-new hire in this role need
   this on day one? If the answer stalls, it's not birthright, it's requestable.
3. **Keep defaults brutally small.** Everything in the `defaults` block goes to every
   human forever, and clawing back a default later means touching every user. My
   defaults here: one all-staff group, one base license, one everyone-group in Okta.
4. **Anything privileged stays out.** Admin roles never map from a job title. Titles
   change in HR systems for messy reasons (reorgs, typos, "acting" roles), and a title
   typo must never mint a Global Admin. Privileged access goes through the JIT request
   path with approval — different repo, different control.

## Who owns changes

The pattern that works: IAM engineering owns the *file*, business owns the *content*.
A change request to add `APP-NetSuite-GLApprove` to the "Controller" overlay needs the
Finance VP (access owner) and InfoSec (SoD check — does GL-approve plus anything else
Controllers hold form a toxic pair?) before it merges. In this repo that's encoded as
the `approvers` field and enforced socially; in a real org I'd enforce it with
CODEOWNERS on the mapping file plus a required PR approval from the listed owner, so
the git history *is* the change log an auditor reads.

Review cadence: the mapping gets re-validated every certification cycle (quarterly
here). Certifications catch the drift; the mapping review stops the same drift from
being re-granted to next quarter's hires.

## Why title *overlays* instead of one-role-per-title

A flat title→role table at 250 users is already ~90 distinct titles and would be pure
duplication ("Senior Accountant" and "Staff Accountant" differ by one group). The
overlay model — department base + additive title matches — keeps the file small enough
to actually review, which is a governance property, not an aesthetic one. A mapping
nobody can read is a mapping nobody reviews.

The trade-off I accepted: substring matching (`"match": "Payroll"`) is blunt. It's
constrained by the optional `departments` filter, but in production I'd want match
rules to be explicit enums fed from the HRIS job catalog, because HR *will* eventually
create a title like "Payroll Systems Project Intern" and the substring will cheerfully
give them payroll edit rights. That failure mode is documented here on purpose — it's
the first question I'd expect a reviewer to ask.
