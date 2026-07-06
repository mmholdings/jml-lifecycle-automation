# Interview Defense Notes — jml-lifecycle-automation

Private prep file. Answers I should be able to give from memory, plus the diagram I
should be able to draw on a whiteboard cold.

## The whiteboard diagram (practice until it's 90 seconds)

```
HR feed (CSV/HRIS)
      │
      ▼
 ┌─ CLASSIFIER ──────────────────────────────┐
 │ per row, diff against directory:          │
 │  terminated + enabled  → LEAVER           │
 │  active + not found    → JOINER           │
 │  active + dept/title Δ → MOVER            │
 │  else                  → no-op (logged)   │
 └───────────────┬───────────────────────────┘
                 │  ordered: L → M → J
                 ▼
 role-mapping.json ──► target access (defaults + dept + title overlays)
                 │
        ┌────────┴────────┐
        ▼                 ▼
   Entra ID (Graph,   Okta (REST,
   cert-based creds)  SSWS/OAuth)
        │                 │
        └───────┬─────────┘
                ▼
   JSONL audit log · manager notifications · leaver evidence report (SHA-256)
```

Narrate while drawing: "Feed is the trigger, directory is the state store, role
mapping is the policy, engine is stateless glue, and everything it does is logged
with before/after. Leavers run first because access removal wins races."

## Q1. Walk me through what happens when someone changes departments.

Feed shows Sales → Marketing. Classifier sees the drift against Entra. Engine
resolves target access for the *new* role from the mapping, reads current managed
groups from both directories, computes the delta both directions — adds Marketing's
groups, and critically *removes* Sales' groups. Updates department/title attributes
and manager link, logs the full delta as one `mover.delta` event with from/to, and
writes a notification artifact. The removal is the whole point: movers who only gain
access are how you get ten-year employees with five departments of entitlements —
that's the access-creep pattern certifications keep finding.

## Q2. How do you know your leaver process actually worked?

Three layers. The evidence report captures before-state, every action with its result,
and after-state — I can point at `entra_enabled: false`, `okta_status: DEPROVISIONED`,
`managed groups remaining: 0`. The report JSON is SHA-256 hashed so it's
tamper-evident. And because the engine is idempotent, I can rerun the leaver and a
clean no-op confirms convergence. In production I'd add the compensating control:
a nightly orphan scan diffing HR actives against directory actives, because the feed
itself can be wrong.

## Q3. Why certificate auth instead of a client secret? Explain the flow.

Secrets are portable strings — they end up in config files and chat. A cert's private
key never leaves the host; only a signed, ten-minute JWT crosses the wire. Flow: build
JWT with header `{alg: RS256, typ: JWT, x5t: base64url(SHA1(cert DER))}`, claims aud =
tenant token endpoint, iss = sub = client ID, jti nonce, **nbf** (not-before) and exp
bounding a ~10-min window; sign with the private key; POST to `/oauth2/v2.0/token` with
`client_assertion_type=jwt-bearer` and `scope=graph/.default`; get a ~1h bearer token.
x5t is how Entra picks which uploaded cert to verify against; nbf/exp bound the validity
window so a captured assertion is near-worthless. If they push: production answer is
managed identity or Key Vault, which removes even the local key file.

## Q4. What Graph permissions does this need, and why application not delegated?

`User.ReadWrite.All`, `Group.ReadWrite.All`, `Directory.Read.All` — application
permissions with admin consent, because this is a daemon; there's no signed-in user to
delegate from. I deliberately avoided `Directory.ReadWrite.All` as broader than needed.
Two follow-ups they'll ask: (1) "isn't `Directory.Read.All` redundant given the
ReadWrite grants?" — the ReadWrite scopes cover users and groups, but the classifier
also reads directory objects the write scopes don't imply cleanly (memberOf expansion,
resolving manager `$ref`, subscribedSkus for license SKU lookup), so the explicit read
scope keeps those reads working without over-granting write. You could argue it's
trimmable; I'd rather have one honest read scope than discover a 403 mid-run. (2) app
permissions are tenant-wide, so the mitigations are the managed-group scoping in code,
audit logging, and in production Graph's administrative-unit-scoped app roles to fence
the blast radius.

## Q5. What happens if the run dies halfway through?

Each action already committed is in the directory and in the flushed JSONL (write-per-
event, no buffer). Rerun the same feed: classifier re-diffs reality, completed work
classifies as no-op, incomplete work gets finished. That's why there's no "processed"
checkpoint file to corrupt. Leaver-first ordering means the dangerous half (access
removal) lands before the additive half in any partial run.

## Q6. How does this handle a bad HR feed — say HR fat-fingers a termination?

Honestly: the engine trusts the feed, and dry-run is the control for systemic garbage
(schema validation kicks in first — missing columns abort before any classify).
A single wrong termination would execute. Mitigations I'd add in production: threshold
guards (leavers > N% of population = halt and page), a quarantine state (disable +
revoke but delay group-strip by 24h for same-day reversals — though I'd argue sessions
must still die immediately), and the evidence report makes recovery precise because
before-state is captured. Good interviewers want to hear the failure honesty, not a
claim that it can't happen.

## Q7. Why both PowerShell and Python?

PowerShell because it's the lingua franca of Microsoft identity shops and most IAM
postings name it. Python because feed/ETL work in real orgs usually is. Same config,
mapping, state format, and log schema across both — and they cross-validate: point one
engine at state the other applied, and it reports full convergence. That was my
favorite accidental integration test.

## Q8. What breaks at 50,000 users?

The read-per-row classifier: 50k serial Graph GETs is throttling bait even with my
429/Retry-After backoff. Fixes in order: `$batch` (20 requests per call), delta
queries so I only diff changed objects, then event-driven HRIS triggers so full-feed
diffs become rare reconciliation jobs instead of the daily path. Also: SSWS token out,
OAuth service app with scoped grants in, on the Okta side; and the JSONL goes to a log
pipeline instead of local disk.

## Rapid-fire facts to have loaded

- Revoking sessions kills refresh tokens; issued access tokens ride out their ~1h TTL.
- Okta deactivate ≠ delete: DEPROVISIONED keeps the object for audit.
- Dry-run default + `-Apply` opt-in; offline mock mode = zero-credential testing.
- 6 joiners / 5 movers / 4 leavers / 241 no-ops in the demo feed; 0 errors; rerun = 256 no-ops.
- Groups the engine may touch: `SG-`, `APP-`, `BL-` prefixes only.
- Admin roles are never birthright — that's the PIM/JIT repo.
