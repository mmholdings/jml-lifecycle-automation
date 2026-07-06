# Certificate-Based Auth to Microsoft Graph: The Full Flow

This engine authenticates to Graph with OAuth 2.0 client credentials using a
**certificate**, not a client secret. I hand-rolled the assertion (in both engines)
instead of using MSAL specifically so I could explain every byte of it. This doc is
that explanation.

## Why not a client secret

A client secret is a password for an app. It gets pasted into config files, CI
variables, and Slack threads, and every place it lands is a place it leaks. It also
travels on the wire on every token request.

With certificate auth, the private key stays on the machine. What crosses the wire is
a short-lived **signed JWT** proving possession of the key. Entra validates the
signature against the public cert you uploaded to the app registration. Compromising
the traffic gets an attacker an assertion that expires in ten minutes and a `jti`
that's already been used — not a reusable credential.

Microsoft's own guidance agrees: secrets for dev/test, certificates (or better,
managed identities) for anything real.

## The moving parts

```
 ┌────────────┐  1. build & sign JWT assertion   ┌──────────────────────┐
 │ JML engine │ ───────────────────────────────> │ login.microsoftonline │
 │ (holds PFX │  2. POST /oauth2/v2.0/token      │  .com/{tenant}        │
 │  priv key) │ <─────────────────────────────── │  validates sig vs     │
 └────────────┘  3. access_token (1h)            │  uploaded public cert │
       │                                         └──────────────────────┘
       │ 4. Bearer token
       ▼
 ┌────────────┐
 │ Graph API  │
 └────────────┘
```

## Anatomy of the assertion

Three base64url segments, `header.claims.signature`.

**Header**

```json
{ "alg": "RS256", "typ": "JWT", "x5t": "hDPa...9yBk" }
```

`x5t` is the one that bites people: it's the **base64url-encoded SHA-1 hash of the
DER-encoded certificate**. Not the hex thumbprint the portal shows, not standard
base64. Entra uses it to select which of the app's uploaded certificates to verify
against. Get the encoding wrong and you get `AADSTS700027: client assertion contains
an invalid signature` — an error message that sends you hunting for a signing bug you
don't have.

**Claims**

```json
{
  "aud": "https://login.microsoftonline.com/{tenant-id}/oauth2/v2.0/token",
  "iss": "{client-id}",
  "sub": "{client-id}",
  "jti": "6f2a...unique-per-assertion",
  "nbf": 1751234567,
  "exp": 1751235167
}
```

Line by line: `aud` binds the assertion to one tenant's token endpoint — it can't be
replayed against another tenant. `iss` and `sub` are both the client ID (the app
asserts about itself). `jti` is a nonce; Entra rejects replays. `nbf`/`exp` bound the
validity window — I mint a fresh assertion per token request with a 10-minute window,
so clock skew has margin but a captured assertion is nearly worthless.

**Signature** — RS256 (RSA + SHA-256, PKCS#1 v1.5) over `base64url(header) + "." +
base64url(claims)`, signed with the certificate's private key.

Implementation: `New-JmlClientAssertion` in `src/powershell/lib/Jml.Auth.ps1`, or
`build_client_assertion` in `src/python/jml_engine.py`. Both are ~40 lines.

## The token request

```
POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token
content-type: application/x-www-form-urlencoded

client_id={client-id}
&scope=https://graph.microsoft.com/.default
&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
&client_assertion={the JWT}
&grant_type=client_credentials
```

`scope=.default` means "give me everything admin-consented on this app registration" —
that's how application permissions work; there's no incremental consent for daemons.
The response is a bearer access token, good for about an hour. The engine fetches one
per run; a long-running service would cache until near expiry.

## Interview one-liner

"Client credentials with `private_key_jwt`: I sign a ten-minute JWT with the cert's
private key — header carries the x5t thumbprint so Entra picks the right uploaded
cert — exchange it at the tenant token endpoint for a Graph token with `.default`
scope. No secret exists to leak; the private key never leaves the host."

## Production deltas

In a real deployment I'd move the key into Azure Key Vault or a managed identity
(which removes the credential problem entirely when the workload runs in Azure),
issue from an internal CA with tracked expiry, alert 30 days before cert expiration
(expired JML cert = silent provisioning outage), and rotate with overlapping validity —
app registrations accept multiple certs precisely so rotation needs no downtime.
