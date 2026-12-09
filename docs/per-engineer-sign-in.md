# Per-engineer sign-in (OIDC / Entra ID)

By default every engineer connects to the unified server with a static bearer
token from `credentials.yaml`. Per-engineer sign-in replaces that with each
engineer's own company login: their MCP client signs them in to your identity
provider and sends the server a short-lived access token. The server checks
the token and then knows exactly who is calling.

What you get:

- **A real identity in the audit log.** `record_feedback` and `flag_for_review`
  record the signed-in engineer, not whatever `engineer_id` string was passed.
  This closes the gap called out in [SECURITY.md](../SECURITY.md).
- **ADOM access from roles or groups**, managed in the identity provider, so
  joiners and leavers need no `credentials.yaml` edit or restart.
- **No long-lived secret on workstations.** Tokens expire (about an hour with
  Entra) and are refreshed by the client.

The server is an OAuth *resource server* only. It never sees a password and
runs no login page. MCP clients find the identity provider through the
server's protected resource metadata (RFC 9728), served unauthenticated at
`/.well-known/oauth-protected-resource`.

## 1. Register the server in Entra ID

1. **App registrations → New registration**, name it `4tAnalyst`.
2. **Expose an API → Application ID URI**: set it to the exact URL engineers
   will connect to, for example `https://4tanalyst.internal.example.com/mcp`.
   Entra accepts it only on a domain your tenant has verified.
3. **Expose an API → Add a scope**: `mcp.access`, admins and users can consent.
4. **App roles → Create app role** for each access level, allowed member type
   Users/Groups, for example `FW.OT`, `FW.Gas`, `FW.Admin`.
5. **Enterprise applications → 4tAnalyst → Users and groups**: assign
   engineers (or their AD groups) to those roles. Turn on *Assignment
   required* so unassigned users can't get a token at all.
6. **Manifest**: set `"requestedAccessTokenVersion": 2` so tokens carry the
   v2 issuer below.

Clients that can't register themselves (Entra doesn't support dynamic client
registration) need a client ID: register a second app, `4tAnalyst client`, as
a public client with redirect URI `http://localhost` and API permission
`4tAnalyst / mcp.access`. Give engineers that client ID with the server URL.

## 2. Configure the server

Add to `credentials.yaml` under `server:`:

```yaml
server:
  oidc:
    issuer: "https://login.microsoftonline.com/<tenant-id>/v2.0"
    resource: "https://4tanalyst.internal.example.com/mcp"   # the URL engineers enter
    # Entra v2 access tokens carry the API app's client ID as their audience
    # (defaults to resource, which suits other providers)
    audience: ["<4tAnalyst app client ID>"]
    required_scopes: ["mcp.access"]
    adom_claim: roles            # or "groups" (group object IDs)
    adom_map:
      FW.OT:    ["OT-ADOM"]
      FW.Gas:   ["GAS-ADOM", "OT-ADOM"]
      FW.Admin: ["*"]
    allow_static_tokens: true    # set false once everyone has moved over
```

Optional keys: `jwks_uri` (otherwise read from the issuer's OpenID discovery
document at startup), `authorization_server` (defaults to `issuer`),
`identity_claims` (default `preferred_username, upn, email, oid, sub`, first
present wins), `algorithms` (default `RS256`; asymmetric only),
`leeway_seconds` (clock skew, default 60).

Restart the server. The log shows `Per-engineer sign-in enabled`. A broken
`oidc` block stops startup rather than falling back to static tokens.

How access is decided:

- An engineer whose roles map to no ADOM signs in fine but every ADOM-scoped
  tool refuses. Nobody gets full access by accident.
- `adom_restriction: false` gives every signed-in engineer full access, as it
  does for static tokens.
- While `allow_static_tokens` is true, the existing `auth_token` and
  `server.tokens` keep working, so you can move engineers over one at a time.
  The usage hook (`/api/usage`) and report upload still take a static token.

## 3. Connect an engineer

Point the engineer's client at the server URL with no `Authorization` header.
On first connect the server answers 401 with a pointer to its metadata, the
client opens the browser for the company login, and the engineer is in.

Check that the server side is right before rolling out:

```bash
curl -s https://4tanalyst.internal.example.com/.well-known/oauth-protected-resource/mcp
curl -si https://4tanalyst.internal.example.com/mcp | grep -i www-authenticate
```

The first returns the resource and the Entra issuer; the second shows
`resource_metadata="…"` and `scope="mcp.access"`.

## Known rough edges

- The resource URL in the metadata must match what engineers type, path
  included. If Entra answers `AADSTS9010010`, the Application ID URI and the
  resource the client sent differ (some clients add a trailing slash): add
  that form as a second Application ID URI.
- A 401 right after a successful login usually means the audience is off.
  Decode the token at a JWT viewer you trust and copy its `aud` value into
  `audience`.
- The client must support a pre-registered client ID, since Entra has no
  dynamic client registration. Check your MCP client's docs for how to pass it.
