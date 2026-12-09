# Per-engineer sign-in (OIDC / Entra ID)

By default every engineer connects to the unified server with a static bearer
token from `credentials.yaml`. Per-engineer sign-in adds a second way in: the
engineer's own company login. Their client gets a short-lived access token
from your identity provider (Microsoft Entra ID, or any OIDC provider) and
sends it to the server, which checks it and then knows exactly who is calling.

What you get:

- **A real identity in the audit log.** `record_feedback` and `flag_for_review`
  record the signed-in engineer, not whatever `engineer_id` string was passed.
  This closes the gap called out in [SECURITY.md](../SECURITY.md).
- **ADOM access from roles or groups**, managed in the identity provider, so
  joiners and leavers need no `credentials.yaml` edit or restart.
- **No long-lived secret on workstations.** Tokens expire (about an hour with
  Entra) and are fetched again.

The server is an OAuth *resource server* only. It never sees a password and
runs no login page. Clients find the identity provider through the server's
protected resource metadata (RFC 9728), served unauthenticated at
`/.well-known/oauth-protected-resource`.

## It's optional, and static tokens keep working

Nothing changes until you add `server.oidc` to `credentials.yaml`. Once it's
there, the server accepts both kinds of token side by side and decides per
request:

| What the engineer sends | Result |
|---|---|
| A valid Entra access token | Allowed. Identity and ADOMs come from the token. |
| Their existing static token (`auth_token` or a `server.tokens` entry) | Allowed as before, while `allow_static_tokens` is `true` (the default). |
| An Entra token that is expired, for the wrong app, unsigned or otherwise invalid | **Refused with 401.** The server does not fall back to a static token for that request. |
| A static token after you set `allow_static_tokens: false` | Refused with 401. |
| Nothing | Refused with 401, with a header pointing clients at the sign-in metadata. |

So an engineer without Entra access simply keeps their current token, and you
can move people over one at a time. An engineer whose Entra token stops
working (expired, role removed) has to fetch a new one or switch back to
their static token; the server never guesses which one they meant.

The usage hook (`/api/usage`) and report upload still take a static token
only.

## 1. Register the server in Entra ID

1. **App registrations → New registration**, name it `4tAnalyst`. Note its
   **client ID** and your **tenant ID**.
2. **Expose an API → Application ID URI**: the default `api://<client-id>`
   works for testing. For the browser sign-in in step 3b, set it to the exact
   URL engineers connect to, such as `https://4tanalyst.internal.example.com/mcp`;
   Entra accepts that only on a domain your tenant has verified.
3. **Expose an API → Add a scope**: `mcp.access`, admins and users can consent.
4. **Expose an API → Add a client application**: the Azure CLI,
   `04b07795-8ddb-461a-bbee-02f9e1bf7b46`, with `mcp.access` ticked. This lets
   engineers fetch a token with `az` (step 3a).
5. **App roles → Create app role** for each access level, allowed member type
   Users/Groups, for example `FW.OT`, `FW.Gas`, `FW.Admin`.
6. **Enterprise applications → 4tAnalyst → Users and groups**: assign
   engineers (or their groups) to those roles. Assigning groups needs Entra ID
   P1; assigning users directly works on the free tier. Turn on *Assignment
   required* so unassigned users can't get a token at all.
7. **Manifest**: set `requestedAccessTokenVersion` to `2` so tokens carry the
   v2 issuer used below.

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

| Key | Required | Meaning |
|---|---|---|
| `issuer` | yes | Token issuer, `https://` only |
| `resource` | yes | The MCP URL engineers connect to, `https://` only; published in the metadata |
| `audience` | no | Accepted `aud` values; defaults to `resource` |
| `required_scopes` | no | Scopes every token must carry (`scp` or `scope` claim) |
| `adom_claim` | no | Claim holding roles or groups, default `roles` |
| `adom_map` | no | Role or group value → list of ADOMs; `["*"]` is full access |
| `allow_static_tokens` | no | Keep accepting static tokens, default `true` |
| `identity_claims` | no | Claims tried in order for the engineer's identity, default `preferred_username, upn, email, oid, sub` |
| `jwks_uri` | no | Signing-key URL; otherwise read from the issuer's OpenID discovery document at startup |
| `authorization_server` | no | Published sign-in server, defaults to `issuer` |
| `algorithms` | no | Default `RS256`; asymmetric algorithms only |
| `leeway_seconds` | no | Clock skew allowance, default 60 |

Restart the server. The log shows `Per-engineer sign-in enabled`. A broken
`oidc` block stops startup rather than quietly running with static tokens
only. The server needs outbound HTTPS to the identity provider to fetch its
signing keys.

How access is decided:

- An engineer whose roles map to no ADOM signs in fine but every ADOM-scoped
  tool refuses. Nobody gets full access by accident.
- `adom_restriction: false` gives every signed-in engineer full access, as it
  does for static tokens.

## 3. Connect an engineer

### 3a. Token from the Azure CLI (works today)

The engineer's `.mcp.json` stays exactly as in
[Workstation Onboarding](workstation-onboarding.md): it sends
`Bearer ${FW_ANALYST_CLIENT_TOKEN}`. Only the value of that variable changes.

```bash
az login --tenant <tenant-id> --allow-no-subscriptions
export FW_ANALYST_CLIENT_TOKEN=$(az account get-access-token \
  --scope api://<client-id>/mcp.access --query accessToken -o tsv)
claude
```

The token lasts about an hour. When it runs out, re-run the `export` and
restart Claude Code. If the engineer has no Entra access, they set
`FW_ANALYST_CLIENT_TOKEN` to their static token as before.

The [Claude Code plugin](plugin.md) stores its token once, so an hourly Entra
token doesn't suit it; plugin users keep a static token for now.

### 3b. The client's own browser sign-in (not yet verified)

MCP clients that support OAuth can sign the engineer in themselves: with no
`Authorization` header, the server answers 401 with a pointer to its metadata
and the client opens the browser. Against Entra this needs the Application ID
URI set to the server URL on a verified domain (step 1.2), HTTPS on that
hostname, and a client that accepts a pre-registered client ID, since Entra
doesn't support dynamic client registration. This path hasn't been tried
against a live tenant yet.

Check the server side before trying it:

```bash
curl -s https://4tanalyst.internal.example.com/.well-known/oauth-protected-resource/mcp
curl -si https://4tanalyst.internal.example.com/mcp | grep -i www-authenticate
```

The first returns the resource and the Entra issuer; the second shows
`resource_metadata="…"` and `scope="mcp.access"`.

## 4. Test it on a laptop

You can try the whole thing against the dev container on a laptop, with no
FortiManager: the feedback tools are enough to prove identity. A free Entra
tenant (from an Azure free account) works.

1. Do step 1 with the default `api://<client-id>` Application ID URI and a
   `FW.Admin` role assigned to yourself.
2. Rebuild the dev image from `development`:
   ```bash
   git checkout development && git pull
   docker build -f Dockerfile.dev -t 4tanalyst-dev:latest .
   ```
3. Add the `oidc` block from step 2 to `credentials.yaml`, with
   `resource: "https://localhost:8000/mcp"`, `audience: ["<client-id>"]` and
   `adom_map: {FW.Admin: ["*"]}`. `resource` must start with `https://`, but
   step 3a never uses it, so plain HTTP on localhost is fine for this test.
   Keep the file at mode 600.
4. `docker compose up`. Look for `Per-engineer sign-in enabled` in the log.
5. Fetch a token and start Claude Code as in step 3a, with `.mcp.json`
   pointing at `http://localhost:8000/mcp`.
6. Confirm it's you:
   - Ask Claude to record test feedback with `engineer_id` "test-user", then
     to show the audit log. The entry shows your Entra username, not test-user.
   - The server log's `tool_call` lines show `token=<your username>`.
7. Optional: set `allow_static_tokens: false`, restart, and check that
   `dev-local-token` is now refused while the Entra token still works.

## Known rough edges

- The resource URL in the metadata must match what engineers type, path
  included. If Entra answers `AADSTS9010010`, the Application ID URI and the
  resource the client sent differ (some clients add a trailing slash): add
  that form as a second Application ID URI.
- A 401 right after a successful login usually means the audience is off.
  Decode the token with a JWT viewer you trust and copy its `aud` value into
  `audience`.
- A 401 with a valid-looking token can also mean the token is for the wrong
  tenant (`issuer`), lacks `mcp.access`, or has expired. The server log line
  `oidc token rejected:` gives the reason.
