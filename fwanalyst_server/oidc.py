"""Per-engineer sign-in: validate OAuth access tokens from an OIDC provider.

The unified server acts as an OAuth 2.1 *resource server* (MCP authorization
spec): it never runs a login flow itself. Engineers' MCP clients (Claude Code,
Claude Desktop) discover the identity provider from this server's protected
resource metadata (RFC 9728), sign the engineer in there (Microsoft Entra ID,
Okta, Keycloak, ...), and send the resulting access token as a bearer token.
This module checks that token — signature against the provider's published
keys, issuer, audience, expiry, required scopes — and maps the signed-in
engineer to an identity string and an ADOM set.

Configured under ``server.oidc`` in credentials.yaml. Absent means off: the
server keeps the static bearer tokens in auth.py and nothing here runs.

Fail closed throughout: a half-filled config refuses to start, an unverifiable
token is a 401, and an engineer whose roles/groups map to no ADOM gets an
empty ADOM set (every ADOM-scoped tool then refuses), never full access.
"""

from __future__ import annotations

import json
import logging
import urllib.request
from dataclasses import dataclass, field

import jwt

logger = logging.getLogger(__name__)

# Asymmetric algorithms only. HS* would let anyone holding the client secret
# mint tokens, and "none" disables signing — neither is ever accepted.
_ALLOWED_ALGORITHMS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
                                 "ES256", "ES384", "ES512"})
_DEFAULT_IDENTITY_CLAIMS = ("preferred_username", "upn", "email", "oid", "sub")
_DISCOVERY_TIMEOUT = 10
METADATA_PATH = "/.well-known/oauth-protected-resource"


class OIDCConfigError(ValueError):
    """Raised at startup when server.oidc is present but unusable."""


class TokenRejected(Exception):
    """Raised when a bearer token fails OIDC validation. Message is log-only."""


@dataclass(frozen=True)
class Identity:
    """The signed-in engineer, as established from a verified access token."""

    engineer_id: str
    adoms: frozenset[str]


@dataclass(frozen=True)
class OIDCConfig:
    issuer: str
    audiences: tuple[str, ...]
    resource: str
    jwks_uri: str = ""
    authorization_server: str = ""
    algorithms: tuple[str, ...] = ("RS256",)
    required_scopes: tuple[str, ...] = ()
    identity_claims: tuple[str, ...] = _DEFAULT_IDENTITY_CLAIMS
    adom_claim: str = "roles"
    adom_map: dict[str, tuple[str, ...]] = field(default_factory=dict)
    allow_static_tokens: bool = True
    leeway_seconds: int = 60

    @classmethod
    def from_creds(cls, creds: dict) -> OIDCConfig | None:
        """Build from credentials.yaml; None when server.oidc is absent or empty."""
        raw = (creds.get("server") or {}).get("oidc")
        if not raw:
            return None
        if not isinstance(raw, dict):
            raise OIDCConfigError("server.oidc must be a mapping")

        def _req(key: str) -> str:
            value = str(raw.get(key) or "").strip()
            if not value:
                raise OIDCConfigError(f"server.oidc.{key} is required when server.oidc is set")
            return value

        def _list(key: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
            value = raw.get(key, list(default))
            if isinstance(value, str):
                value = [value]
            if not isinstance(value, list):
                raise OIDCConfigError(f"server.oidc.{key} must be a string or a list")
            return tuple(str(v).strip() for v in value if str(v).strip())

        issuer = _req("issuer")
        resource = _req("resource")
        audiences = _list("audience") or (resource,)
        algorithms = _list("algorithms", ("RS256",))
        bad = [a for a in algorithms if a not in _ALLOWED_ALGORITHMS]
        if bad or not algorithms:
            raise OIDCConfigError(
                f"server.oidc.algorithms {bad or '[]'} not allowed; "
                f"use asymmetric algorithms only ({', '.join(sorted(_ALLOWED_ALGORITHMS))})"
            )
        for url_key, url in (("issuer", issuer), ("resource", resource)):
            if not url.startswith("https://"):
                raise OIDCConfigError(f"server.oidc.{url_key} must be an https:// URL")

        adom_map_raw = raw.get("adom_map") or {}
        if not isinstance(adom_map_raw, dict):
            raise OIDCConfigError("server.oidc.adom_map must map a role/group value to a list of ADOMs")
        adom_map: dict[str, tuple[str, ...]] = {}
        for claim_value, adoms in adom_map_raw.items():
            if isinstance(adoms, str):
                adoms = [adoms]
            if not isinstance(adoms, list):
                raise OIDCConfigError(f"server.oidc.adom_map[{claim_value!r}] must be a list of ADOMs")
            adom_map[str(claim_value)] = tuple(str(a).strip() for a in adoms if str(a).strip())

        return cls(
            issuer=issuer,
            audiences=audiences,
            resource=resource,
            jwks_uri=str(raw.get("jwks_uri") or "").strip(),
            authorization_server=str(raw.get("authorization_server") or "").strip() or issuer,
            algorithms=algorithms,
            required_scopes=_list("required_scopes"),
            identity_claims=_list("identity_claims", _DEFAULT_IDENTITY_CLAIMS),
            adom_claim=str(raw.get("adom_claim") or "roles").strip(),
            adom_map=adom_map,
            allow_static_tokens=bool(raw.get("allow_static_tokens", True)),
            leeway_seconds=int(raw.get("leeway_seconds", 60)),
        )


def _discover_jwks_uri(issuer: str) -> str:
    """Read jwks_uri from the issuer's OpenID discovery document."""
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    with urllib.request.urlopen(url, timeout=_DISCOVERY_TIMEOUT) as resp:  # noqa: S310 — https enforced above
        doc = json.loads(resp.read().decode("utf-8"))
    jwks_uri = str(doc.get("jwks_uri") or "")
    if not jwks_uri.startswith("https://"):
        raise OIDCConfigError(f"OpenID discovery at {url} returned no https jwks_uri")
    return jwks_uri


class OIDCVerifier:
    """Validates access tokens and maps them to an Identity.

    ``key_resolver`` exists for tests: a callable taking the raw token and
    returning the verification key. In production it is a PyJWKClient over
    the provider's JWKS, which caches keys and refetches on an unknown kid
    (key rotation).
    """

    def __init__(self, config: OIDCConfig, *, adom_restriction: bool = True,
                 key_resolver=None) -> None:
        self.config = config
        self.adom_restriction = adom_restriction
        if key_resolver is None:
            jwks_uri = config.jwks_uri or _discover_jwks_uri(config.issuer)
            if not jwks_uri.startswith("https://"):
                raise OIDCConfigError("server.oidc.jwks_uri must be an https:// URL")
            client = jwt.PyJWKClient(jwks_uri, cache_keys=True, lifespan=3600, timeout=_DISCOVERY_TIMEOUT)
            key_resolver = lambda token: client.get_signing_key_from_jwt(token).key  # noqa: E731
        self._key_resolver = key_resolver

    # ------------------------------------------------------------------ verify
    def verify(self, token: str) -> Identity:
        cfg = self.config
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise TokenRejected(f"malformed token: {exc}") from None
        if header.get("alg") not in cfg.algorithms:
            raise TokenRejected(f"algorithm {header.get('alg')!r} not allowed")
        try:
            key = self._key_resolver(token)
            claims = jwt.decode(
                token,
                key,
                algorithms=list(cfg.algorithms),
                audience=list(cfg.audiences),
                issuer=cfg.issuer,
                leeway=cfg.leeway_seconds,
                options={"require": ["exp", "iat", "iss", "aud"]},
            )
        except jwt.PyJWTError as exc:
            raise TokenRejected(f"{type(exc).__name__}: {exc}") from None

        granted = set(_scopes(claims))
        missing = [s for s in cfg.required_scopes if s not in granted]
        if missing:
            raise TokenRejected(f"missing required scope(s) {missing}")

        engineer_id = next(
            (str(claims[c]).strip() for c in cfg.identity_claims if str(claims.get(c) or "").strip()),
            "",
        )
        if not engineer_id:
            raise TokenRejected(f"token carries none of the identity claims {list(cfg.identity_claims)}")

        return Identity(engineer_id=engineer_id, adoms=self._adoms_for(claims))

    def _adoms_for(self, claims: dict) -> frozenset[str]:
        if not self.adom_restriction:
            return frozenset({"*"})
        values = claims.get(self.config.adom_claim) or []
        if isinstance(values, str):
            values = values.split()
        adoms: set[str] = set()
        for value in values:
            adoms.update(self.config.adom_map.get(str(value), ()))
        return frozenset({"*"}) if "*" in adoms else frozenset(adoms)

    # ------------------------------------------------------------ discovery
    def protected_resource_metadata(self) -> dict:
        """RFC 9728 document telling MCP clients where engineers sign in."""
        doc: dict = {
            "resource": self.config.resource,
            "authorization_servers": [self.config.authorization_server],
            "bearer_methods_supported": ["header"],
            "resource_name": "4tAnalyst",
        }
        if self.config.required_scopes:
            doc["scopes_supported"] = list(self.config.required_scopes)
        return doc

    def metadata_url(self) -> str:
        """Absolute URL of the metadata document, for WWW-Authenticate."""
        scheme_host, _, path = self.config.resource.partition("://")[2].partition("/")
        base = "https://" + scheme_host
        return base + METADATA_PATH + (("/" + path.strip("/")) if path.strip("/") else "")

    def www_authenticate(self) -> bytes:
        value = f'Bearer resource_metadata="{self.metadata_url()}"'
        if self.config.required_scopes:
            value += f', scope="{" ".join(self.config.required_scopes)}"'
        return value.encode("latin-1")


def _scopes(claims: dict) -> list[str]:
    """Scopes from `scp` (Entra, space-delimited) or `scope` (RFC 9068)."""
    out: list[str] = []
    for key in ("scp", "scope"):
        value = claims.get(key)
        if isinstance(value, str):
            out.extend(value.split())
        elif isinstance(value, list):
            out.extend(str(v) for v in value)
    return out


def looks_like_jwt(token: str) -> bool:
    """Cheap pre-check so static hex tokens never reach the JWT parser."""
    parts = token.split(".")
    return len(parts) == 3 and all(parts)
