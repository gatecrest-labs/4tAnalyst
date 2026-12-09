"""
Per-engineer sign-in (server.oidc): token validation, ADOM mapping, the
bearer middleware's OIDC path, RFC 9728 discovery, and the feedback audit
identity. Tokens are signed with throwaway keys generated per test run; the
verifier's key_resolver hook stands in for the provider's JWKS, so nothing
touches the network.
"""

import asyncio
import json
import sys
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).parent.parent))

from fwanalyst_server.auth import AuthConfigError, require_bearer
from fwanalyst_server.context import allowed_adoms_var, engineer_id_var, token_label_var
from fwanalyst_server.oidc import (
    OIDCConfig,
    OIDCConfigError,
    OIDCVerifier,
    TokenRejected,
    looks_like_jwt,
)

ISSUER = "https://login.example.com/tenant-1/v2.0"
RESOURCE = "https://4tanalyst.example.com/mcp"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _creds(**oidc_overrides) -> dict:
    oidc = {
        "issuer": ISSUER,
        "resource": RESOURCE,
        "jwks_uri": "https://login.example.com/tenant-1/discovery/v2.0/keys",
        "required_scopes": ["mcp.access"],
        "adom_claim": "roles",
        "adom_map": {"FW.OT": ["OT-ADOM"], "FW.Gas": ["GAS-ADOM", "OT-ADOM"], "FW.Admin": ["*"]},
    }
    oidc.update(oidc_overrides)
    return {"server": {"adom_restriction": True, "oidc": oidc}}


def _verifier(creds=None, adom_restriction=True) -> OIDCVerifier:
    config = OIDCConfig.from_creds(creds or _creds())
    return OIDCVerifier(config, adom_restriction=adom_restriction,
                        key_resolver=lambda _token: _KEY.public_key())


def _token(key=_KEY, alg="RS256", **claim_overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": RESOURCE,
        "iat": now,
        "nbf": now,
        "exp": now + 3600,
        "preferred_username": "jdoe@example.com",
        "scp": "mcp.access",
        "roles": ["FW.OT"],
    }
    claims.update(claim_overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=alg)


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

def test_absent_config_is_off():
    assert OIDCConfig.from_creds({}) is None
    assert OIDCConfig.from_creds({"server": {"oidc": {}}}) is None


def test_missing_issuer_refuses():
    with pytest.raises(OIDCConfigError, match="issuer"):
        OIDCConfig.from_creds(_creds(issuer=""))


def test_plain_http_issuer_refuses():
    with pytest.raises(OIDCConfigError, match="https"):
        OIDCConfig.from_creds(_creds(issuer="http://login.example.com/t/v2.0"))


@pytest.mark.parametrize("alg", ["HS256", "none"])
def test_symmetric_or_none_algorithms_refused(alg):
    with pytest.raises(OIDCConfigError, match="not allowed"):
        OIDCConfig.from_creds(_creds(algorithms=[alg]))


def test_audience_defaults_to_resource():
    assert OIDCConfig.from_creds(_creds()).audiences == (RESOURCE,)


# ---------------------------------------------------------------------------
# Token validation
# ---------------------------------------------------------------------------

def test_valid_token_gives_identity_and_adoms():
    identity = _verifier().verify(_token(roles=["FW.Gas"]))
    assert identity.engineer_id == "jdoe@example.com"
    assert identity.adoms == {"GAS-ADOM", "OT-ADOM"}


def test_admin_role_maps_to_full_access():
    assert _verifier().verify(_token(roles=["FW.OT", "FW.Admin"])).adoms == {"*"}


def test_unmapped_role_gets_no_adoms_not_full_access():
    assert _verifier().verify(_token(roles=["Something.Else"])).adoms == frozenset()


def test_adom_restriction_off_gives_full_access():
    assert _verifier(adom_restriction=False).verify(_token(roles=[])).adoms == {"*"}


def test_group_claim_as_space_delimited_string():
    v = _verifier(_creds(adom_claim="groups", adom_map={"g-ot": ["OT-ADOM"]}))
    assert v.verify(_token(groups="g-ot g-other")).adoms == {"OT-ADOM"}


@pytest.mark.parametrize("overrides", [
    {"iss": "https://evil.example.com/v2.0"},
    {"aud": "api://some-other-app"},
    {"exp": int(time.time()) - 3600},
    {"scp": "User.Read"},
    {"scp": None},
    {"preferred_username": None, "upn": None, "email": None, "oid": None, "sub": None},
])
def test_bad_claims_rejected(overrides):
    with pytest.raises(TokenRejected):
        _verifier().verify(_token(**overrides))


def test_wrong_signing_key_rejected():
    with pytest.raises(TokenRejected):
        _verifier().verify(_token(key=_OTHER_KEY))


def test_hs256_header_rejected_before_any_key_use():
    # Alg-confusion attempt: an HS256 token hoping to be checked with the RSA
    # public key as an HMAC secret. Refused on the header's alg alone.
    header = jwt.utils.base64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = jwt.utils.base64url_encode(json.dumps({"iss": ISSUER, "aud": RESOURCE}).encode())
    forged = b".".join([header, body, b"c2ln"]).decode()
    with pytest.raises(TokenRejected, match="not allowed"):
        _verifier().verify(forged)


def test_scope_claim_rfc9068_form_accepted():
    assert _verifier().verify(_token(scp=None, scope="openid mcp.access")).engineer_id


def test_looks_like_jwt():
    assert looks_like_jwt(_token())
    assert not looks_like_jwt("a1b2c3d4" * 8)
    assert not looks_like_jwt("a..b")


# ---------------------------------------------------------------------------
# Discovery (RFC 9728)
# ---------------------------------------------------------------------------

def test_metadata_document():
    doc = _verifier().protected_resource_metadata()
    assert doc["resource"] == RESOURCE
    assert doc["authorization_servers"] == [ISSUER]
    assert doc["scopes_supported"] == ["mcp.access"]


def test_metadata_url_includes_resource_path():
    assert _verifier().metadata_url() == (
        "https://4tanalyst.example.com/.well-known/oauth-protected-resource/mcp"
    )


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------

def _capture_app(seen: dict):
    async def app(scope, receive, send):
        seen["adoms"] = allowed_adoms_var.get(None)
        seen["label"] = token_label_var.get()
        seen["engineer"] = engineer_id_var.get()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
    return app


def _call(app, headers, method="POST", path="/mcp"):
    sent = []

    async def send(msg):
        sent.append(msg)

    async def receive():
        return {"type": "http.request", "body": b""}

    scope = {"type": "http", "method": method, "path": path, "headers": headers}
    asyncio.run(app(scope, receive, send))
    return sent


def _bearer(value: str):
    return [(b"authorization", f"Bearer {value}".encode())]


def test_middleware_oidc_token_sets_identity():
    seen: dict = {}
    app = require_bearer(_capture_app(seen), "static-secret", _creds(), oidc=_verifier())
    sent = _call(app, _bearer(_token(roles=["FW.OT"])))
    assert sent[0]["status"] == 200
    assert seen == {"adoms": {"OT-ADOM"}, "label": "jdoe@example.com",
                    "engineer": "jdoe@example.com"}


def test_middleware_bad_oidc_token_401_with_discovery_header():
    app = require_bearer(_capture_app({}), "static-secret", _creds(), oidc=_verifier())
    sent = _call(app, _bearer(_token(key=_OTHER_KEY)))
    assert sent[0]["status"] == 401
    challenge = dict(sent[0]["headers"])[b"www-authenticate"].decode()
    assert 'resource_metadata="https://4tanalyst.example.com/.well-known/oauth-protected-resource/mcp"' in challenge
    assert 'scope="mcp.access"' in challenge


def test_middleware_static_token_still_works_during_transition():
    seen: dict = {}
    app = require_bearer(_capture_app(seen), "static-secret", _creds(), oidc=_verifier())
    assert _call(app, _bearer("static-secret"))[0]["status"] == 200
    assert seen["engineer"] is None and seen["label"] == "admin"


def test_middleware_static_tokens_can_be_turned_off():
    creds = _creds(allow_static_tokens=False)
    app = require_bearer(_capture_app({}), "", creds, oidc=_verifier(creds))
    assert _call(app, _bearer("static-secret"))[0]["status"] == 401
    assert _call(app, _bearer(_token()))[0]["status"] == 200


def test_static_only_still_requires_a_token():
    with pytest.raises(AuthConfigError):
        require_bearer(_capture_app({}), "", _creds(), oidc=_verifier())


def test_metadata_served_without_auth():
    app = require_bearer(_capture_app({}), "static-secret", _creds(), oidc=_verifier())
    for path in ("/.well-known/oauth-protected-resource",
                 "/.well-known/oauth-protected-resource/mcp"):
        sent = _call(app, [], method="GET", path=path)
        assert sent[0]["status"] == 200
        assert json.loads(sent[1]["body"])["resource"] == RESOURCE


def test_metadata_not_served_when_oidc_off():
    app = require_bearer(_capture_app({}), "static-secret")
    sent = _call(app, [], method="GET", path="/.well-known/oauth-protected-resource")
    assert sent[0]["status"] == 401


def test_context_reset_after_request():
    app = require_bearer(_capture_app({}), "static-secret", _creds(), oidc=_verifier())
    _call(app, _bearer(_token()))
    assert engineer_id_var.get() is None


# ---------------------------------------------------------------------------
# Feedback audit identity
# ---------------------------------------------------------------------------

def test_feedback_records_signed_in_identity(tmp_path, monkeypatch):
    monkeypatch.setenv("FEEDBACK_DB", str(tmp_path / "feedback.db"))
    from feedback_mcp import server as fb
    fb._get_store.cache_clear()

    token = engineer_id_var.set("jdoe@example.com")
    try:
        result = fb.record_feedback(
            request_id="RITM0000001",
            recommendation_id="rule-1",
            engineer_id="someone-else",
            decision="ACCEPTED",
            recommendation_json=json.dumps({"src_zone": "A", "dst_zone": "B", "service": "443"}),
        )
    finally:
        engineer_id_var.reset(token)
    assert result["engineer_id"] == "jdoe@example.com"
    rows = fb._get_store().get_audit_log(engineer_id="jdoe@example.com")
    fb._get_store.cache_clear()
    assert rows, "audit log should carry the signed-in identity"


def test_feedback_keeps_supplied_id_without_sign_in():
    from feedback_mcp import server as fb
    assert fb._authenticated_engineer("jdoe") == "jdoe"


def test_startup_refuses_broken_oidc_config():
    from fwanalyst_server.__main__ import _oidc_verifier
    assert _oidc_verifier({}) is None
    with pytest.raises(SystemExit, match="server.oidc is unusable"):
        _oidc_verifier({"server": {"oidc": {"issuer": "http://plain", "resource": RESOURCE}}})
