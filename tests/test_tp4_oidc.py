"""TP4 — validação do ID Token OIDC: cada ataque/erro deve ser REJEITADO."""
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from client.oidc_login import build_auth_url, generate_pkce, pkce_challenge
from common.oidc import OIDCError
from tests.tp4_helpers import CLIENT_ID, FakeGoogle


@pytest.fixture
def google():
    return FakeGoogle()


def test_valid_token_returns_identity(google):
    ident = google.validator().validate(google.token(), expected_nonce="n-123")
    assert ident.sub == "1234567890" and ident.email == "aluno@gmail.com" and ident.email_verified


def test_issuer_without_scheme_is_accepted(google):
    google.validator().validate(google.token(iss="accounts.google.com"), expected_nonce="n-123")


def test_expired_token_rejected(google):
    now = int(time.time())
    with pytest.raises(OIDCError, match="expired"):
        google.validator().validate(google.token(iat=now - 7200, exp=now - 3600))


def test_wrong_audience_rejected(google):
    with pytest.raises(OIDCError, match="audience"):
        google.validator().validate(google.token(aud="outro-app.apps.googleusercontent.com"))


def test_wrong_issuer_rejected(google):
    with pytest.raises(OIDCError, match="issuer"):
        google.validator().validate(google.token(iss="https://evil.example.com"))


def test_token_signed_with_other_key_rejected(google):
    attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(OIDCError, match="signature"):
        google.validator().validate(google.token(key=attacker))


def test_alg_none_rejected(google):
    forged = jwt.encode({"iss": "https://accounts.google.com", "aud": CLIENT_ID, "sub": "1",
                         "iat": int(time.time()), "exp": int(time.time()) + 600,
                         "email": "x@gmail.com", "email_verified": True}, key=None, algorithm="none")
    with pytest.raises(OIDCError):
        google.validator().validate(forged)


def test_hs256_key_confusion_rejected(google):
    # Atacante assina com HS256 usando algo conhecido: o validador só aceita RS256.
    forged = jwt.encode({"iss": "https://accounts.google.com", "aud": CLIENT_ID, "sub": "1",
                         "iat": int(time.time()), "exp": int(time.time()) + 600,
                         "email": "x@gmail.com", "email_verified": True}, key="segredo", algorithm="HS256")
    with pytest.raises(OIDCError):
        google.validator().validate(forged)


def test_token_too_old_rejected(google):
    now = int(time.time())
    with pytest.raises(OIDCError, match="too old"):
        google.validator(max_age_seconds=600).validate(google.token(iat=now - 1800, exp=now + 1800))


def test_iat_in_the_future_rejected(google):
    now = int(time.time())
    with pytest.raises(OIDCError):
        google.validator().validate(google.token(iat=now + 3600, exp=now + 7200))


def test_nonce_mismatch_rejected(google):
    with pytest.raises(OIDCError, match="nonce"):
        google.validator().validate(google.token(), expected_nonce="outro-nonce")


def test_unverified_email_rejected(google):
    with pytest.raises(OIDCError, match="verified"):
        google.validator().validate(google.token(email_verified=False), expected_nonce="n-123")


def test_missing_email_rejected(google):
    with pytest.raises(OIDCError, match="email"):
        google.validator().validate(google.token(email=None), expected_nonce="n-123")


def test_domain_policy(google):
    v = google.validator(allowed_email_domains=["ufc.br"])
    with pytest.raises(OIDCError, match="domain"):
        v.validate(google.token(), expected_nonce="n-123")
    assert v.validate(google.token(email="a@ufc.br"), expected_nonce="n-123").email == "a@ufc.br"


@pytest.mark.parametrize("garbage", ["", "abc", "a.b", "....", None, 123])
def test_malformed_token_rejected(google, garbage):
    with pytest.raises(OIDCError):
        google.validator().validate(garbage)


def test_pkce_matches_rfc7636_test_vector():
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert pkce_challenge(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_auth_url_uses_pkce_s256_scopes_state_nonce():
    verifier, challenge = generate_pkce()
    assert len(verifier) >= 43 and pkce_challenge(verifier) == challenge
    url = build_auth_url("cid", "http://127.0.0.1:1234", "st", "no", challenge)
    for part in ("response_type=code", "code_challenge_method=S256", "scope=openid+email+profile",
                 "state=st", "nonce=no", f"code_challenge={challenge}"):
        assert part in url
