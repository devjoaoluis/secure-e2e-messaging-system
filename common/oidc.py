"""Validação de ID Token OpenID Connect (Google) — usada pelo servidor e pelo cliente.

Checagens feitas (TP4, seção 3.2):
  - assinatura RS256 contra as chaves públicas (JWKS) do emissor;
  - exp (expiração), iat (não pode ser do futuro nem velho demais);
  - iss  = accounts.google.com ou https://accounts.google.com;
  - aud  = client_id da aplicação registrada no Google;
  - nonce (quando esperado);
  - email_verified = true antes de confiar no e-mail;
  - política opcional de domínios de e-mail autorizados.
"""
from __future__ import annotations

from dataclasses import dataclass
import secrets
import time
from typing import Any, Iterable, Protocol

import jwt

GOOGLE_ISSUERS = ("https://accounts.google.com", "accounts.google.com")
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
DEFAULT_MAX_TOKEN_AGE_SECONDS = 600
CLOCK_LEEWAY_SECONDS = 30


class OIDCError(Exception):
    """Falha de autenticação OIDC. A mensagem é segura para log (nunca contém o token)."""


@dataclass(frozen=True)
class Identity:
    sub: str
    email: str
    email_verified: bool
    name: str | None = None


class SigningKeyProvider(Protocol):
    def get_signing_key(self, token: str) -> Any:  # devolve a chave pública do emissor
        ...


class GoogleJWKSKeyProvider:
    """Busca (e mantém em cache) as chaves públicas do Google pela URL JWKS."""

    def __init__(self, jwks_url: str = GOOGLE_JWKS_URL) -> None:
        self._client = jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=3600)

    def get_signing_key(self, token: str) -> Any:
        try:
            return self._client.get_signing_key_from_jwt(token).key
        except jwt.PyJWTError as exc:
            raise OIDCError(f"signing key not found / JWKS unavailable: {type(exc).__name__}") from exc


class IdTokenValidator:
    def __init__(
        self,
        client_id: str,
        key_provider: SigningKeyProvider,
        issuers: Iterable[str] = GOOGLE_ISSUERS,
        max_age_seconds: int = DEFAULT_MAX_TOKEN_AGE_SECONDS,
        allowed_email_domains: Iterable[str] | None = None,
    ) -> None:
        if not client_id:
            raise ValueError("client_id (Google OIDC) is required.")
        self.client_id = client_id
        self.key_provider = key_provider
        self.issuers = tuple(issuers)
        self.max_age_seconds = max_age_seconds
        self.allowed_email_domains = (
            {d.lower() for d in allowed_email_domains} if allowed_email_domains else None
        )

    def validate(self, id_token: str, expected_nonce: str | None = None) -> Identity:
        if not isinstance(id_token, str) or id_token.count(".") != 2:
            raise OIDCError("malformed ID token")

        key = self.key_provider.get_signing_key(id_token)
        try:
            claims = jwt.decode(
                id_token,
                key=key,
                algorithms=["RS256"],  # fixa o algoritmo: bloqueia 'none' e confusão HS256/RS256
                audience=self.client_id,
                leeway=CLOCK_LEEWAY_SECONDS,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise OIDCError("token expired (exp)") from exc
        except jwt.InvalidAudienceError as exc:
            raise OIDCError("wrong audience (aud)") from exc
        except jwt.InvalidIssuerError as exc:
            raise OIDCError("wrong issuer (iss)") from exc
        except jwt.InvalidSignatureError as exc:
            raise OIDCError("invalid signature") from exc
        except jwt.PyJWTError as exc:
            raise OIDCError(f"invalid token: {type(exc).__name__}") from exc

        # iss é conferido aqui (e não no PyJWT) porque o Google usa 2 formatos válidos.
        if claims.get("iss") not in self.issuers:
            raise OIDCError("wrong issuer (iss)")

        age = time.time() - float(claims["iat"])
        if age > self.max_age_seconds:
            raise OIDCError(f"token too old (iat, {int(age)}s > {self.max_age_seconds}s)")

        if expected_nonce is not None:
            token_nonce = claims.get("nonce")
            if not isinstance(token_nonce, str) or not secrets.compare_digest(token_nonce, expected_nonce):
                raise OIDCError("nonce mismatch")

        email = claims.get("email")
        if not email:
            raise OIDCError("email claim missing (scope 'email' not granted)")
        if claims.get("email_verified") is not True:
            raise OIDCError("email not verified by the identity provider")

        if self.allowed_email_domains is not None:
            domain = email.rsplit("@", 1)[-1].lower()
            if domain not in self.allowed_email_domains:
                raise OIDCError("email domain not authorized")

        return Identity(
            sub=str(claims["sub"]),
            email=str(email),
            email_verified=True,
            name=claims.get("name"),
        )
