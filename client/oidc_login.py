"""Login com Google: OAuth 2.0 Authorization Code + PKCE (S256) com redirect em loopback.

Fluxo (aplicativo "Desktop" do Google):
  1. gera code_verifier/code_challenge (PKCE), state e nonce aleatórios;
  2. abre o navegador em accounts.google.com com scope "openid email profile";
  3. recebe o `code` em http://127.0.0.1:<porta>/ e confere o `state` (anti-CSRF);
  4. troca code + code_verifier por tokens em oauth2.googleapis.com/token (HTTPS);
  5. valida o ID Token (assinatura JWKS, iss, aud, exp, iat, nonce, email_verified).
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import secrets
import threading
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass

from common.oidc import GoogleJWKSKeyProvider, Identity, IdTokenValidator, OIDCError

AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
SCOPES = "openid email profile"


@dataclass(frozen=True)
class LoginResult:
    id_token: str
    nonce: str
    identity: Identity


def generate_pkce() -> tuple[str, str]:
    """Retorna (code_verifier, code_challenge) conforme RFC 7636 (método S256)."""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(64)).rstrip(b"=").decode("ascii")
    return verifier, pkce_challenge(verifier)


def pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def build_auth_url(client_id: str, redirect_uri: str, state: str, nonce: str, code_challenge: str) -> str:
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": SCOPES,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    return f"{AUTH_ENDPOINT}?{urllib.parse.urlencode(params)}"


class _CallbackHandler(http.server.BaseHTTPRequestHandler):
    result: dict[str, str] = {}
    done = threading.Event()

    def do_GET(self) -> None:  # noqa: N802 (nome exigido pelo http.server)
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if "code" in query or "error" in query:
            type(self).result = {k: v[0] for k, v in query.items()}
            type(self).done.set()
            body = "<h3>Login concluído. Pode fechar esta aba e voltar ao terminal.</h3>"
        else:
            body = "<h3>Aguardando login...</h3>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, *args) -> None:  # silencia o log (a URL contém o code)
        return


def exchange_code(client_id: str, client_secret: str, code: str, redirect_uri: str, verifier: str) -> dict:
    data = urllib.parse.urlencode(
        {
            "code": code,
            "client_id": client_id,
            # Para clientes "Desktop" o Google exige o client_secret no endpoint de token,
            # mesmo com PKCE (ele não é tratado como segredo de verdade nesse tipo de app).
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
            "code_verifier": verifier,
        }
    ).encode("ascii")
    req = urllib.request.Request(TOKEN_ENDPOINT, data=data, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise OIDCError(f"token endpoint returned HTTP {exc.code}") from exc


def google_login(client_id: str, client_secret: str, timeout: float = 180.0) -> LoginResult:
    verifier, challenge = generate_pkce()
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)

    _CallbackHandler.result = {}
    _CallbackHandler.done.clear()
    httpd = http.server.HTTPServer(("127.0.0.1", 0), _CallbackHandler)
    redirect_uri = f"http://127.0.0.1:{httpd.server_port}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        url = build_auth_url(client_id, redirect_uri, state, nonce, challenge)
        print("Abrindo o navegador para login Google. Se não abrir, acesse:\n" + url + "\n")
        webbrowser.open(url)
        if not _CallbackHandler.done.wait(timeout):
            raise OIDCError("login timed out")
    finally:
        httpd.shutdown()
        httpd.server_close()

    result = _CallbackHandler.result
    if "error" in result:
        raise OIDCError(f"authorization error: {result['error']}")
    if not secrets.compare_digest(result.get("state", ""), state):
        raise OIDCError("state mismatch (possible CSRF)")

    tokens = exchange_code(client_id, client_secret, result["code"], redirect_uri, verifier)
    id_token = tokens.get("id_token")
    if not id_token:
        raise OIDCError("no id_token in token response")

    validator = IdTokenValidator(client_id, GoogleJWKSKeyProvider())
    identity = validator.validate(id_token, expected_nonce=nonce)
    return LoginResult(id_token=id_token, nonce=nonce, identity=identity)
