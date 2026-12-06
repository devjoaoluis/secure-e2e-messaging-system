"""TP4 — integração TLS 1.3 + autenticação OIDC + handshake/E2E do TP3."""
import asyncio
import ssl

import pytest

from client.client import AuthenticationError, SecureMessagingClient
from common.crypto import generate_self_signed_rsa_cert
from common.tls import create_client_ssl_context, create_server_ssl_context
from server.server import RelayServer
from tests.tp4_helpers import FakeGoogle, make_tls_files

HOST = "localhost"


@pytest.fixture(scope="module")
def tls_files(tmp_path_factory):
    return make_tls_files(tmp_path_factory.mktemp("tls"), HOST)


@pytest.fixture(scope="module")
def rsa_material():
    sk, _, cert_pem = generate_self_signed_rsa_cert(key_size=2048)
    return sk, cert_pem


def _server(tls_files, rsa_material, google=None, tls=True, **kw):
    ca, cert, key = tls_files
    sk, cert_pem = rsa_material
    return RelayServer(
        host="127.0.0.1", port=0, rsa_private_key=sk, cert_bytes=cert_pem,
        ssl_context=create_server_ssl_context(cert, key) if tls else None,
        id_token_validator=google.validator() if google else None, **kw,
    )


def _client(server, tls_files, rsa_material, token=None, nonce="n-123", ctx=None, hostname=HOST, on_message=None):
    ca, _, _ = tls_files
    return SecureMessagingClient(
        "127.0.0.1", server.port, pinned_cert_bytes=rsa_material[1], on_message=on_message,
        ssl_context=ctx if ctx is not None else create_client_ssl_context(ca),
        server_hostname=hostname, id_token=token, auth_nonce=nonce,
    )


async def _wait_for_peer(client, peer_id):
    for _ in range(100):
        if peer_id in client.session.peers:
            return
        await asyncio.sleep(0.02)
    raise AssertionError("peer key never arrived")


def test_tls13_auth_and_e2e_message_roundtrip(tls_files, rsa_material):
    async def run():
        google = FakeGoogle()
        server = _server(tls_files, rsa_material, google)
        await server.start()
        inbox = []
        alice = _client(server, tls_files, rsa_material, google.token(sub="alice", email="alice@gmail.com"))
        bob = _client(server, tls_files, rsa_material, google.token(sub="bob", email="bob@gmail.com"),
                      on_message=lambda s, p: inbox.append((s, p)))
        try:
            await alice.connect_and_handshake(); alice.start_background_receiver()
            await bob.connect_and_handshake(); bob.start_background_receiver()
            await _wait_for_peer(alice, bob.client_id)
            await _wait_for_peer(bob, alice.client_id)

            ssl_obj = alice._writer.get_extra_info("ssl_object")
            assert ssl_obj.version() == "TLSv1.3"
            assert alice.auth["email"] == "alice@gmail.com" and alice.auth["google_sub"] == "alice"

            await alice.send_message(bob.client_id, "oi bob")
            for _ in range(100):
                if inbox: break
                await asyncio.sleep(0.02)
            assert inbox == [(alice.client_id, b"oi bob")]

            # identidade registrada na tabela de sessões do servidor (seção 5.1 do TP4)
            sess = server.session_store.get_session(alice.client_id)
            assert (sess.google_sub, sess.email) == ("alice", "alice@gmail.com")
        finally:
            await asyncio.gather(alice.close(), bob.close()); await server.stop()
    asyncio.run(run())


def test_unauthenticated_client_is_rejected(tls_files, rsa_material):
    async def run():
        server = _server(tls_files, rsa_material, FakeGoogle())
        await server.start()
        anon = _client(server, tls_files, rsa_material, token=None)
        try:
            with pytest.raises(Exception):
                await asyncio.wait_for(anon.connect_and_handshake(), 5)
            await asyncio.sleep(0.1)
            assert server.session_store.sessions == {}
        finally:
            await anon.close(); await server.stop()
    asyncio.run(run())


@pytest.mark.parametrize("case", ["expired", "wrong_aud", "forged_signature", "bad_nonce", "unverified_email"])
def test_invalid_tokens_are_rejected(tls_files, rsa_material, case):
    import time
    from cryptography.hazmat.primitives.asymmetric import rsa
    async def run():
        google = FakeGoogle()
        now = int(time.time())
        token = {
            "expired": lambda: google.token(iat=now - 7200, exp=now - 3600),
            "wrong_aud": lambda: google.token(aud="outro"),
            "forged_signature": lambda: google.token(key=rsa.generate_private_key(public_exponent=65537, key_size=2048)),
            "bad_nonce": lambda: google.token(nonce="outro"),
            "unverified_email": lambda: google.token(email_verified=False),
        }[case]()
        server = _server(tls_files, rsa_material, google)
        await server.start()
        c = _client(server, tls_files, rsa_material, token)
        try:
            with pytest.raises(AuthenticationError):
                await c.connect_and_handshake()
            assert server.session_store.sessions == {}
        finally:
            await c.close(); await server.stop()
    asyncio.run(run())


def test_per_user_connection_limit(tls_files, rsa_material):
    async def run():
        google = FakeGoogle()
        server = _server(tls_files, rsa_material, google, max_sessions_per_user=1)
        await server.start()
        tok = lambda: google.token(sub="same-user")
        c1, c2 = _client(server, tls_files, rsa_material, tok()), _client(server, tls_files, rsa_material, tok())
        try:
            await c1.connect_and_handshake()
            with pytest.raises(AuthenticationError, match="too many"):
                await c2.connect_and_handshake()
        finally:
            await asyncio.gather(c1.close(), c2.close()); await server.stop()
    asyncio.run(run())


def test_client_refuses_tls12(tls_files, rsa_material):
    async def run():
        google = FakeGoogle()
        server = _server(tls_files, rsa_material, google)
        await server.start()
        ctx = ssl.create_default_context(cafile=str(tls_files[0]))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2   # cliente antigo só fala 1.2
        c = _client(server, tls_files, rsa_material, google.token(), ctx=ctx)
        try:
            with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
                await c.connect_and_handshake()
        finally:
            await c.close(); await server.stop()
    asyncio.run(run())


def test_client_rejects_wrong_hostname(tls_files, rsa_material):
    async def run():
        google = FakeGoogle()
        server = _server(tls_files, rsa_material, google)
        await server.start()
        c = _client(server, tls_files, rsa_material, google.token(), hostname="evil.example.com")
        try:
            with pytest.raises(ssl.SSLCertVerificationError):
                await c.connect_and_handshake()
        finally:
            await c.close(); await server.stop()
    asyncio.run(run())


def test_client_rejects_untrusted_ca(tls_files, rsa_material, tmp_path):
    async def run():
        google = FakeGoogle()
        server = _server(tls_files, rsa_material, google)
        await server.start()
        other_ca, _, _ = make_tls_files(tmp_path, HOST)  # CA diferente da do servidor
        c = _client(server, tls_files, rsa_material, google.token(), ctx=create_client_ssl_context(other_ca))
        try:
            with pytest.raises(ssl.SSLCertVerificationError):
                await c.connect_and_handshake()
        finally:
            await c.close(); await server.stop()
    asyncio.run(run())


def test_plaintext_client_cannot_talk_to_tls_server(tls_files, rsa_material):
    async def run():
        server = _server(tls_files, rsa_material, FakeGoogle())
        await server.start()
        plain = SecureMessagingClient("127.0.0.1", server.port, pinned_cert_bytes=rsa_material[1])
        try:
            with pytest.raises(Exception):
                await asyncio.wait_for(plain.connect_and_handshake(), 5)
            assert server.session_store.sessions == {}
        finally:
            await plain.close(); await server.stop()
    asyncio.run(run())


def test_tls_hides_metadata_from_a_sniffer(tls_files, rsa_material):
    """Um proxy 'espião' no meio: sem TLS vê client_id e pk_C; com TLS não vê nada disso."""
    async def sniff(use_tls):
        google = FakeGoogle()
        server = _server(tls_files, rsa_material, google if use_tls else None, tls=use_tls)
        await server.start()
        captured = bytearray()

        async def pipe(r, w, record):
            try:
                while data := await r.read(4096):
                    if record: captured.extend(data)
                    w.write(data); await w.drain()
            except Exception:
                pass
            finally:
                w.close()

        async def on_conn(cr, cw):
            sr, sw = await asyncio.open_connection("127.0.0.1", server.port)
            await asyncio.gather(pipe(cr, sw, True), pipe(sr, cw, False))

        proxy = await asyncio.start_server(on_conn, "127.0.0.1", 0)
        pport = proxy.sockets[0].getsockname()[1]
        ca, _, _ = tls_files
        c = SecureMessagingClient(
            "127.0.0.1", pport, pinned_cert_bytes=rsa_material[1],
            ssl_context=create_client_ssl_context(ca) if use_tls else None, server_hostname=HOST,
            id_token=google.token() if use_tls else None, auth_nonce="n-123",
        )
        try:
            await c.connect_and_handshake()
            await asyncio.sleep(0.1)
            return bytes(captured), c.client_id, c.session.pk_client
        finally:
            await c.close(); proxy.close(); await server.stop()

    async def run():
        plain, cid, pk = await sniff(False)
        assert cid in plain and pk in plain          # sem TLS: metadados expostos
        secure, cid, pk = await sniff(True)
        assert cid not in secure and pk not in secure  # com TLS: nada legível
    asyncio.run(run())
