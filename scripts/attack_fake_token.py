"""Demonstração 4: Ataque de Token / Credencial Falsa (Assinatura RSA-PSS, Spoofing de sender_id e Tag GCM)."""

from __future__ import annotations

import asyncio
import logging
import os

from cryptography.exceptions import InvalidTag

from client.client import SecureMessagingClient
from common.crypto import (
    CryptoError,
    generate_client_id,
    generate_self_signed_rsa_cert,
    generate_x25519_keypair,
    sign_server_handshake,
)
from common.protocol import (
    ClientHello,
    E2EFrame,
    ServerHello,
    read_tcp_frame,
    write_tcp_frame,
)
from scripts._demo_common import (
    open_demo_environment,
    parse_demo_args,
    print_attack,
    print_banner,
    print_blocked,
    print_info,
    print_ok,
    print_step,
    setup_alice_and_bob,
)


async def _start_rogue_server(
    pinned_cert_bytes: bytes,
    use_wrong_cert: bool,
) -> tuple[asyncio.AbstractServer, int]:
    """Servidor falso que tenta enganar o cliente com certificado ou assinatura RSA-PSS falsa."""
    rogue_sk, _, rogue_cert = generate_self_signed_rsa_cert(key_size=2048, common_name="RogueMITM")
    _, pk_server = generate_x25519_keypair()
    salt = os.urandom(16)

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_hello = await read_tcp_frame(reader)
            ch = ClientHello.unpack(raw_hello)
            if use_wrong_cert:
                sig = sign_server_handshake(rogue_sk, pk_server, ch.pk_client, ch.client_id, salt)
                cert_to_send = rogue_cert
            else:
                # Envia o certificado legítimo fixado, mas com assinatura forjada (bytes aleatórios)
                sig = b"\xfa" * 256
                cert_to_send = pinned_cert_bytes

            sh = ServerHello(
                pk_server=pk_server,
                salt=salt,
                cert_bytes=cert_to_send,
                signature=sig,
            )
            await write_tcp_frame(writer, sh.pack())
        except Exception:
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def run_demo(argv: list[str] | None = None) -> bool:
    args = parse_demo_args("Demonstração de Token / Credencial Falsa", argv)
    logging.getLogger("e2e").setLevel(logging.CRITICAL)

    print_banner(
        "ATAQUE 4: TOKEN / CREDENCIAL FALSA (RSA-PSS, SENDER SPOOFING E TAG GCM)",
        "Objetivo: tentar falsificar provas de autenticidade no handshake e no roteamento E2E.",
    )
    print_info(
        "Nota de arquitetura: este sistema não usa tokens JWT/HTTP; a autenticidade é garantida por "
        "certificado X.509 fixado + assinatura RSA-PSS e vínculo de sender_id + tag AES-128-GCM."
    )

    async with open_demo_environment(args) as ctx:
        # Vetor A1: Certificado falso apresentado no ServerHello (MITM)
        print_step("1", "Testando rejeição de certificado falso (MITM) contra o pinning do cliente.")
        rogue_srv1, rogue_port1 = await _start_rogue_server(ctx.cert_bytes, use_wrong_cert=True)
        try:
            victim = SecureMessagingClient("127.0.0.1", rogue_port1, pinned_cert_bytes=ctx.cert_bytes)
            print_attack("Servidor MITM enviou ServerHello assinado com outro certificado RSA.")
            try:
                await victim.connect_and_handshake()
                raise AssertionError("ERRO: cliente aceitou certificado não fixado!")
            except CryptoError as exc:
                print_blocked(f"Cliente abortou handshake: {exc}")
        finally:
            rogue_srv1.close()
            await rogue_srv1.wait_closed()

        # Vetor A2: Certificado correto mas assinatura RSA-PSS forjada (token criptográfico falso)
        print_step("2", "Testando rejeição de assinatura RSA-PSS forjada no ServerHello.")
        rogue_srv2, rogue_port2 = await _start_rogue_server(ctx.cert_bytes, use_wrong_cert=False)
        try:
            victim2 = SecureMessagingClient("127.0.0.1", rogue_port2, pinned_cert_bytes=ctx.cert_bytes)
            print_attack("Atacante enviou assinatura RSA-PSS falsa (0xFA * 256) no ServerHello.")
            try:
                await victim2.connect_and_handshake()
                raise AssertionError("ERRO: cliente aceitou assinatura RSA-PSS falsa!")
            except CryptoError as exc:
                print_blocked(f"Cliente abortou handshake: {exc}")
        finally:
            rogue_srv2.close()
            await rogue_srv2.wait_closed()

        # Vetor B e C: Spoofing de sender_id no relay e Tag GCM forjada
        bob_inbox: list[tuple[bytes, bytes]] = []
        alice, bob = await setup_alice_and_bob(ctx, bob_inbox=bob_inbox)
        eve = SecureMessagingClient(ctx.host, ctx.port, pinned_cert_bytes=ctx.cert_bytes)
        await eve.connect_and_handshake()
        eve.start_background_receiver()

        try:
            print_step("3", f"Atacante Eve ({eve.client_id_hex[:12]}) tenta falsificar identidade de Alice ({alice.client_id_hex[:12]}).")
            spoofed = E2EFrame(
                nonce=os.urandom(12),
                sender_id=alice.client_id,
                recipient_id=bob.client_id,
                seq_no=1,
                ciphertext=b"transferencia-forjada-como-alice",
                tag=b"\xbb" * 16,
            )
            print_attack("Eve enviou frame com sender_id=Alice para tentar se passar por ela no relay.")
            assert eve._writer is not None
            await write_tcp_frame(eve._writer, spoofed.pack())
            await asyncio.sleep(0.15)
            assert bob_inbox == [], "RelayServer não pode entregar frame com sender_id falsificado."
            print_blocked("RelayServer descartou o frame (sender_id != session.client_id autenticada).")

            print_step("4", "Atacante injeta frame com sender_id próprio mas tag AES-GCM forjada (0xAA * 16).")
            expected_iv_base = bytes(bob.session.get_peer(alice.client_id).iv_base_recv)
            forged_tag_frame = E2EFrame(
                nonce=expected_iv_base + (99).to_bytes(8, "big"),
                sender_id=alice.client_id,
                recipient_id=bob.client_id,
                seq_no=99,
                ciphertext=b"payload-com-tag-falsa",
                tag=b"\xaa" * 16,
            )
            try:
                bob.session.decrypt_frame(forged_tag_frame)
                raise AssertionError("ERRO: frame com tag forjada deveria falhar!")
            except InvalidTag:
                print_blocked("Bob rejeitou o frame imediatamente: InvalidTag (tag de autenticação falsa).")

            # Confirma fluxo normal
            await alice.send_message(bob.client_id, "Sessao valida preservada")
            for _ in range(30):
                if bob_inbox:
                    break
                await asyncio.sleep(0.02)
            assert bob_inbox == [(alice.client_id, b"Sessao valida preservada")]
            print_ok("Todas as falsificações foram bloqueadas e o canal Alice -> Bob segue íntegro.")
            return True
        finally:
            await asyncio.gather(alice.close(), bob.close(), eve.close())


def main(argv: list[str] | None = None) -> int:
    ok = asyncio.run(run_demo(argv))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
