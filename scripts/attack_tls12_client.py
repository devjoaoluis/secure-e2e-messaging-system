"""Demonstração 6: Cliente forçando TLS 1.2 contra o RelayServer (TCP + E2E)."""

from __future__ import annotations

import asyncio
import logging
import ssl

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


async def run_demo(argv: list[str] | None = None) -> bool:
    args = parse_demo_args("Demonstração de Cliente TLS 1.2 contra o RelayServer", argv)
    logging.getLogger("e2e").setLevel(logging.CRITICAL)

    print_banner(
        "ATAQUE / SONDAGEM 6: CLIENTE FORÇANDO TLS 1.2",
        "Objetivo: tentar negociar handshake TLS 1.2 contra o servidor e observar a rejeição imediata.",
    )
    print_info(
        "Nota de arquitetura: o RelayServer usa TCP puro com criptografia E2E na camada de aplicação "
        "(RSA-PSS + X25519 + AES-128-GCM) e framing de 4 bytes, não um listener TLS 1.2/1.3."
    )

    async with open_demo_environment(args) as ctx:
        bob_inbox: list[tuple[bytes, bytes]] = []
        alice, bob = await setup_alice_and_bob(ctx, bob_inbox=bob_inbox)

        try:
            print_step("1", "Alice e Bob conectados com protocolo E2E nativo sobre TCP.")

            tls12_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            tls12_ctx.check_hostname = False
            tls12_ctx.verify_mode = ssl.CERT_NONE
            tls12_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            tls12_ctx.maximum_version = ssl.TLSVersion.TLSv1_2

            print_attack(
                f"Iniciando conexão com SSLContext restrito a TLS 1.2 para {ctx.host}:{ctx.port}..."
            )
            print_info(
                "O registro TLS 1.2 ClientHello começa com bytes 0x16 0x03 0x01 ..., interpretados "
                "pelo framing de 4 bytes como tamanho > 369 MB (acima do limite de 65.536 B)."
            )

            rejected_exc: Exception | None = None
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ctx.host, ctx.port, ssl=tls12_ctx),
                    timeout=3.0,
                )
                writer.close()
                await writer.wait_closed()
            except (ssl.SSLError, ConnectionResetError, BrokenPipeError, EOFError, OSError) as exc:
                rejected_exc = exc

            assert rejected_exc is not None, "Conexão TLS 1.2 não deveria completar handshake com RelayServer."
            exc_detail = str(rejected_exc) or "conexão encerrada pelo servidor durante o ClientHello TLS 1.2"
            print_blocked(
                f"Conexão TLS 1.2 rejeitada e encerrada pelo servidor ({type(rejected_exc).__name__}: {exc_detail})."
            )

            # Confirma que clientes nativos seguem operacionais
            msg = "Clientes E2E seguem ativos apos sondagem TLS 1.2"
            await alice.send_message(bob.client_id, msg)
            for _ in range(30):
                if bob_inbox:
                    break
                await asyncio.sleep(0.02)

            assert bob_inbox == [(alice.client_id, msg.encode("utf-8"))]
            print_ok(f"Disponibilidade confirmada: Bob recebeu '{bob_inbox[0][1].decode()}'.")
            return True
        finally:
            await asyncio.gather(alice.close(), bob.close())


def main(argv: list[str] | None = None) -> int:
    ok = asyncio.run(run_demo(argv))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
