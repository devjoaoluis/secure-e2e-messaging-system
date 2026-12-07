"""Demonstração 5: Cliente sem Login / sem Handshake tentando enviar mensagens diretamente."""

from __future__ import annotations

import asyncio
import logging
import os

from common.crypto import generate_client_id
from common.protocol import E2EFrame, write_tcp_frame
from scripts._demo_common import (
    open_demo_environment,
    parse_demo_args,
    print_attack,
    print_banner,
    print_blocked,
    print_ok,
    print_step,
    setup_alice_and_bob,
)


async def _wait_closed(reader: asyncio.StreamReader, timeout: float = 2.0) -> bool:
    try:
        data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        return data == b""
    except (ConnectionResetError, BrokenPipeError, EOFError):
        return True
    except asyncio.TimeoutError:
        return False


async def run_demo(argv: list[str] | None = None) -> bool:
    args = parse_demo_args("Demonstração de Cliente sem Login / Handshake", argv)
    logging.getLogger("e2e").setLevel(logging.CRITICAL)

    print_banner(
        "ATAQUE 5: CLIENTE SEM LOGIN / SEM HANDSHAKE (BYPASS DE REGISTRO)",
        "Objetivo: conectar via TCP e tentar enviar E2EFrame ou texto direto sem executar ClientHello.",
    )

    async with open_demo_environment(args) as ctx:
        bob_inbox: list[tuple[bytes, bytes]] = []
        alice, bob = await setup_alice_and_bob(ctx, bob_inbox=bob_inbox)

        try:
            print_step("1", f"Alice ({alice.client_id_hex[:12]}) e Bob ({bob.client_id_hex[:12]}) autenticados normalmente.")

            # Tentativa A: Cliente sem registro envia E2EFrame direto como primeira mensagem
            reader_1, writer_1 = await asyncio.open_connection(ctx.host, ctx.port)
            unauth_frame = E2EFrame(
                nonce=os.urandom(4) + (1).to_bytes(8, "big"),
                sender_id=generate_client_id(),
                recipient_id=bob.client_id,
                seq_no=1,
                ciphertext=b"Tentativa de envio sem handshake/login",
                tag=b"\x11" * 16,
            )
            print_attack("Cliente anônimo abriu TCP e enviou E2EFrame direto pulando o ClientHello.")
            await write_tcp_frame(writer_1, unauth_frame.pack())
            closed_1 = await _wait_closed(reader_1)
            writer_1.close()
            assert closed_1, "Servidor deveria desconectar cliente que pula o handshake ClientHello."
            print_blocked("RelayServer esperava ClientHello (48B), rejeitou o frame (FramingError) e derrubou o cliente.")

            # Tentativa B: Cliente envia payload arbitrário ("LOGIN admin") em vez de ClientHello binário
            reader_2, writer_2 = await asyncio.open_connection(ctx.host, ctx.port)
            print_attack("Cliente anônimo enviou payload arbitrário ('BYPASS_LOGIN') sem handshake.")
            await write_tcp_frame(writer_2, b"BYPASS_LOGIN")
            closed_2 = await _wait_closed(reader_2)
            writer_2.close()
            assert closed_2, "Servidor deveria desconectar cliente com ClientHello inválido."
            print_blocked("RelayServer rejeitou o payload não autenticado e fechou a conexão sem criar sessão.")

            await asyncio.sleep(0.1)
            assert bob_inbox == [], "Bob não deve receber nenhuma mensagem de clientes não autenticados."

            # Confirma fluxo normal entre Alice e Bob
            await alice.send_message(bob.client_id, "Apenas clientes autenticados comunicam")
            for _ in range(30):
                if bob_inbox:
                    break
                await asyncio.sleep(0.02)

            assert bob_inbox == [(alice.client_id, b"Apenas clientes autenticados comunicam")]
            print_ok("Bob recebeu apenas a mensagem legítima de Alice; intrusos sem login foram bloqueados.")
            return True
        finally:
            await asyncio.gather(alice.close(), bob.close())


def main(argv: list[str] | None = None) -> int:
    ok = asyncio.run(run_demo(argv))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
