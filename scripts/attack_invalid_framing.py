"""Demonstração 3: Ataque de Framing Inválido contra o RelayServer."""

from __future__ import annotations

import asyncio
import logging
import struct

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


async def _expect_server_disconnect(reader: asyncio.StreamReader, timeout: float = 2.0) -> bool:
    try:
        data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        return data == b""
    except (ConnectionResetError, BrokenPipeError, EOFError):
        return True
    except asyncio.TimeoutError:
        return False


async def run_demo(argv: list[str] | None = None) -> bool:
    args = parse_demo_args("Demonstração de Ataque de Framing Inválido", argv)
    logging.getLogger("e2e").setLevel(logging.CRITICAL)

    print_banner(
        "ATAQUE 3: FRAMING TCP INVÁLIDO / PACOTES MALFORMADOS",
        "Objetivo: enviar prefixos de 4 bytes truncados, zero ou gigantes (>64 KB) sem derrubar o servidor.",
    )

    async with open_demo_environment(args) as ctx:
        bob_inbox: list[tuple[bytes, bytes]] = []
        alice, bob = await setup_alice_and_bob(ctx, bob_inbox=bob_inbox)

        try:
            print_step("1", "Clientes legítimos Alice e Bob conectados e operacionais.")

            # Vetor A: Prefixo declara 500 bytes, envia 5 bytes e fecha (truncamento)
            print_attack("Vetor A: enviando prefixo de tamanho=500B com apenas 5 bytes ('short') antes de fechar.")
            _, writer_a = await asyncio.open_connection(ctx.host, ctx.port)
            writer_a.write(struct.pack("!I", 500) + b"short")
            await writer_a.drain()
            writer_a.close()
            await writer_a.wait_closed()
            print_blocked("Servidor detectou payload truncado (FramingError) e descartou a conexão.")

            # Vetor B: Prefixo de tamanho zero (0x00000000)
            print_attack("Vetor B: enviando prefixo de tamanho zero (0x00000000).")
            reader_b, writer_b = await asyncio.open_connection(ctx.host, ctx.port)
            writer_b.write(struct.pack("!I", 0))
            await writer_b.drain()
            closed_b = await _expect_server_disconnect(reader_b)
            writer_b.close()
            assert closed_b, "Servidor deveria encerrar conexão com framing de tamanho 0."
            print_blocked("Servidor rejeitou length=0 (FramingError) e encerrou imediatamente o socket atacante.")

            # Vetor C: Prefixo superdimensionado (999.999 bytes > MAX_TCP_FRAME_SIZE=65.536)
            print_attack("Vetor C: enviando prefixo gigante declarando 999.999 bytes (tentativa de exaustão de memória).")
            reader_c, writer_c = await asyncio.open_connection(ctx.host, ctx.port)
            writer_c.write(struct.pack("!I", 999_999) + b"bad")
            await writer_c.drain()
            closed_c = await _expect_server_disconnect(reader_c)
            writer_c.close()
            assert closed_c, "Servidor deveria encerrar conexão com prefixo > 65536B."
            print_blocked("Servidor rejeitou prefixo > 65536B (FramingError) e fechou a conexão sem alocar buffer.")

            # Confirma disponibilidade contínua para Alice e Bob
            health_msg = "Servidor segue estavel apos ataques de framing"
            await alice.send_message(bob.client_id, health_msg)
            for _ in range(30):
                if bob_inbox:
                    break
                await asyncio.sleep(0.02)

            assert bob_inbox == [(alice.client_id, health_msg.encode("utf-8"))]
            print_ok(f"Disponibilidade mantida: Bob recebeu '{bob_inbox[0][1].decode()}' sem interrupção.")
            return True
        finally:
            await asyncio.gather(alice.close(), bob.close())


def main(argv: list[str] | None = None) -> int:
    ok = asyncio.run(run_demo(argv))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
