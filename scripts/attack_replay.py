"""Demonstração 2: Ataque de Repetição (Replay Attack) bloqueado por contador monotónico."""

from __future__ import annotations

import asyncio
import logging

from client.session_manager import ReplayAttackError
from common.protocol import write_tcp_frame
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
    args = parse_demo_args("Demonstração de Ataque Replay (Anti-Replay Monotónico)", argv)
    logging.getLogger("e2e").setLevel(logging.CRITICAL)

    print_banner(
        "ATAQUE 2: REPLAY ATTACK (REENVIO DE FRAME CAPTURADO)",
        "Objetivo: capturar um frame legítimo já entregue e reenviá-lo para tentar duplicar a ação.",
    )

    async with open_demo_environment(args) as ctx:
        bob_inbox: list[tuple[bytes, bytes]] = []
        alice, bob = await setup_alice_and_bob(ctx, bob_inbox=bob_inbox)

        try:
            print_step("1", f"Alice ({alice.client_id_hex[:12]}) e Bob ({bob.client_id_hex[:12]}) estabeleceram chaves de sessão.")

            # Alice envia uma mensagem legítima (seq_no=1)
            msg1 = "Autorizar pagamento #101"
            captured_frame = await alice.send_message(bob.client_id, msg1)
            captured_wire = captured_frame.pack()

            for _ in range(30):
                if bob_inbox:
                    break
                await asyncio.sleep(0.02)

            assert bob_inbox == [(alice.client_id, msg1.encode("utf-8"))]
            peer_state = bob.session.get_peer(alice.client_id)
            print_ok(
                f"Entrega legítima #1 aceita por Bob: '{msg1}' | seq_no={captured_frame.seq_no} | seq_recv atual={peer_state.seq_recv}"
            )

            # Atacante reproduz exatamente os mesmos bytes pela rede via RelayServer
            print_attack(
                f"Atacante reenviou o frame capturado ({len(captured_wire)}B, seq_no={captured_frame.seq_no}) pelo RelayServer."
            )
            assert alice._writer is not None
            await write_tcp_frame(alice._writer, captured_wire)
            await asyncio.sleep(0.15)

            # Confirma exceção de anti-replay
            try:
                bob.session.decrypt_frame(captured_wire)
                raise AssertionError("ERRO: frame repetido deveria ser bloqueado!")
            except ReplayAttackError as exc:
                print_blocked(f"Bob rejeitou o pacote repetido: {exc}")

            assert len(bob_inbox) == 1, "A mensagem original não pode ser entregue duas vezes."
            print_info(f"Total de mensagens na caixa de Bob permanece {len(bob_inbox)} (duplicata bloqueada).")

            # Próxima mensagem legítima com seq_no=2 é aceita normalmente
            msg2 = "Confirmacao legitima #102"
            f2 = await alice.send_message(bob.client_id, msg2)
            for _ in range(30):
                if len(bob_inbox) >= 2:
                    break
                await asyncio.sleep(0.02)

            assert len(bob_inbox) == 2 and bob_inbox[1][1] == msg2.encode("utf-8")
            print_ok(
                f"Próxima mensagem legítima (seq_no={f2.seq_no}) aceita normalmente: '{msg2}' | seq_recv={peer_state.seq_recv}."
            )
            return True
        finally:
            await asyncio.gather(alice.close(), bob.close())


def main(argv: list[str] | None = None) -> int:
    ok = asyncio.run(run_demo(argv))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
