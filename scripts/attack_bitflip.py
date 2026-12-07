"""Demonstração 1: Ataque de Adulteração / Bitflip em Frame E2E (AES-128-GCM)."""

from __future__ import annotations

import asyncio
import logging

from cryptography.exceptions import InvalidTag

from common.protocol import E2E_HEADER_SIZE, E2EFrame, write_tcp_frame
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


def _flip_bit(raw: bytes, index: int, mask: int = 0x01) -> bytes:
    buf = bytearray(raw)
    buf[index] ^= mask
    return bytes(buf)


async def run_demo(argv: list[str] | None = None) -> bool:
    args = parse_demo_args("Demonstração de Ataque Bitflip (AES-128-GCM)", argv)
    logging.getLogger("e2e").setLevel(logging.CRITICAL)

    print_banner(
        "ATAQUE 1: ADULTERAÇÃO / BITFLIP NO CIPHERTEXT E AAD",
        "Objetivo: inverter 1 único bit em trânsito e comprovar rejeição via Tag AES-128-GCM (16B).",
    )

    async with open_demo_environment(args) as ctx:
        bob_inbox: list[tuple[bytes, bytes]] = []
        alice, bob = await setup_alice_and_bob(ctx, bob_inbox=bob_inbox)

        try:
            print_step("1", f"Alice ({alice.client_id_hex[:12]}) e Bob ({bob.client_id_hex[:12]}) conectados via ECDH X25519.")

            plaintext = b"Transferencia autorizada: R$ 1000,00 para conta B"
            frame = alice.session.encrypt_message(bob.client_id, plaintext)
            wire_bytes = frame.pack()

            target_idx = E2E_HEADER_SIZE + 5
            tampered_bytes = _flip_bit(wire_bytes, target_idx, mask=0x01)
            tampered_frame = E2EFrame.unpack(tampered_bytes)

            print_step(
                "2",
                f"Alice cifrou frame seq_no={frame.seq_no} ({len(frame.ciphertext)}B de ciphertext, tag={frame.tag.hex()[:16]}...).",
            )
            print_attack(
                f"MITM inverteu 1 bit no byte {target_idx} do ciphertext "
                f"(0x{wire_bytes[target_idx]:02x} -> 0x{tampered_bytes[target_idx]:02x}) e reencaminhou via RelayServer."
            )

            assert alice._writer is not None
            await write_tcp_frame(alice._writer, tampered_bytes)
            await asyncio.sleep(0.15)

            # Confirma diretamente a exceção criptográfica gerada na validação da tag
            try:
                bob.session.decrypt_frame(tampered_frame)
                raise AssertionError("ERRO: frame adulterado não deveria ser aceito!")
            except InvalidTag:
                print_blocked(
                    "Bob descartou o frame no loop de recepção: InvalidTag (tag de autenticação AES-128-GCM inválida)."
                )

            assert bob_inbox == [], "Bob não deveria entregar mensagem adulterada."
            print_info(f"Mensagens entregues na caixa de entrada de Bob após o ataque: {len(bob_inbox)}")

            # Prova que a sessão continua íntegra para mensagens legítimas
            legit_msg = "Mensagem legitima apos tentativa de bitflip"
            await alice.send_message(bob.client_id, legit_msg)
            for _ in range(30):
                if bob_inbox:
                    break
                await asyncio.sleep(0.02)

            assert bob_inbox == [(alice.client_id, legit_msg.encode("utf-8"))]
            print_ok(f"Fluxo legítimo preservado: Bob decifrou '{bob_inbox[0][1].decode()}' (seq_no={bob.session.get_peer(alice.client_id).seq_recv}).")
            return True
        finally:
            await asyncio.gather(alice.close(), bob.close())


def main(argv: list[str] | None = None) -> int:
    ok = asyncio.run(run_demo(argv))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
