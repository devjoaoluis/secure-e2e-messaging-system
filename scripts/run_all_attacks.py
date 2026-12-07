"""Executor único de todos os 6 scripts de demonstração de ataque para a apresentação."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scripts._demo_common import configure_console_encoding, print_banner, print_ok
from scripts import (
    attack_bitflip,
    attack_fake_token,
    attack_invalid_framing,
    attack_replay,
    attack_tls12_client,
    attack_unauthenticated_client,
)

ATTACK_DEMOS = [
    ("1. Bitflip (AES-128-GCM)", attack_bitflip.run_demo),
    ("2. Replay Attack (seq_no monotónico)", attack_replay.run_demo),
    ("3. Framing TCP Inválido", attack_invalid_framing.run_demo),
    ("4. Token / Credencial Falsa", attack_fake_token.run_demo),
    ("5. Cliente sem Login / Handshake", attack_unauthenticated_client.run_demo),
    ("6. Cliente TLS 1.2", attack_tls12_client.run_demo),
]


async def run_all(argv: list[str] | None = None) -> bool:
    configure_console_encoding()
    for name, demo_fn in ATTACK_DEMOS:
        ok = await demo_fn(argv)
        if not ok:
            raise RuntimeError(f"Demonstração falhou: {name}")

    print_banner(
        "RESUMO FINAL: 6/6 CENÁRIOS DE ATAQUE BLOQUEADOS COM SUCESSO",
        "Todos os ataques foram executados e neutralizados mantendo a disponibilidade do sistema.",
    )
    for name, _ in ATTACK_DEMOS:
        print_ok(f"{name} -> BLOQUEADO / VERIFICADO")
    return True


def main(argv: list[str] | None = None) -> int:
    ok = asyncio.run(run_all(argv))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
