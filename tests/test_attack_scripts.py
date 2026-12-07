"""Testes de fumaça garantindo que todos os 6 scripts de demonstração de ataque executam com sucesso."""

from __future__ import annotations

import asyncio

from scripts.run_all_attacks import run_all


def test_all_attack_demo_scripts_succeed() -> None:
    assert asyncio.run(run_all([])) is True
