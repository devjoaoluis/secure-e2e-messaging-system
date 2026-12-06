"""Carregamento de configuração a partir de variáveis de ambiente e de um arquivo `.env` local.

O arquivo `.env` guarda segredos (ex.: GOOGLE_CLIENT_SECRET) e NUNCA deve ir para o git.
Variáveis já definidas no ambiente têm prioridade sobre o `.env`.
"""
from __future__ import annotations

import os
from pathlib import Path


def load_dotenv(path: str | Path = ".env") -> None:
    """Lê linhas CHAVE=VALOR de `path` e as coloca em os.environ (sem sobrescrever)."""
    env_file = Path(path)
    if not env_file.is_file():
        return
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def get_setting(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    return value if value else default
