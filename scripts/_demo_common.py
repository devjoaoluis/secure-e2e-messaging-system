"""Utilitários compartilhados para os scripts de demonstração de ataques na apresentação."""

from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
import sys
from typing import AsyncIterator

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from client.client import SecureMessagingClient
from common.crypto import generate_self_signed_rsa_cert
from server.server import RelayServer


def configure_console_encoding() -> None:
    """Garante saída UTF-8 legível no Windows e em terminais redirecionados."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _supports_color() -> bool:
    return sys.stdout.isatty()


def _paint(text: str, code: str) -> str:
    if not _supports_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def print_banner(title: str, subtitle: str) -> None:
    """Imprime cabeçalho destacado para a demonstração."""
    configure_console_encoding()
    line = "=" * 72
    print(f"\n{_paint(line, '1;36')}")
    print(_paint(f"  {title}", "1;36"))
    print(f"  {subtitle}")
    print(f"{_paint(line, '1;36')}")


def print_step(label: str, detail: str) -> None:
    print(f"{_paint(f'[PASSO] {label}:', '1;34')} {detail}")


def print_attack(detail: str) -> None:
    print(f"{_paint('[ATAQUE]', '1;33')} {detail}")


def print_blocked(detail: str) -> None:
    print(f"{_paint('[DEFESA / BLOQUEADO]', '1;32')} {detail}")


def print_ok(detail: str) -> None:
    print(f"{_paint('[OK]', '32')} {detail}")


def print_info(detail: str) -> None:
    print(f"{_paint('[INFO]', '36')} {detail}")


def parse_demo_args(description: str, argv: list[str] | None = None) -> argparse.Namespace:
    """Analisa argumentos opcionais para rodar em modo standalone ou contra servidor ativo."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host do RelayServer (padrão: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Porta de um servidor já ativo. Se omitida, sobe um RelayServer local temporário.",
    )
    parser.add_argument(
        "--cert",
        default="certs/server.crt",
        help="Certificado X.509 fixado quando --port for informado (padrão: certs/server.crt)",
    )
    return parser.parse_args(argv)


class DemoContext:
    """Contexto de execução com host, porta, certificado e servidor opcional."""

    def __init__(
        self,
        host: str,
        port: int,
        cert_bytes: bytes,
        server: RelayServer | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.cert_bytes = cert_bytes
        self.server = server


@asynccontextmanager
async def open_demo_environment(args: argparse.Namespace) -> AsyncIterator[DemoContext]:
    """Fornece um servidor ativo (próprio em modo standalone ou externo via --port)."""
    if args.port is not None:
        cert_path = Path(args.cert)
        if not cert_path.exists():
            raise FileNotFoundError(
                f"Certificado não encontrado em {cert_path}. Informe --cert ou omita --port."
            )
        cert_bytes = cert_path.read_bytes()
        print_info(f"Conectando ao servidor externo em {args.host}:{args.port} (cert={cert_path})")
        yield DemoContext(host=args.host, port=args.port, cert_bytes=cert_bytes, server=None)
        return

    rsa_sk, _, cert_pem = generate_self_signed_rsa_cert(key_size=2048)
    server = RelayServer(
        host=args.host,
        port=0,
        rsa_private_key=rsa_sk,
        cert_bytes=cert_pem,
    )
    await server.start()
    print_info(f"RelayServer de demonstração iniciado em {args.host}:{server.port} (RSA-2048)")
    try:
        yield DemoContext(host=args.host, port=server.port, cert_bytes=cert_pem, server=server)
    finally:
        await server.stop()


async def setup_alice_and_bob(
    ctx: DemoContext,
    alice_inbox: list[tuple[bytes, bytes]] | None = None,
    bob_inbox: list[tuple[bytes, bytes]] | None = None,
) -> tuple[SecureMessagingClient, SecureMessagingClient]:
    """Conecta Alice e Bob, conclui o handshake RSA-PSS e aguarda a troca de chaves X25519."""
    alice = SecureMessagingClient(
        server_host=ctx.host,
        server_port=ctx.port,
        pinned_cert_bytes=ctx.cert_bytes,
        on_message=(lambda s, p: alice_inbox.append((s, p))) if alice_inbox is not None else None,
    )
    bob = SecureMessagingClient(
        server_host=ctx.host,
        server_port=ctx.port,
        pinned_cert_bytes=ctx.cert_bytes,
        on_message=(lambda s, p: bob_inbox.append((s, p))) if bob_inbox is not None else None,
    )
    await alice.connect_and_handshake()
    alice.start_background_receiver()
    await bob.connect_and_handshake()
    bob.start_background_receiver()

    for _ in range(50):
        if bob.client_id in alice.session.peers and alice.client_id in bob.session.peers:
            return alice, bob
        await asyncio.sleep(0.02)

    await asyncio.gather(alice.close(), bob.close())
    raise RuntimeError("Timeout aguardando troca de chaves X25519 entre Alice e Bob.")
