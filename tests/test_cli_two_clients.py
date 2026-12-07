"""Teste E2E com subprocessos reais validando dois clientes CLI (/peers e /msg) contra server.py."""

from __future__ import annotations

import os
from pathlib import Path
import queue
import re
import socket
import subprocess
import sys
import threading
import time

from common.crypto import ensure_server_credentials

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _start_output_reader(stream, out_queue: queue.Queue[str], collected: list[str]) -> threading.Thread:
    def _reader() -> None:
        try:
            for line in iter(stream.readline, ""):
                collected.append(line)
                out_queue.put(line)
        finally:
            stream.close()

    thread = threading.Thread(target=_reader, daemon=True)
    thread.start()
    return thread


def _wait_for_pattern(
    out_queue: queue.Queue[str],
    collected: list[str],
    pattern: str,
    timeout: float = 8.0,
) -> re.Match[str]:
    regex = re.compile(pattern)
    joined = "".join(collected)
    match = regex.search(joined)
    if match:
        return match

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = max(0.05, deadline - time.monotonic())
        try:
            out_queue.get(timeout=min(remaining, 0.2))
        except queue.Empty:
            pass
        joined = "".join(collected)
        match = regex.search(joined)
        if match:
            return match

    raise AssertionError(f"Timeout aguardando padrão {pattern!r}. Saída capturada:\n{joined}")


def test_two_cli_clients_peers_and_msg_flow(tmp_path: Path) -> None:
    """Inicia server.py e duas instâncias reais de client.py, executa /peers e /msg bidirecional."""
    cert_path = tmp_path / "server.crt"
    key_path = tmp_path / "server.key"
    ensure_server_credentials(cert_path=cert_path, key_path=key_path, auto_generate=True)

    port = _get_free_port()
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    server_proc = subprocess.Popen(
        [
            sys.executable,
            "-u",
            "server/server.py",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--cert",
            str(cert_path),
            "--key",
            str(key_path),
        ],
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    server_logs: list[str] = []
    server_queue: queue.Queue[str] = queue.Queue()
    assert server_proc.stdout is not None
    _start_output_reader(server_proc.stdout, server_queue, server_logs)

    client1_proc: subprocess.Popen[str] | None = None
    client2_proc: subprocess.Popen[str] | None = None

    try:
        _wait_for_pattern(server_queue, server_logs, rf"RelayServer listening on 127\.0\.0\.1:{port}")

        client_cmd = [
            sys.executable,
            "-u",
            "client/client.py",
            "--server",
            "127.0.0.1",
            "--port",
            str(port),
            "--cert",
            str(cert_path),
        ]

        client1_proc = subprocess.Popen(
            client_cmd,
            cwd=str(PROJECT_ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        c1_logs: list[str] = []
        c1_queue: queue.Queue[str] = queue.Queue()
        assert client1_proc.stdout is not None and client1_proc.stdin is not None
        _start_output_reader(client1_proc.stdout, c1_queue, c1_logs)

        c1_id_match = _wait_for_pattern(
            c1_queue, c1_logs, r"Local client_id\s*:\s*[0-9a-f-]+\s*\(([0-9a-f]{32})\)"
        )
        c1_id = c1_id_match.group(1)

        client2_proc = subprocess.Popen(
            client_cmd,
            cwd=str(PROJECT_ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        c2_logs: list[str] = []
        c2_queue: queue.Queue[str] = queue.Queue()
        assert client2_proc.stdout is not None and client2_proc.stdin is not None
        _start_output_reader(client2_proc.stdout, c2_queue, c2_logs)

        c2_id_match = _wait_for_pattern(
            c2_queue, c2_logs, r"Local client_id\s*:\s*[0-9a-f-]+\s*\(([0-9a-f]{32})\)"
        )
        c2_id = c2_id_match.group(1)
        assert c1_id != c2_id

        # Aguarda ambos registrarem a sessão E2E um do outro
        _wait_for_pattern(c1_queue, c1_logs, rf"Registered E2E session with peer_id={c2_id[:12]}")
        _wait_for_pattern(c2_queue, c2_logs, rf"Registered E2E session with peer_id={c1_id[:12]}")

        # Executa /peers no Cliente 2 e no Cliente 1
        client2_proc.stdin.write("/peers\n")
        client2_proc.stdin.flush()
        _wait_for_pattern(c2_queue, c2_logs, rf"- {c1_id} \(seq_send=0, seq_recv=-1\)")

        client1_proc.stdin.write("/peers\n")
        client1_proc.stdin.flush()
        _wait_for_pattern(c1_queue, c1_logs, rf"- {c2_id} \(seq_send=0, seq_recv=-1\)")

        # Troca de mensagens via /msg nos dois sentidos
        msg_c2_to_c1 = "Ola Cliente 1, fluxo E2E validado via /msg!"
        client2_proc.stdin.write(f"/msg {c1_id[:8]} {msg_c2_to_c1}\n")
        client2_proc.stdin.flush()
        _wait_for_pattern(
            c1_queue,
            c1_logs,
            rf"\[{c2_id[:12]}\] > {re.escape(msg_c2_to_c1)}",
        )

        msg_c1_to_c2 = "Recebido Cliente 2! Confirmando resposta segura."
        client1_proc.stdin.write(f"/msg {c2_id[:8]} {msg_c1_to_c2}\n")
        client1_proc.stdin.flush()
        _wait_for_pattern(
            c2_queue,
            c2_logs,
            rf"\[{c1_id[:12]}\] > {re.escape(msg_c1_to_c2)}",
        )

        # Confirma atualização dos contadores em /peers
        client2_proc.stdin.write("/peers\n")
        client2_proc.stdin.flush()
        _wait_for_pattern(c2_queue, c2_logs, rf"- {c1_id} \(seq_send=1, seq_recv=1\)")

        # Encerra ambos os clientes com /quit
        client1_proc.stdin.write("/quit\n")
        client1_proc.stdin.flush()
        client2_proc.stdin.write("/quit\n")
        client2_proc.stdin.flush()

        assert client1_proc.wait(timeout=5) == 0
        assert client2_proc.wait(timeout=5) == 0

        # Garante que o servidor roteou os frames e não logou nenhum plaintext (zero-knowledge)
        server_text = "".join(server_logs)
        assert "Relayed opaque E2E frame" in server_text
        assert msg_c2_to_c1 not in server_text
        assert msg_c1_to_c2 not in server_text
    finally:
        for proc in (client1_proc, client2_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if server_proc.poll() is None:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server_proc.kill()
