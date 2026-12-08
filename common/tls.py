from __future__ import annotations

import ssl
from pathlib import Path


def create_server_ssl_context(cert_chain_path: str | Path, key_path: str | Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(cert_chain_path), keyfile=str(key_path))
    return ctx


def create_client_ssl_context(ca_file: str | Path | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_file) if ca_file else None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def describe_tls(writer) -> str:
    ssl_obj = writer.get_extra_info("ssl_object")
    if ssl_obj is None:
        return "sem TLS (texto claro)"
    name, version, _bits = ssl_obj.cipher()
    return f"{ssl_obj.version()} / {name}"
