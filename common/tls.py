"""Contextos TLS 1.3 para o canal cliente-servidor (TP4).

O handshake do TP3 (client_id, pk_C, salt, assinatura RSA-PSS) passa a trafegar DENTRO do túnel TLS.
O E2E (X25519 + HKDF + AES-GCM) não muda: o servidor continua sem conseguir decifrar as mensagens.

Observação: no módulo `ssl` do Python as cipher suites do TLS 1.3 (TLS_AES_128_GCM_SHA256,
TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256) são as do OpenSSL e não são configuráveis
por `set_ciphers()`. Todas são AEAD; a negociada é registrada no log para a demonstração.
"""
from __future__ import annotations

import ssl
from pathlib import Path


def create_server_ssl_context(cert_chain_path: str | Path, key_path: str | Path) -> ssl.SSLContext:
    """Contexto do servidor: TLS 1.3 obrigatório, com a cadeia completa (ex.: Let's Encrypt)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(cert_chain_path), keyfile=str(key_path))
    return ctx


def create_client_ssl_context(ca_file: str | Path | None = None) -> ssl.SSLContext:
    """Contexto do cliente: TLS 1.3 obrigatório, valida a cadeia de confiança e o hostname.

    Sem `ca_file`, usa a store de CAs do sistema (suficiente para Let's Encrypt).
    `ca_file` existe apenas para testes automatizados com uma CA local.
    """
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_file) if ca_file else None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def describe_tls(writer) -> str:
    """Resumo seguro (versão + cipher suite) da conexão TLS, para logs de demonstração."""
    ssl_obj = writer.get_extra_info("ssl_object")
    if ssl_obj is None:
        return "sem TLS (texto claro)"
    name, version, _bits = ssl_obj.cipher()
    return f"{ssl_obj.version()} / {name}"
