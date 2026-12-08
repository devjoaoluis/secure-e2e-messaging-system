# Comandos da Apresentação Prática — TP4

Pré-requisito: preencher `GOOGLE_CLIENT_SECRET` no arquivo `.env` (`GOOGLE_CLIENT_ID`, `TLS_CERT_FILE` e `TLS_KEY_FILE` já configurados para `tp4-seguranca.duckdns.org`).

---

## 1. Subir o Servidor (Terminal 1)

```powershell
.\.venv\Scripts\python.exe server/server.py --host 127.0.0.1 --port 9000
```

---

## 2. Conectar Cliente 1 — Alice (Terminal 2)

Login Google (OAuth 2.0 + PKCE) + TLS 1.3 com verificação de hostname + Handshake E2E:

```powershell
.\.venv\Scripts\python.exe client/client.py --server tp4-seguranca.duckdns.org --port 9000 --cert certs/server.crt --tls --hostname tp4-seguranca.duckdns.org --login
```

---

## 3. Conectar Cliente 2 — Bob (Terminal 3)

```powershell
.\.venv\Scripts\python.exe client/client.py --server tp4-seguranca.duckdns.org --port 9000 --cert certs/server.crt --tls --hostname tp4-seguranca.duckdns.org --login
```

---

## 4. Comandos dentro da CLI dos Clientes (Terminais 2 e 3)

```text
/peers
/id
/msg <prefixo_hex_do_peer> Ola, mensagem cifrada ponta-a-ponta!
/all Mensagem para todos os peers conectados
/quit
```

---

## 5. Provas de Segurança e Ataques (Terminal 4)

### 5.1. Usuário não autenticado (sem `--login`) — rejeitado pelo servidor

```powershell
.\.venv\Scripts\python.exe client/client.py --server tp4-seguranca.duckdns.org --port 9000 --cert certs/server.crt --tls --hostname tp4-seguranca.duckdns.org
```

### 5.2. Cliente forçando downgrade para TLS 1.2 — rejeitado pelo TLS 1.3

```powershell
.\.venv\Scripts\python.exe -c "import asyncio, ssl; ctx = ssl.create_default_context(); ctx.minimum_version = ssl.TLSVersion.TLSv1_2; ctx.maximum_version = ssl.TLSVersion.TLSv1_2; asyncio.run(asyncio.open_connection('tp4-seguranca.duckdns.org', 9000, ssl=ctx, server_hostname='tp4-seguranca.duckdns.org'))"
```

### 5.3. Cliente tentando conectar em texto claro (sem `--tls`) — rejeitado pelo listener TLS

```powershell
.\.venv\Scripts\python.exe client/client.py --server tp4-seguranca.duckdns.org --port 9000 --cert certs/server.crt
```

### 5.4. Inspeção de metadados protegidos pelo TLS (Wireshark)

- Interface: **Adapter for loopback traffic capture** (`Npcap Loopback Adapter`)
- Filtro de exibição:

```text
tcp.port == 9000
```

---

## 6. Scripts Prontos de Demonstração de Ataques (Modo Standalone)

```powershell
# Rodar todos os 6 cenários em sequência
.\.venv\Scripts\python.exe scripts/run_all_attacks.py

# Ou individualmente:
.\.venv\Scripts\python.exe scripts/attack_bitflip.py
.\.venv\Scripts\python.exe scripts/attack_replay.py
.\.venv\Scripts\python.exe scripts/attack_invalid_framing.py
.\.venv\Scripts\python.exe scripts/attack_fake_token.py
.\.venv\Scripts\python.exe scripts/attack_unauthenticated_client.py
.\.venv\Scripts\python.exe scripts/attack_tls12_client.py
```

---

## 7. Testes Automatizados (`pytest`)

```powershell
# Todos os testes
.\.venv\Scripts\pytest -v

# Apenas validação OIDC (JWT, PKCE, claims, domínios)
.\.venv\Scripts\pytest tests/test_tp4_oidc.py -v

# Integração TLS 1.3 + OIDC + E2E
.\.venv\Scripts\pytest tests/test_tp4_tls_auth.py -v
```
