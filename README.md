# Multi-Client E2E Secure Messaging System

Sistema de mensageria segura ponta-a-ponta (E2E) multi-cliente implementado em Python com `asyncio`, `cryptography` e `PyJWT`.

O servidor central atua estritamente como um **relay zero-knowledge** (ponto de encontro e roteamento) sem capacidade de decifrar as mensagens trocadas pelos usuários. Sobre a camada de transporte **TLS 1.3** e autenticação **OAuth 2.0 / OpenID Connect (Google com PKCE)**, cada cliente realiza um handshake autenticado via **RSA-PSS** com o servidor, troca chaves efêmeras **X25519** com os pares ativos, deriva chaves direcionais **AES-128-GCM** via **HKDF-SHA256** e envia frames autenticados protegidos contra adulteração e ataques de repetição (*replay*).

## 🔒 Primitivas e Camadas de Segurança

| Camada / Propriedade | Mecanismo / Primitiva | Especificação |
| --- | --- | --- |
| **Transporte Seguro (Canal C-S)** | TLS 1.3 | Obrigatório quando habilitado (`minimum_version = TLSv1_3`); protege metadados do handshake e tokens |
| **Autenticação de Usuário** | OAuth 2.0 + OIDC (Google) | Authorization Code + PKCE (`S256`), validação `RS256` via JWKS, `iss`, `aud`, `exp`, `iat`, `nonce`, `email_verified` e política opcional de domínio |
| **Autenticação do Servidor** | RSA-PSS com SHA-256 | Certificado X.509 autoassinado fixado (*pinning*, $\ge 2048$ bits) |
| **Confidencialidade E2E** | AES-128-GCM | Cifragem autenticada com dados associados (AEAD) |
| **Integridade & Autenticidade E2E** | Tag AES-GCM (16B) | Verificada sobre payload e AAD (`sender_id \|\| recipient_id \|\| seq_no`) |
| **Forward Secrecy (PFS)** | ECDHE (X25519) | Pares efêmeros de 32 bytes gerados por sessão e rotacionados na desconexão |
| **Derivação de Chaves** | HKDF-SHA256 | `HKDF-Extract` com `salt_srv` (16B) + `HKDF-Expand` direcional (`"A2B"`, `"B2A"`, `"IV_A2B"`, `"IV_B2A"`) |
| **Proteção Anti-Replay** | Contador Monotônico (`seq_no`) | Contadores de 64 bits por direção validados somente após verificação da tag GCM |
| **Enquadramento TCP** | Prefixo de 4 bytes (`!I`) | Delimitação explícita de frames com teto de `65.536` bytes |

## 📂 Estrutura do Projeto

```text
.
├── certs/                  # Certificado X.509 RSA do servidor (server.crt)
├── client/
│   ├── client.py           # Cliente assíncrono E2E e CLI interativa
│   ├── oidc_login.py       # Fluxo OAuth 2.0 + PKCE (S256) com loopback local
│   └── session_manager.py  # Sessões de peers, chaves direcionais, IVs e anti-replay
├── common/
│   ├── config.py           # Leitura de variáveis de ambiente e .env
│   ├── crypto.py           # Primitivas (X25519, HKDF-SHA256, AES-128-GCM, RSA-PSS)
│   ├── oidc.py             # Validador de ID Token OIDC (Google JWKS / RS256)
│   ├── protocol.py         # Framing TCP 4B, E2EFrame e pacotes de controle/auth
│   └── tls.py              # Contextos TLS 1.3 para servidor e cliente
├── docs/
│   ├── context.md          # Arquitetura detalhada e formato dos pacotes
│   └── divisao-tarefas.md  # Divisão de responsabilidades do projeto
├── scripts/
│   ├── attack_bitflip.py               # Demo: adulteração de 1 bit (AES-GCM InvalidTag)
│   ├── attack_replay.py                # Demo: reenvio de pacote capturado (anti-replay)
│   ├── attack_invalid_framing.py       # Demo: framing truncado, zero e superdimensionado
│   ├── attack_fake_token.py            # Demo: certificado/assinatura falsa, spoofing e tag falsa
│   ├── attack_unauthenticated_client.py# Demo: cliente pulando handshake / login
│   ├── attack_tls12_client.py          # Demo: rejeição de cliente forçando TLS 1.2
│   └── run_all_attacks.py              # Executor sequencial dos 6 cenários de ataque
├── server/
│   ├── server.py           # RelayServer assíncrono multi-cliente (TLS 1.3 + OIDC + E2E)
│   └── session_store.py    # Sessões ativas em memória, salt_srv e limites por usuário
├── tests/                  # Suíte de testes unitários, integração, CLI e segurança
├── .env.example            # Modelo de configuração local (OAuth2/OIDC e TLS)
└── requirements.txt
```

## 🚀 Instalação e Configuração

### 1. Instalar Dependências
```bash
pip install -r requirements.txt
```

### 2. Configurar Variáveis de Ambiente (para TLS 1.3 e Login Google)
Copie o arquivo modelo `.env.example` para `.env` e preencha suas credenciais (nunca versione `.env` ou chaves privadas):
```bash
cp .env.example .env
```
Variáveis suportadas:
- `GOOGLE_CLIENT_ID` e `GOOGLE_CLIENT_SECRET`: credenciais OAuth 2.0 (tipo *Desktop*) no Google Cloud Console.
- `TLS_CERT_FILE` e `TLS_KEY_FILE`: caminhos para a cadeia de certificados (`fullchain.pem`) e chave privada (`privkey.pem`).
- `ALLOWED_EMAIL_DOMAINS` *(opcional)*: domínios autorizados separados por vírgula (ex.: `gmail.com`).

## ▶️ Execução

### Modo Local / Desenvolvimento (TCP + E2E)
*(O servidor carrega `certs/server.crt` e `certs/server.key`, ou gera um par RSA-2048 autoassinado automaticamente se ausentes.)*
```bash
# Terminal 1 - Servidor
python server/server.py --host 127.0.0.1 --port 9000

# Terminal 2 - Cliente 1
python client/client.py --server 127.0.0.1 --port 9000 --cert certs/server.crt

# Terminal 3 - Cliente 2
python client/client.py --server 127.0.0.1 --port 9000 --cert certs/server.crt
```

### Modo Completo com TLS 1.3 + Autenticação Google OIDC
```bash
# Servidor (também lê TLS_CERT_FILE, TLS_KEY_FILE e GOOGLE_CLIENT_ID do .env)
python server/server.py --host 0.0.0.0 --port 9000 \
  --tls-cert /caminho/fullchain.pem --tls-key /caminho/privkey.pem \
  --google-client-id SEU_CLIENT_ID --max-sessions-per-user 3

# Clientes (abre navegador para login Google via OAuth2 + PKCE e valida TLS 1.3)
python client/client.py --server seu-dominio.exemplo --port 9000 \
  --cert certs/server.crt --tls --hostname seu-dominio.exemplo --login
```

### Comandos na CLI Interativa do Cliente
- `/peers` — lista os pares conectados com seus IDs e contadores `seq_send` / `seq_recv`
- `/msg <prefixo_hex> <mensagem>` — envia mensagem E2E cifrada para um peer específico
- `/all <mensagem>` — envia mensagem cifrada individualmente para todos os peers ativos
- `/id` — exibe o `client_id` local
- `/quit` — encerra a conexão e zeroiza todas as chaves da memória

## 🛡️ Scripts de Demonstração de Ataques (`scripts/`)

Os scripts abaixo possuem saída formatada e legível para demonstração. Podem rodar em modo *standalone* (subindo um `RelayServer` temporário) ou contra um servidor em execução (`--host`, `--port`, `--cert`):

```bash
# Executar todos os 6 cenários em sequência
python scripts/run_all_attacks.py

# Ou executar individualmente:
python scripts/attack_bitflip.py
python scripts/attack_replay.py
python scripts/attack_invalid_framing.py
python scripts/attack_fake_token.py
python scripts/attack_unauthenticated_client.py
python scripts/attack_tls12_client.py
```

## 🧪 Suíte de Testes

```bash
pytest -v
```
Inclui testes para primitivas criptográficas (`X25519`, `HKDF`, `AES-128-GCM`, `RSA-PSS`), resistência contra `bitflip`, `replay` e `framing` malformado, fluxo completo com dois clientes CLI reais (`tests/test_cli_two_clients.py`), scripts de ataque (`tests/test_attack_scripts.py`) e validação OIDC / TLS 1.3 (`tests/test_tp4_oidc.py`, `tests/test_tp4_tls_auth.py`).
