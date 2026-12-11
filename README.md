# ChainHunter — EVM State-Rollback Scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-williandev-blue)](https://ko-fi.com/williandev)

Active EVM-chain scanner that probes for **state-rollback inconsistencies** —
the class of bug behind the ApeChain `DEBT`/`SELFDESTRUCT` incident: when a
`SELFDESTRUCT` is followed by a `REVERT`, internal balance/debt accounting may
fail to restore, enabling artificial value creation. All probe bytecode is
assembled by hand (`BytecodeBuilder`) — no solc dependency.

## Features

- **6 audit strategies** — `ROLLBACK` (SELFDESTUCT+REVERT journal diff),
  `REENTRANCY` (vulnerable-bank drain depth), `PRECISION` (wei arithmetic
  divergence), `COLLISION` (CREATE2/EIP-684 redeploy), `MEV` (priority-fee
  ordering vs. inclusion) and `TOKEN` (synthetic value-accounting mint)
- **State Differential Testing** — deploys a minimal probe via CREATE2,
  snapshots balance/nonce/code/storage before and after a triggered revert
- **Real transactions only** — probes are executed on-chain; verdicts come
  from receipts and state reads, never simulation alone
- **Multi-chain config** — ApeChain (+ Curtis testnet), MANTRA, Kiichain,
  TAC, Warden, Mezo, XRPL EVM, Push Donut, Ethereum, Arbitrum, Sepolia,
  Polygon — add more via `RPC_*` env vars
- **FastAPI + React dashboard** — scan history, Markdown reports,
  per-strategy visualizations, "Run All" mode

## Stack

| Layer | Tech |
|---|---|
| Backend | Python 3.11+, FastAPI, web3.py 7.x, SQLAlchemy, SQLite |
| Frontend | React 18, TypeScript, Vite |
| Contracts | Hand-assembled EVM bytecode (no Solidity toolchain) |

## Quickstart

Prerequisites: **Python 3.11+**, **Node 18+**.

```powershell
cd bot-scanner
powershell -ExecutionPolicy Bypass -File start.ps1
```

The script creates the venv, installs dependencies, starts the backend at
`http://localhost:8000` (local SQLite) and the frontend at
`http://localhost:5173`.

Manual, two terminals:

```powershell
# Terminal 1 — backend (from bot-scanner/ root)
python -m venv .venv; .venv\Scripts\pip install -r backend\requirements.txt
.venv\Scripts\uvicorn backend.main:app --reload --port 8000

# Terminal 2 — frontend
cd frontend; npm install; npm run dev
```

Vite proxies `/api` → `localhost:8000`.

## Configuration

Copy `.env.example` to `.env` (never commit `.env`):

| Variable | What it is |
|---|---|
| `RPC_<NETWORK>` | Override public RPC endpoints (e.g. `RPC_POLYGON`) |
| `CHAINHUNTER_TEST_PRIVATE_KEY` | Optional fixed test wallet (64-hex key — takes precedence over mnemonic). Dev/testnets only |
| `CHAINHUNTER_TEST_MNEMONIC` | Optional BIP-39 mnemonic for a reproducible test wallet (BIP-44 `m/44'/60'/0'/0/0`) |
| `MIN_TESTER_BALANCE_WEI` | Minimum wallet balance before a scan proceeds |
| `PROBE_FUNDING_WEI` | Native value sent to each probe contract |
| `DATABASE_URL` | Defaults to local SQLite |

If neither key nor mnemonic is set, a random wallet is derived per scan —
fund it on the target testnet when the API returns `INSUFFICIENT_FUNDS`.

## API

- `GET /api/networks` — list configured networks
- `POST /api/scan` `{ "network_id": "apechain_curtis" }` — legacy full scan
- `POST /api/scan/execute` `{ "network_id": "...", "strategy_type": "TOKEN" }`
  — run one strategy (ROLLBACK, REENTRANCY, PRECISION, COLLISION, MEV, TOKEN)
- `GET /api/scans` — history · `GET /api/scans/{id}/report` — Markdown report

## Project structure

```
bot-scanner/
├── backend/
│   ├── api/routes.py          # REST endpoints + strategy dispatch
│   ├── services/
│   │   ├── evm_engine.py      # bytecode builder, tx builder, retries
│   │   ├── detector.py        # state-differential scan loop
│   │   ├── exploit_strategies.py  # 6 strategies + dispatcher
│   │   └── exploiter.py       # ROLLBACK exploit + inflation cycles
│   └── config.py              # networks, budgets, test secret
├── frontend/src/components/   # selector, visualizer, results
└── start.ps1                  # one-shot local bootstrap
```

## Known limitations

- Each scan sends **real transactions** (gas cost — start on testnets)
- Post-Cancun (EIP-6780) `SELFDESTRUCT` only transfers balance; the rollback
  test remains valid but code-removal semantics differ
- A `TOKEN` result of `SAFE` means accounting is consistent — the deployed
  contract is a synthetic fixture, not a tradeable ERC-20
- `MEV_FEE_EXTRACT` is a single ordering observation, not proof of
  validator misbehavior — needs repeated sampling

## ⚠️ Responsible use

Run only on networks where you are authorized to test. This is a security
research tool; do not use it against third-party contracts or to drain
funds — always test on testnets first.

---

## ☕ Support this project

This project is open-source and free. If it helped you, consider supporting —
it keeps development going and new bots coming.

[![Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/williandev)

**Crypto donations**

| Coin | Address |
|-------|----------|
| Solana (SOL) | `G72iZdL88jHPgU3N2nPACVea9vrXJnMPBEwFp7MKg1S3` |
| Ethereum (ETH) | `0x9B61b863a3B88feCb98F7530e6Caf7D620a35E6f` |
| Bitcoin (BTC) | `bc1qc7ds7jtypuc9tu09x8txvx5pfxaap8qtae7at7` |

**Contact:** willianfcamara.dev@gmail.com

---

---

# ChainHunter — Scanner de Rollback de Estado EVM

Scanner ativo de chains EVM que testa **inconsistências de rollback de
estado** — a classe do bug do incidente ApeChain `DEBT`/`SELFDESTRUCT`:
quando um `SELFDESTRUCT` é seguido de `REVERT`, a contabilidade interna de
saldo/debt pode não ser restaurada, permitindo criação artificial de valor.
Todo o bytecode do probe é montado à mão (`BytecodeBuilder`) — sem
dependência de solc.

## Features

- **6 estratégias de auditoria** — `ROLLBACK` (diff de journal
  SELFDESTRUCT+REVERT), `REENTRANCY` (drenagem de bank vulnerável),
  `PRECISION` (divergência aritmética em wei), `COLLISION`
  (redeploy CREATE2/EIP-684), `MEV` (ordenamento por tip vs. inclusão) e
  `TOKEN` (contabilidade de valor sintético)
- **State Differential Testing** — deploya probe minimalista via CREATE2,
  grava saldo/nonce/code/storage antes e depois do revert
- **Só transações reais** — vereditos vêm de receipts e leituras de estado
- **Multi-chain** — ApeChain (+ Curtis), MANTRA, Kiichain, TAC, Warden,
  Mezo, XRPL EVM, Push Donut, Ethereum, Arbitrum, Sepolia, Polygon
- **Dashboard FastAPI + React** — histórico, relatórios Markdown,
  visualizações por estratégia, modo "Run All"

## Stack

| Camada | Tecnologia |
|---|---|
| Backend | Python 3.11+, FastAPI, web3.py 7.x, SQLAlchemy, SQLite |
| Frontend | React 18, TypeScript, Vite |
| Contratos | Bytecode EVM montado à mão (sem Solidity) |

## Como rodar

Pré-requisitos: **Python 3.11+** e **Node 18+**.

```powershell
cd bot-scanner
powershell -ExecutionPolicy Bypass -File start.ps1
```

O script cria a venv, instala dependências e sobe backend em
`http://localhost:8000` (SQLite local) + frontend em
`http://localhost:5173`.

Manual, em dois terminais:

```powershell
# Terminal 1 — backend (da raiz bot-scanner/)
python -m venv .venv; .venv\Scripts\pip install -r backend\requirements.txt
.venv\Scripts\uvicorn backend.main:app --reload --port 8000

# Terminal 2 — frontend
cd frontend; npm install; npm run dev
```

O vite já faz proxy de `/api` → `localhost:8000`.

## Configuração

Copie `.env.example` para `.env` (nunca commite `.env`):

| Variável | O que é |
|---|---|
| `RPC_<NETWORK>` | Sobrescreve RPCs públicos (ex.: `RPC_POLYGON`) |
| `CHAINHUNTER_TEST_PRIVATE_KEY` | Carteira de teste fixa (64 hex — precede a mnemonic). Só dev/testnet |
| `CHAINHUNTER_TEST_MNEMONIC` | Mnemonic BIP-39 opcional (BIP-44 `m/44'/60'/0'/0/0`) |
| `MIN_TESTER_BALANCE_WEI` | Saldo mínimo exigido antes do scan |
| `PROBE_FUNDING_WEI` | Valor nativo enviado a cada probe |
| `DATABASE_URL` | Padrão: SQLite local |

Sem chave nem mnemonic, uma carteira aleatória é derivada por scan —
fundeado na testnet quando a API retornar `INSUFFICIENT_FUNDS`.

## Estrutura do projeto

```
bot-scanner/
├── backend/
│   ├── api/routes.py          # endpoints REST + dispatch de estratégias
│   ├── services/
│   │   ├── evm_engine.py      # builder de bytecode, txs, retries
│   │   ├── detector.py        # loop de scan diferencial
│   │   ├── exploit_strategies.py  # 6 estratégias + dispatcher
│   │   └── exploiter.py       # exploit ROLLBACK + ciclos de inflação
│   └── config.py              # redes, budgets, segredo de teste
├── frontend/src/components/   # seletor, visualizador, resultados
└── start.ps1                  # bootstrap local em um comando
```

## Limitações conhecidas

- Cada scan gasta **gas real** — comece em testnets
- Pós-Cancun (EIP-6780), `SELFDESTRUCT` apenas transfere saldo — o teste de
  rollback segue válido
- `TOKEN` com `SAFE` significa contabilidade consistente — o contrato é
  fixture sintético, não um ERC-20 negociável
- `MEV_FEE_EXTRACT` é uma observação única de ordenação, não prova de
  comportamento de validador — precisa de amostragem repetida

## ⚠️ Uso responsável

Rode apenas em redes onde você tem autorização. Ferramenta de pesquisa de
segurança — não usar contra contratos de terceiros nem para drenar fundos;
teste sempre em testnets primeiro.

## ☕ Apoie o projeto

Este projeto é open-source e gratuito. Se ele te ajudou, considere apoiar —
ajuda a manter o desenvolvimento e novos bots chegando.

[![Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/williandev)

**Doações em cripto**

| Moeda | Endereço |
|-------|----------|
| Solana (SOL) | `G72iZdL88jHPgU3N2nPACVea9vrXJnMPBEwFp7MKg1S3` |
| Ethereum (ETH) | `0x9B61b863a3B88feCb98F7530e6Caf7D620a35E6f` |
| Bitcoin (BTC) | `bc1qc7ds7jtypuc9tu09x8txvx5pfxaap8qtae7at7` |

**Contato:** willianfcamara.dev@gmail.com
