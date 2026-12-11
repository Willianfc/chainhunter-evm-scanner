"""
reporter.py — Gera o relatório técnico VULNERABILITY_REPORT em Markdown.

O relatório é a evidência auditável do scan: contém hashes, snapshots
antes/depois, bytecode do probe e passos de reprodução manual.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from ..config import REPORTS_DIR
from .detector import ScanResult, Verdict


def _fmt_wei(v: int) -> str:
    return f"{v} wei ({v / 1e18:.8f} ETH)"


def _snap_table(snap) -> str:
    if snap is None:
        return "_(indisponível)_"
    return (
        "| Campo | Valor |\n|---|---|\n"
        f"| Block | `{snap.block_number}` |\n"
        f"| Balance | `{_fmt_wei(snap.balance_wei)}` |\n"
        f"| Nonce | `{snap.nonce}` |\n"
        f"| Storage slot0 | `{snap.storage_slot0}` |\n"
        f"| Code size | `{max(0, (len(snap.code_hex) - 2) // 2)}` bytes |"
    )


def _tx_row(ev, label: str) -> str:
    if ev is None:
        return f"| {label} | — | — | — |"
    link = f"[{ev.tx_hash}]({ev.explorer_url})" if ev.explorer_url else f"`{ev.tx_hash}`"
    return f"| {label} | {link} | `{ev.status}` | `{ev.gas_used}` |"


def build_markdown(res: ScanResult) -> str:
    """Renderiza o relatório completo a partir do ScanResult."""
    verdict_badge = {
        Verdict.SAFE: "✅ SAFE",
        Verdict.VULNERABLE: "🚨 VULNERABLE",
        Verdict.INCONCLUSIVE: "⚠️ INCONCLUSIVE",
        Verdict.INSUFFICIENT_FUNDS: "💰 INSUFFICIENT_FUNDS",
        Verdict.ERROR: "❌ ERROR",
    }.get(res.verdict, res.verdict.value)

    steps_md = "\n".join(
        f"| `{s.name}` | {'✅' if s.ok else '❌'} | {s.detail} |" for s in res.steps
    ) or "| — | — | — |"

    notes_md = "\n".join(f"- {n}" for n in res.notes) or "- Nenhuma anomalia registrada."

    before_slot = res.before.storage_slot0 if res.before else "—"
    after_slot = res.after.storage_slot0 if res.after else "—"

    md = f"""# ChainHunter — Relatório de Varredura de Rollback de Estado

**Vulnerabilidade testada:** `DEBT/SELFDESTRUCT` — inconsistência de rollback
(após `SELFDESTRUCT` + `REVERT`, o ledger interno de saldo/debt não é restaurado).

| Campo | Valor |
|---|---|
| Rede | **{res.network}** (chainId `{res.chain_id}`) |
| Veredito | **{verdict_badge}** |
| Data (UTC) | {datetime.now(timezone.utc).isoformat()} |
| Carteira de teste | `{res.tester_address}` |
| Probe contract | `{res.probe_address or '—'}` |
| Método de deploy | `{res.deploy_method or '—'}` |

## Evidências on-chain

| Transação | Hash | Status | Gas Used |
|---|---|---|---|
{_tx_row(res.deploy_tx, 'Deploy probe (CREATE2)')}
{_tx_row(res.fund_tx, 'Funding do probe')}
{_tx_row(res.trigger_tx, 'Trigger SELFDESTRUCT→REVERT')}

## Diferencial de estado

| Métrica | Antes | Depois |
|---|---|---|
| Balance | `{_fmt_wei(res.before.balance_wei) if res.before else '—'}` | `{_fmt_wei(res.after.balance_wei) if res.after else '—'}` |
| Storage slot0 | `{before_slot}` | `{after_slot}` |
| **Delta de saldo** | | **`{_fmt_wei(res.balance_delta_wei)}`** |
| Gas differential (est. − real) | | `{res.gas_differential}` |

### Snapshot — ANTES do trigger
{_snap_table(res.before)}

### Snapshot — DEPOIS do revert
{_snap_table(res.after)}

## Anomalias / Notas
{notes_md}

## Passos do scanner
| Etapa | OK | Detalhe |
|---|---|---|
{steps_md}

## Bytecode do probe (initcode)

```
{res.probe_initcode_hex}
```

Runtime equivalente (pseudo-assembly):

```asm
CALLDATASIZE
PUSH1 0x05
JUMPI
STOP                 ; calldata vazio -> aceita ETH (funding)
JUMPDEST:
  PUSH1 0x01
  PUSH1 0x00
  SSTORE             ; slot0 = 1 (marca de mutação)
  CALLER
  SELFDESTRUCT       ; devolve saldo ao caller
  PUSH1 0x00
  PUSH1 0x00
  REVERT             ; força rollback total
```

## Reprodução manual

1. Derivar uma carteira e fundeá-la com ~0.03 ETH na rede `{res.network}`.
2. Deployar o initcode acima (via CREATE2 ou CREATE comum).
3. Enviar `{res.funding_amount_wei if hasattr(res, 'funding_amount_wei') else '~0.005'} ETH`
   para o endereço do probe (tx sem calldata).
4. Registrar `eth_getBalance(probe)` e `eth_getStorageAt(probe, 0)`.
5. Chamar o probe com calldata não-vazio (ex: `0xdeadbeef`) — a tx deve **reverter**.
6. Re-ler saldo e slot0. Em uma implementação íntegra ambos devem ser
   idênticos ao passo 4. Qualquer divergência indica rollback inconsistente.

---
_Gerado por ChainHunter — scanner de consistência de estado EVM._
"""
    return md


def write_report(res: ScanResult, scan_id: int) -> str:
    """Persiste o .md em REPORTS_DIR e retorna o caminho."""
    Path(REPORTS_DIR).mkdir(parents=True, exist_ok=True)
    fname = f"VULNERABILITY_REPORT_{res.network}_{scan_id}.md"
    path = os.path.join(REPORTS_DIR, fname)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(build_markdown(res))
    return path


# ---------------------------------------------------------------------------
# Relatório do Motor de Exploração Ativa (dict retornado pelo EVMExploiter)
# ---------------------------------------------------------------------------

_STATUS_BADGE = {
    "CONFIRMED": "🚨 CONFIRMED (CRITICAL)",
    "SAFE": "✅ SAFE",
    "INCONCLUSIVE": "⚠️ INCONCLUSIVE",
    "INSUFFICIENT_FUNDS": "💰 INSUFFICIENT_FUNDS",
    "ERROR": "❌ ERROR",
}


def _tx_line(ev: dict | None, label: str) -> str:
    if not ev:
        return f"| {label} | — | — | — |"
    link = (
        f"[{ev['tx_hash']}]({ev['explorer_url']})"
        if ev.get("explorer_url")
        else f"`{ev['tx_hash']}`"
    )
    return f"| {label} | {link} | `{ev.get('status')}` | `{ev.get('gas_used')}` |"


def build_exploit_markdown(r: dict, scan_id: int) -> str:
    """Renderiza o relatório do Motor de Exploração Ativa."""
    steps_md = "\n".join(
        f"| `{s['name']}` | {'✅' if s['ok'] else '❌'} | {s['detail']} |"
        for s in r.get("steps", [])
    ) or "| — | — | — |"
    notes_md = "\n".join(f"- {n}" for n in r.get("notes", [])) or "- —"
    source = r.get("contract_source_code") or "// não disponível"

    before = r.get("balance_before", 0)
    after = r.get("balance_after", 0)
    delta = r.get("delta", 0)

    return f"""# ChainHunter — Relatório de Exploração Ativa (DEBT/SELFDESTRUCT)

| Campo | Valor |
|---|---|
| Rede | **{r.get('network_display', r.get('network'))}** (chainId `{r.get('chain_id')}`) |
| Status | **{_STATUS_BADGE.get(r.get('status', ''), r.get('status'))}** |
| Cosmos EVM | `{'sim' if r.get('is_cosmos_evm') else 'não'}` |
| Data (UTC) | {datetime.now(timezone.utc).isoformat()} |
| Carteira de teste | `{r.get('tester_address')}` |
| Contrato exploit | `{r.get('exploit_address') or '—'}` |

## Resultado da exploração

| Métrica | Valor |
|---|---|
| Saldo antes | `{_fmt_wei(before)}` |
| Saldo depois | `{_fmt_wei(after)}` |
| **Delta** | **`{_fmt_wei(delta)}`** |
| Storage restaurado | `{r.get('storage_restored', '—')}` |
| Erro | `{r.get('error') or '—'}` |

## Evidências on-chain

| Transação | Hash | Status | Gas Used |
|---|---|---|---|
{_tx_line(r.get('deploy_tx'), 'Deploy exploit (CREATE2)')}
{_tx_line(r.get('fund_tx'), 'Funding')}
{_tx_line(r.get('trigger_tx'), 'Trigger SELFDESTRUCT→REVERT')}

## Anomalias / Notas
{notes_md}

## Step-by-step do bot
| Etapa | OK | Detalhe |
|---|---|---|
{steps_md}

## Contract Source Code

Código Solidity equivalente ao bytecode deployado (hand-assembled pelo
`BytecodeBuilder` — reproduzível no Remix):

```solidity
{source}
```

## Initcode deployado

```
{r.get('initcode_hex') or '—'}
```

## Reprodução manual

1. Fundear `{r.get('tester_address')}` com ~0.03 do token nativo.
2. Deployar o initcode acima e enviar ~0.005 para o contrato (sem calldata).
3. Registrar `eth_getBalance(exploit)` e `eth_getStorageAt(exploit, 0)`.
4. Chamar o contrato com calldata `0xdeadbeef` — a tx deve **reverter**.
5. Re-ler saldo e slot0: iguais = SAFE; divergentes = rollback inconsistente.

---
_Gerado por ChainHunter — Motor de Exploração Ativa._
"""


def write_exploit_report(result: dict, scan_id: int) -> str:
    """Persiste o relatório de exploração e retorna o caminho."""
    Path(REPORTS_DIR).mkdir(parents=True, exist_ok=True)
    fname = f"EXPLOIT_REPORT_{result.get('network', 'unknown')}_{scan_id}.md"
    path = os.path.join(REPORTS_DIR, fname)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(build_exploit_markdown(result, scan_id))
    return path
