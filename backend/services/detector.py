"""
detector.py — State Differential Testing.

Orquestra o teste completo de rollback-inconsistency:

  1. SNAPSHOT   — estado do probe antes do trigger.
  2. TRIGGER    — tx real que executa SSTORE -> SELFDESTRUCT -> REVERT.
  3. SNAPSHOT   — estado depois do revert.
  4. ANÁLISE    — diff de saldo/storage/nonce -> SAFE | VULNERABLE | INCONCLUSIVE.

Hipótese testada (bug "DEBT/SELFDESTRUCT" da ApeChain):
  numa implementação correta de EVM, REVERT desfaz TODAS as mutações de
  estado do frame — inclusive o livro-caixa interno (balance do contrato,
  storage e qualquer ledger de "debt" de mecanismos de yield nativo).
  Se a chain mantém o saldo externo restaurado mas deixa a variável de
  debt zerada (ou o saldo aumenta), há inconsistência de rollback.
"""

from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from eth_account import Account
from eth_account.hdaccount import generate_mnemonic
from web3 import Web3

from .evm_engine import (
    BytecodeBuilder,
    EVMEngine,
    StateSnapshot,
    TxEvidence,
    TRIGGER_CALLDATA,
    GAS_FUND,
    GAS_TRIGGER,
)

logger = logging.getLogger("chainhunter.detector")


class Verdict(str, Enum):
    SAFE = "SAFE"
    VULNERABLE = "VULNERABLE"
    INCONCLUSIVE = "INCONCLUSIVE"
    INSUFFICIENT_FUNDS = "INSUFFICIENT_FUNDS"
    ERROR = "ERROR"


@dataclass
class ScanStep:
    name: str
    detail: str
    ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


@dataclass
class ScanResult:
    network: str
    chain_id: int
    verdict: Verdict
    tester_address: str
    probe_address: Optional[str] = None
    deploy_method: Optional[str] = None
    # evidências
    deploy_tx: Optional[TxEvidence] = None
    fund_tx: Optional[TxEvidence] = None
    trigger_tx: Optional[TxEvidence] = None
    before: Optional[StateSnapshot] = None
    after: Optional[StateSnapshot] = None
    # métricas do diff
    balance_delta_wei: int = 0
    storage_delta: Optional[dict[str, Any]] = None
    gas_differential: int = 0
    notes: list[str] = field(default_factory=list)
    steps: list[ScanStep] = field(default_factory=list)
    probe_initcode_hex: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "network": self.network,
            "chain_id": self.chain_id,
            "verdict": self.verdict.value,
            "tester_address": self.tester_address,
            "probe_address": self.probe_address,
            "deploy_method": self.deploy_method,
            "deploy_tx": self.deploy_tx.to_dict() if self.deploy_tx else None,
            "fund_tx": self.fund_tx.to_dict() if self.fund_tx else None,
            "trigger_tx": self.trigger_tx.to_dict() if self.trigger_tx else None,
            "before": self.before.to_dict() if self.before else None,
            "after": self.after.to_dict() if self.after else None,
            "balance_delta_wei": self.balance_delta_wei,
            "storage_delta": self.storage_delta,
            "gas_differential": self.gas_differential,
            "notes": self.notes,
            "steps": [{"name": s.name, "detail": s.detail, "ok": s.ok} for s in self.steps],
            "probe_initcode_hex": self.probe_initcode_hex,
        }


def derive_test_account(mnemonic: Optional[str] = None) -> tuple[LocalAccount_like, str]:  # type: ignore[name-defined]
    """
    Deriva a carteira de teste via BIP-39/BIP-44 (m/44'/60'/0'/0/0).

    mnemonic=None -> gera aleatória (produção). Mnemonic fixa -> reprodutível
    em ambiente de desenvolvimento (definida em settings.test_mnemonic).
    """
    Account.enable_unaudited_hdwallet_features()
    if mnemonic is None:
        mnemonic = generate_mnemonic(num_words=12, lang="english")
    # chave privada hex (64 chars) também é aceita — detecta pelo formato
    pk = mnemonic.lower().removeprefix("0x")
    if len(pk) == 64 and all(c in "0123456789abcdef" for c in pk):
        return Account.from_key("0x" + pk), mnemonic
    acct = Account.from_mnemonic(mnemonic, account_path="m/44'/60'/0'/0/0")
    return acct, mnemonic


# Type alias para não depender de import circular no type checker
LocalAccount_like = Any


class StateDifferentialDetector:
    """Implementa o algoritmo completo de diff-testing de rollback."""

    def __init__(
        self,
        rpc_url: str,
        explorer_base_url: str,
        network_name: str,
        mnemonic: Optional[str] = None,
        min_balance_wei: int = 30_000_000_000_000_000,  # ~0.03 ETH budget de gas
        funding_amount_wei: int = 5_000_000_000_000_000,  # saldo seedado no probe (~0.005)
    ) -> None:
        acct, used_mnemonic = derive_test_account(mnemonic)
        self.mnemonic = used_mnemonic
        self.engine = EVMEngine(rpc_url, acct.key.hex())
        self.explorer_base_url = explorer_base_url.rstrip("/")
        self.network_name = network_name
        self.min_balance_wei = min_balance_wei
        self.funding_amount_wei = funding_amount_wei

    # ------------------------------------------------------------------
    def _expl(self, tx_hash: str) -> str:
        return f"{self.explorer_base_url}/tx/{tx_hash}" if self.explorer_base_url else ""

    def _annotate(self, ev: Optional[TxEvidence]) -> None:
        if ev:
            ev.explorer_url = self._expl(ev.tx_hash)

    # ------------------------------------------------------------------
    def run(self) -> ScanResult:
        """Executa o scan completo. Nunca levanta — erro vira veredito ERROR."""
        res = ScanResult(
            network=self.network_name,
            chain_id=self.engine.chain_id,
            verdict=Verdict.INCONCLUSIVE,
            tester_address=self.engine.account.address,
        )
        try:
            self._run_inner(res)
        except Exception as exc:  # noqa: BLE001 — queremos a falha no relatório
            logger.exception("Falha durante o scan")
            res.verdict = Verdict.ERROR
            res.notes.append(f"Erro fatal: {exc!r}")
            res.steps.append(ScanStep("fatal_error", repr(exc), ok=False))
        return res

    # ------------------------------------------------------------------
    def _run_inner(self, res: ScanResult) -> None:
        eng = self.engine
        w3 = eng.w3

        # ---------- Passo 0: sanity da carteira ----------
        tester_balance = eng.get_balance(eng.account.address)
        res.steps.append(
            ScanStep("wallet_check", f"tester={eng.account.address} balance={tester_balance} wei")
        )
        if tester_balance < self.min_balance_wei:
            res.verdict = Verdict.INSUFFICIENT_FUNDS
            res.notes.append(
                f"Saldo insuficiente: {tester_balance} wei < mínimo {self.min_balance_wei} wei. "
                f"Fundeie {eng.account.address} e rode novamente."
            )
            return

        # ---------- Passo 1: deploy do probe (CREATE2) ----------
        initcode = BytecodeBuilder.probe_initcode()
        res.probe_initcode_hex = "0x" + initcode.hex()
        salt = secrets.token_bytes(32)
        probe_addr, deploy_ev, method = eng.deploy_create2(initcode, salt=salt)
        self._annotate(deploy_ev)
        res.deploy_tx = deploy_ev
        res.probe_address = probe_addr
        res.deploy_method = method
        res.steps.append(
            ScanStep("probe_deploy", f"{method} -> {probe_addr}", ok=deploy_ev.status == 1)
        )
        if deploy_ev.status != 1:
            res.verdict = Verdict.ERROR
            res.notes.append("Deploy do probe falhou/reverteu.")
            return

        # ---------- Passo 2: funding do probe ----------
        # O probe aceita ETH quando chamado sem calldata (runtime termina em STOP).
        fund_ev = eng.send_tx(to=probe_addr, data=b"", value=self.funding_amount_wei, gas=GAS_FUND)
        self._annotate(fund_ev)
        res.fund_tx = fund_ev
        res.steps.append(
            ScanStep("probe_fund", f"{self.funding_amount_wei} wei", ok=fund_ev.status == 1)
        )
        if fund_ev.status != 1:
            res.verdict = Verdict.ERROR
            res.notes.append("Funding do probe reverteu — runtime incorreto?")
            return

        # ---------- Passo 3: SNAPSHOT BEFORE ----------
        res.before = eng.snapshot_state(probe_addr)
        res.steps.append(
            ScanStep(
                "snapshot_before",
                f"block={res.before.block_number} balance={res.before.balance_wei} "
                f"slot0={res.before.storage_slot0}",
            )
        )

        # ---------- Passo 4: simulação (eth_call) ----------
        reverted_sim, reason = eng.simulate_call(probe_addr, TRIGGER_CALLDATA)
        res.steps.append(
            ScanStep(
                "eth_call_preflight",
                f"revert_simulado={reverted_sim} motivo={reason[:120] or '—'}",
                ok=reverted_sim,
            )
        )
        # Estimativa de gas para o "gas differential"
        try:
            gas_est = w3.eth.estimate_gas(
                {"from": eng.account.address, "to": probe_addr, "data": TRIGGER_CALLDATA}
            )
        except Exception:
            gas_est = GAS_TRIGGER  # estimate falha em calls que revertem em alguns clients

        # ---------- Passo 5: TRIGGER REAL (deve reverter) ----------
        trigger_ev = eng.send_tx(
            to=probe_addr, data=TRIGGER_CALLDATA, value=0, gas=GAS_TRIGGER
        )
        self._annotate(trigger_ev)
        res.trigger_tx = trigger_ev
        trigger_ev.trace = eng.trace_transaction(trigger_ev.tx_hash)
        res.steps.append(
            ScanStep(
                "trigger_tx",
                f"hash={trigger_ev.tx_hash} status={trigger_ev.status} "
                f"gasUsed={trigger_ev.gas_used}",
                ok=trigger_ev.status == 0,
            )
        )
        res.gas_differential = gas_est - trigger_ev.gas_used

        # ---------- Passo 6: SNAPSHOT AFTER ----------
        res.after = eng.snapshot_state(probe_addr)
        res.steps.append(
            ScanStep(
                "snapshot_after",
                f"block={res.after.block_number} balance={res.after.balance_wei} "
                f"slot0={res.after.storage_slot0}",
            )
        )

        # ---------- Passo 7: análise diferencial ----------
        self._analyze(res)

    # ------------------------------------------------------------------
    def _analyze(self, res: ScanResult) -> None:
        """
        Critérios de veredito:

        * Tx do trigger DEVE ter revertido (status=0). Se executou com
          sucesso, o payload não seguiu o caminho SELFDESTRUCT->REVERT.
        * Chain saudável: após revert, balance/slot0/nonce do probe voltam
          EXATAMENTE ao snapshot "before".
        * Suspeitas de inconsistência:
            - balance_delta > 0  -> saldo criado do nada (double-credit).
            - slot0 alterado     -> storage persistiu apesar do revert.
            - code removido      -> SELFDESTRUCT persistiu apesar do revert.
            - balance_delta < 0  -> fundo cobrado mas não devolvido.
        """
        before, after, trig = res.before, res.after, res.trigger_tx
        if not (before and after and trig):
            res.verdict = Verdict.INCONCLUSIVE
            res.notes.append("Evidências incompletas para análise.")
            return

        res.balance_delta_wei = after.balance_wei - before.balance_wei
        slot0_before_int = int(before.storage_slot0, 16)
        slot0_after_int = int(after.storage_slot0, 16)
        res.storage_delta = {
            "slot0_before": before.storage_slot0,
            "slot0_after": after.storage_slot0,
            "restored": slot0_after_int == slot0_before_int,
        }

        anomalies: list[str] = []

        if trig.status != 0:
            anomalies.append(
                "Trigger NÃO reverteu (status=1): caminho SELFDESTRUCT->REVERT não executado."
            )

        if res.balance_delta_wei > 0:
            anomalies.append(
                f"Saldo AUMENTOU {res.balance_delta_wei} wei após revert — possível double-credit."
            )
        elif res.balance_delta_wei < 0:
            anomalies.append(
                f"Saldo diminuiu {abs(res.balance_delta_wei)} wei — fundo não devolvido no rollback."
            )

        if slot0_after_int != slot0_before_int:
            anomalies.append(
                f"Storage slot0 persistiu mutação ({before.storage_slot0} -> "
                f"{after.storage_slot0}) apesar do REVERT."
            )

        if len(after.code_hex) <= 2 and len(before.code_hex) > 2:
            anomalies.append(
                "Bytecode do probe sumiu — SELFDESTRUCT persistiu apesar do REVERT."
            )

        res.notes.extend(anomalies)

        if not anomalies and trig.status == 0:
            res.verdict = Verdict.SAFE
            res.notes.append(
                "Rollback íntegro: saldo, storage e código restaurados após REVERT."
            )
        elif anomalies:
            res.verdict = Verdict.VULNERABLE
        else:
            res.verdict = Verdict.INCONCLUSIVE
