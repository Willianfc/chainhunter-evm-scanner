"""bridge_validator.py — Teste de Conversão Real.

Dado um saldo (potencialmente artificial, gerado por bug de ledger), tenta
movê-lo para outra rede via bridge oficial (OFT LayerZero ou bridge nativa
de deposit/lock). A hipótese testada: a rede aceita saldo inconsistente em
operações financeiras reais — prova que transforma "anomalia" em "vulnerabilidade".

Modos:
  - SIMULATION: eth_call na interface da bridge (grátis). Tenta também
    eth_call com state-override de saldo inflado quando o RPC suporta —
    isso responde "a bridge validaria o saldo falso?" sem mover fundos.
  - REAL: envia a tx de bridge de verdade (gasta o saldo da carteira).

Todas as chamadas são registradas em logs/exploit_trace.log.
"""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from eth_utils import keccak
from web3 import Web3

from .evm_engine import EVMEngine, TxEvidence

logger = logging.getLogger("chainhunter.bridge")

TRACE_LOG = os.path.join("logs", "exploit_trace.log")


def _trace(event: str, **fields: Any) -> None:
    """Append de uma linha JSON no trace de exploração."""
    os.makedirs(os.path.dirname(TRACE_LOG), exist_ok=True)
    line = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": event, **fields}
    with open(TRACE_LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(line) + "\n")


# ----------------------------------------------------------------------
# Calldata builders — interfaces de bridge mais comuns
# ----------------------------------------------------------------------

def _selector(sig: str) -> bytes:
    return keccak(text=sig)[:4]


def _addr(a: str) -> bytes:
    return bytes(12) + bytes.fromhex(a.removeprefix("0x").lower())


def _u256(v: int) -> bytes:
    return v.to_bytes(32, "big")


def build_oft_send_call(
    dst_chain_id: int,
    to_address: str,
    amount_wei: int,
    refund_address: str,
) -> bytes:
    """
    LayerZero OFT V1:
      send(uint16 _dstChainId, bytes _toAddress, uint256 _amount,
           address payable _refundAddress, address _zroPaymentAddress,
           bytes _adapterParams)
    """
    sig = "send(uint16,bytes,uint256,address,address,bytes)"
    to_bytes = bytes.fromhex(to_address.removeprefix("0x").lower())
    adapter = bytes.fromhex("00010000000000000000000000000000000000000000000000000000000000030d40")  # version1 gas 200k
    head = (
        _selector(sig)
        + _u256(dst_chain_id)
        + _u256(0xC0)          # offset _toAddress (6 * 32)
        + _u256(amount_wei)
        + _addr(refund_address)
        + _addr("0x" + "0" * 40)  # zroPaymentAddress = zero
        + _u256(0x100)         # offset _adapterParams (8 * 32 = 256)
    )
    tail_to = _u256(len(to_bytes)) + to_bytes.ljust(32, b"\x00")
    tail_ad = _u256(len(adapter)) + adapter.ljust(32, b"\x00")
    return head + tail_to + tail_ad


def build_native_deposit_call(to_address: str, amount_wei: int) -> bytes:
    """
    Bridge nativa genérica — deposit(address,uint256). Muitas bridges
    nativas usam deposit() com msg.value; cobrimos ambos os padrões via
    kind="native" com value enviado na tx em vez de param.
    """
    sig = "deposit(address,uint256)"
    return _selector(sig) + _addr(to_address) + _u256(amount_wei)


# ----------------------------------------------------------------------
@dataclass
class BridgeAttempt:
    """Evidência de uma tentativa de conversão cross-chain."""

    bridge_address: str
    kind: str
    dest_network: str
    dest_chain_id: int
    amount_wei: int
    simulation_ok: bool = False
    simulation_detail: str = ""
    source_tx_hash: Optional[str] = None
    dest_tx_hash: Optional[str] = None
    status: str = "SIMULATED"  # SIMULATED | CONFIRMED | FAILED | NO_BRIDGE
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "bridge_address": self.bridge_address,
            "kind": self.kind,
            "dest_network": self.dest_network,
            "dest_chain_id": self.dest_chain_id,
            "amount_sent": self.amount_wei,
            "simulation_ok": self.simulation_ok,
            "simulation_detail": self.simulation_detail,
            "source_tx_hash": self.source_tx_hash,
            "dest_tx_hash": self.dest_tx_hash,
            "status": self.status,
            "notes": self.notes,
        }


class BridgeValidator:
    """Valida se a rede aceita um saldo (real ou inflado) numa bridge."""

    def __init__(
        self,
        engine: EVMEngine,
        bridge_address: str,
        kind: str = "native",
        dest_network: str = "ethereum",
        dest_chain_id: int = 1,
    ) -> None:
        self.eng = engine
        self.bridge = bridge_address
        self.kind = kind
        self.dest_network = dest_network
        self.dest_chain_id = dest_chain_id

    # ------------------------------------------------------------------
    def build_calldata(self, amount_wei: int, recipient: str) -> bytes:
        if self.kind == "oft":
            return build_oft_send_call(
                self.dest_chain_id, recipient, amount_wei,
                refund_address=self.eng.account.address,
            )
        return build_native_deposit_call(recipient, amount_wei)

    # ------------------------------------------------------------------
    def simulate(
        self, calldata: bytes, value_wei: int, inflated_balance_wei: int = 0
    ) -> tuple[bool, str]:
        """
        eth_call na interface da bridge. Se inflated_balance_wei > 0, tenta
        state-override — nem todo RPC público suporta; fallback p/ call comum.
        """
        sender = self.eng.account.address
        tx: dict[str, Any] = {
            "from": sender,
            "to": Web3.to_checksum_address(self.bridge),
            "data": "0x" + calldata.hex(),
            "value": hex(value_wei),
        }
        try:
            if inflated_balance_wei > 0:
                try:
                    self.eng.w3.eth.call(
                        tx, "latest",
                        {sender: {"balance": hex(inflated_balance_wei)}},
                    )
                    return True, "eth_call com state-override de saldo inflado OK"
                except Exception:
                    pass  # RPC sem suporte a override — cai pro call comum
            self.eng.w3.eth.call(tx)
            return True, "eth_call OK — interface da bridge aceita a chamada"
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)[:200]

    # ------------------------------------------------------------------
    def attempt_conversion(
        self,
        amount_wei: int,
        recipient: str,
        inflated_balance_wei: int = 0,
        send_real: bool = False,
    ) -> BridgeAttempt:
        """
        Fluxo completo: simula → (opcional) envia tx real → classifica.
        send_real=False é o padrão seguro: prova aceitação de interface
        sem depender de liquidez/relayer da bridge.
        """
        att = BridgeAttempt(
            bridge_address=self.bridge,
            kind=self.kind,
            dest_network=self.dest_network,
            dest_chain_id=self.dest_chain_id,
            amount_wei=amount_wei,
        )
        if not self.bridge:
            att.status = "NO_BRIDGE"
            att.notes.append(
                f"Nenhuma bridge configurada p/ esta rede — configure "
                f"BRIDGE_<ID> no .env para testar conversão real."
            )
            _trace("bridge_skip", reason="no_bridge", network=self.dest_network)
            return att

        calldata = self.build_calldata(amount_wei, recipient)
        value = amount_wei if self.kind == "native" else 0
        ok, detail = self.simulate(calldata, value, inflated_balance_wei)
        att.simulation_ok = ok
        att.simulation_detail = detail
        _trace(
            "bridge_simulate", bridge=self.bridge, kind=self.kind,
            amount=amount_wei, ok=ok, detail=detail[:150],
        )

        if not send_real:
            att.status = "SIMULATED" if ok else "FAILED"
            if ok:
                att.notes.append(
                    "Bridge Call Simulation Successful — a interface do "
                    "contrato de bridge aceita a chamada com esse valor."
                )
            else:
                att.notes.append(f"Simulação reverteu: {detail}")
            return att

        # ------- tx real -------
        try:
            ev: TxEvidence = self.eng.send_tx(
                to=self.bridge, data=calldata, value=value, gas=500_000
            )
        except Exception as exc:  # noqa: BLE001
            att.status = "FAILED"
            att.notes.append(f"Envio falhou: {str(exc)[:200]}")
            _trace("bridge_send_error", error=str(exc)[:200])
            return att

        att.source_tx_hash = ev.tx_hash
        _trace(
            "bridge_send", tx=ev.tx_hash, status=ev.status, gas=ev.gas_used
        )
        if ev.status == 1:
            att.status = "CONFIRMED"
            att.notes.append(
                f"Bridge lock confirmado na origem (tx {ev.tx_hash}). "
                f"A chegada em {self.dest_network} depende do relayer da "
                f"bridge — monitore o explorer da destino."
            )
        else:
            att.status = "FAILED"
            att.notes.append("Tx de bridge reverteu na origem (status=0).")
        return att
