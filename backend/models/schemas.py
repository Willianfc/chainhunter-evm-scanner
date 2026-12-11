"""schemas.py — Contratos Pydantic da API."""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field


class NetworkInfo(BaseModel):
    network_id: str
    display_name: str
    explorer_base_url: str
    is_testnet: bool


class ScanRequest(BaseModel):
    network_id: str = Field(..., description="ID da rede alvo (ex: 'apechain')")


class ExecuteScanRequest(BaseModel):
    """Request do Motor de Exploração Ativa."""
    network_id: str = Field(..., description="ID da rede alvo (ex: 'apechain')")
    wallet_address: Optional[str] = Field(
        default=None,
        description="Se omitido, usa a carteira derivada pelo backend.",
    )
    strategy_type: str = Field(
        default="ROLLBACK",
        description="Modo de ataque: ROLLBACK | REENTRANCY | PRECISION | COLLISION | MEV",
    )
    loops: int = Field(
        default=10, ge=1, le=20,
        description="Nº de níveis de reentrada (REENTRANCY).",
    )
    iterations: int = Field(
        default=10, ge=1, le=50,
        description="Nº de depósitos no teste de precisão (PRECISION).",
    )


class FullExploitRequest(BaseModel):
    """Request do Teste de Conversão Real (inflação + bridge)."""
    network_id: str = Field(..., description="ID da rede alvo")
    wallet_address: Optional[str] = Field(
        default=None,
        description="Se omitido, usa a carteira derivada pelo backend.",
    )
    max_cycles: int = Field(
        default=5, ge=1, le=10,
        description="Máximo de ciclos de inflação (1 tx por ciclo).",
    )
    send_bridge_tx: bool = Field(
        default=False,
        description="True envia a tx de bridge de verdade; False só simula via eth_call.",
    )


class ScanResponse(BaseModel):
    scan_id: int
    network: str
    chain_id: int
    verdict: str
    tester_address: str
    probe_address: Optional[str] = None
    trigger_tx_hash: Optional[str] = None
    block_number: Optional[int] = None
    balance_delta_wei: int = 0
    report_path: Optional[str] = None
    result: dict[str, Any] = Field(default_factory=dict)


class ReportResponse(BaseModel):
    scan_id: int
    markdown: str
