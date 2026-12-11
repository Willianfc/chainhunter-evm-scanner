"""routes.py — Endpoints REST do ChainHunter."""

from __future__ import annotations

import os

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..config import (
    MIN_TESTER_BALANCE_WEI,
    NETWORKS,
    PROBE_FUNDING_WEI,
    TEST_SECRET,
    get_network,
)
from ..models.database import ScanRecord, get_db
from ..models.schemas import (
    ExecuteScanRequest,
    FullExploitRequest,
    NetworkInfo,
    ReportResponse,
    ScanRequest,
    ScanResponse,
)
from ..services.detector import StateDifferentialDetector
from ..services.exploit_strategies import STRATEGIES, MultiVectorExploiter
from ..services.exploiter import EVMExploiter
from ..services.reporter import write_exploit_report, write_report

router = APIRouter(prefix="/api")


@router.get("/networks", response_model=list[NetworkInfo])
def list_networks() -> list[NetworkInfo]:
    """Redes configuradas e disponíveis para scan."""
    return [
        NetworkInfo(
            network_id=n.network_id,
            display_name=n.display_name,
            explorer_base_url=n.explorer_base_url,
            is_testnet=n.is_testnet,
        )
        for n in NETWORKS.values()
    ]


@router.post("/scan", response_model=ScanResponse)
def run_scan(req: ScanRequest, db: Session = Depends(get_db)) -> ScanResponse:
    """
    Executa um scan completo (síncrono). Scans envolvem múltiplas txs reais
    e podem levar 1–3 minutos dependendo do tempo de bloco da rede.
    """
    try:
        net = get_network(req.network_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    detector = StateDifferentialDetector(
        rpc_url=net.rpc_url,
        explorer_base_url=net.explorer_base_url,
        network_name=net.display_name,
        mnemonic=TEST_SECRET,  # None -> carteira aleatória por scan
        min_balance_wei=MIN_TESTER_BALANCE_WEI,
        funding_amount_wei=PROBE_FUNDING_WEI,
    )
    result = detector.run()

    record = ScanRecord(
        network=net.network_id,
        chain_id=result.chain_id,
        verdict=result.verdict.value,
        tester_address=result.tester_address,
        probe_address=result.probe_address,
        deploy_tx_hash=result.deploy_tx.tx_hash if result.deploy_tx else None,
        trigger_tx_hash=result.trigger_tx.tx_hash if result.trigger_tx else None,
        block_number=result.trigger_tx.block_number if result.trigger_tx else None,
        balance_delta_wei=result.balance_delta_wei,
        result_json=result.to_dict(),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    report_path = write_report(result, record.id)
    record.report_path = report_path
    db.commit()

    return ScanResponse(
        scan_id=record.id,
        network=record.network,
        chain_id=record.chain_id,
        verdict=record.verdict,
        tester_address=record.tester_address,
        probe_address=record.probe_address,
        trigger_tx_hash=record.trigger_tx_hash,
        block_number=record.block_number,
        balance_delta_wei=record.balance_delta_wei,
        report_path=record.report_path,
        result=record.result_json,
    )


@router.post("/scan/execute", response_model=ScanResponse)
def execute_exploit(req: ExecuteScanRequest, db: Session = Depends(get_db)) -> ScanResponse:
    """
    Motor de Exploração Ativa: deploya o RollbackProbe (CREATE2 interno +
    CALL com valor + SSTORE + SELFDESTRUCT + REVERT) e mede o delta de
    estado após o revert. Status: CONFIRMED / SAFE / ERROR.
    """
    try:
        net = get_network(req.network_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    strategy = req.strategy_type.upper()
    if strategy == "ROLLBACK":
        exploiter = EVMExploiter(
            network=net,
            mnemonic=TEST_SECRET,
            min_balance_wei=MIN_TESTER_BALANCE_WEI,
            funding_amount_wei=PROBE_FUNDING_WEI,
        )
        result = exploiter.execute_exploit(wallet_address=req.wallet_address)
        verdict = result["status"]
        probe_addr = result.get("exploit_address")
        delta = result.get("delta", 0)
        chain_id = result["chain_id"]
        tester = result["tester_address"]
    elif strategy in STRATEGIES:
        mv = MultiVectorExploiter(
            network_id=req.network_id,
            wallet_address=req.wallet_address,
        )
        try:
            result = mv.run(
                strategy,
                loops=req.loops,
                iterations=req.iterations,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        verdict = result.get("verdict", "ERROR")
        sub = result.get("result") or {}
        probe_addr = (
            sub.get("target_contract") or sub.get("bank")
            or sub.get("expected_address")
        )
        delta = sub.get("extracted_value") or sub.get("accumulated_diff") or 0
        chain_id = mv.chain_id
        tester = mv.tester
        result["status"] = verdict
        result["chain_id"] = chain_id
        result["tester_address"] = tester
    else:
        raise HTTPException(
            status_code=400,
            detail=f"strategy_type inválido '{req.strategy_type}'. Use {STRATEGIES}",
        )

    record = ScanRecord(
        network=net.network_id,
        chain_id=chain_id,
        verdict=verdict,  # SAFE | *_VULNERABLE | *_ANOMALY | ERROR | ...
        tester_address=tester,
        probe_address=probe_addr,
        deploy_tx_hash=(result.get("deploy_tx") or {}).get("tx_hash"),
        trigger_tx_hash=result.get("tx_hash") or (
            (result.get("result") or {}).get("tx_hash")
        ),
        block_number=result.get("block_number"),
        balance_delta_wei=delta,
        result_json=result,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    try:
        report_path = write_exploit_report(result, record.id)
    except Exception:  # noqa: BLE001 — formato novo sem template p/ report
        report_path = None
    record.report_path = report_path
    db.commit()

    return ScanResponse(
        scan_id=record.id,
        network=record.network,
        chain_id=record.chain_id,
        verdict=record.verdict,
        tester_address=record.tester_address,
        probe_address=record.probe_address,
        trigger_tx_hash=record.trigger_tx_hash,
        block_number=record.block_number,
        balance_delta_wei=record.balance_delta_wei,
        report_path=record.report_path,
        result=record.result_json,
    )


@router.post("/scan/full_exploit", response_model=ScanResponse)
def full_exploit(req: FullExploitRequest, db: Session = Depends(get_db)) -> ScanResponse:
    """
    Teste de Conversão Real: roda o loop de inflação (1 tx trigger por
    ciclo, medindo saldo do exploit após cada REVERT) e depois tenta
    converter o saldo via BridgeValidator — eth_call por padrão ou tx
    real quando send_bridge_tx=True.
    """
    try:
        net = get_network(req.network_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    exploiter = EVMExploiter(
        network=net,
        mnemonic=TEST_SECRET,
        min_balance_wei=MIN_TESTER_BALANCE_WEI,
        funding_amount_wei=PROBE_FUNDING_WEI,
    )
    result = exploiter.execute_inflation(
        wallet_address=req.wallet_address,
        max_cycles=req.max_cycles,
        send_bridge_tx=req.send_bridge_tx,
    )

    record = ScanRecord(
        network=net.network_id,
        chain_id=result["chain_id"],
        verdict=result["status"],  # VULNERABLE | CONFIRMED | ANOMALY | SAFE | ERROR
        tester_address=result["tester_address"],
        probe_address=result.get("exploit_address"),
        deploy_tx_hash=(result.get("deploy_tx") or {}).get("tx_hash"),
        trigger_tx_hash=result.get("tx_hash"),
        block_number=result.get("block_number"),
        balance_delta_wei=result.get("delta", 0),
        result_json=result,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    report_path = write_exploit_report(result, record.id)
    record.report_path = report_path
    db.commit()

    return ScanResponse(
        scan_id=record.id,
        network=record.network,
        chain_id=record.chain_id,
        verdict=record.verdict,
        tester_address=record.tester_address,
        probe_address=record.probe_address,
        trigger_tx_hash=record.trigger_tx_hash,
        block_number=record.block_number,
        balance_delta_wei=record.balance_delta_wei,
        report_path=record.report_path,
        result=record.result_json,
    )


@router.delete("/scans")
def clear_scans(db: Session = Depends(get_db)) -> dict:
    """Apaga todos os registros de scan (histórico do dashboard)."""
    deleted = db.query(ScanRecord).delete()
    db.commit()
    return {"deleted": deleted}


@router.get("/scans", response_model=list[ScanResponse])
def list_scans(limit: int = 50, db: Session = Depends(get_db)) -> list[ScanResponse]:
    """Histórico de scans, mais recentes primeiro."""
    rows = (
        db.query(ScanRecord).order_by(ScanRecord.id.desc()).limit(limit).all()
    )
    return [
        ScanResponse(
            scan_id=r.id,
            network=r.network,
            chain_id=r.chain_id,
            verdict=r.verdict,
            tester_address=r.tester_address,
            probe_address=r.probe_address,
            trigger_tx_hash=r.trigger_tx_hash,
            block_number=r.block_number,
            balance_delta_wei=r.balance_delta_wei,
            report_path=r.report_path,
            result=r.result_json or {},
        )
        for r in rows
    ]


@router.get("/scans/{scan_id}/report", response_model=ReportResponse)
def get_report(scan_id: int, db: Session = Depends(get_db)) -> ReportResponse:
    """Retorna o conteúdo Markdown do relatório de um scan."""
    record = db.get(ScanRecord, scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan não encontrado")
    if not record.report_path or not os.path.exists(record.report_path):
        raise HTTPException(status_code=404, detail="Relatório não encontrado")
    with open(record.report_path, "r", encoding="utf-8") as fh:
        return ReportResponse(scan_id=scan_id, markdown=fh.read())
    with open(record.report_path, "r", encoding="utf-8") as fh:
        return ReportResponse(scan_id=scan_id, markdown=fh.read())
