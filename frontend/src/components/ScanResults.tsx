import { CSSProperties } from "react";
import { ScanResult } from "../services/api";
import { ExploitVisualizer, StrategyVisualizer } from "./ExploitVisualizer";

interface Props {
  scans: ScanResult[];
  onViewReport: (scanId: number) => void;
  onClear?: () => void;
}

const VERDICT_STYLE: Record<string, { bg: string; fg: string; label: string }> = {
  CONFIRMED: { bg: "#7f1d1d", fg: "#fca5a5", label: "CONFIRMED (CRITICAL)" },
  VULNERABLE: { bg: "#7f1d1d", fg: "#fca5a5", label: "VULNERABLE" },
  SAFE: { bg: "#14532d", fg: "#86efac", label: "SAFE" },
  NOT_FOUND: { bg: "#14532d", fg: "#86efac", label: "NOT FOUND" },
  ANOMALY: { bg: "#4c1d95", fg: "#c4b5fd", label: "ANOMALY (EVM DIVERGENCE)" },
  INCONCLUSIVE: { bg: "#713f12", fg: "#fde047", label: "INCONCLUSIVE" },
  INSUFFICIENT_FUNDS: { bg: "#1e3a8a", fg: "#93c5fd", label: "INSUFFICIENT FUNDS" },
  ERROR: { bg: "#4a1d1d", fg: "#fda4af", label: "ERROR" },
};

function VerdictBadge({ verdict }: { verdict: string }) {
  const s = VERDICT_STYLE[verdict] ?? { bg: "#374151", fg: "#d1d5db", label: verdict };
  return (
    <span
      style={{
        background: s.bg,
        color: s.fg,
        borderRadius: 6,
        padding: "4px 12px",
        fontSize: 12,
        fontWeight: 700,
        letterSpacing: 0.4,
      }}
    >
      {s.label}
    </span>
  );
}

function formatWei(wei: number): string {
  if (wei === 0) return "0";
  return `${wei.toLocaleString()} wei (${(wei / 1e18).toFixed(8)})`;
}

const styles: Record<string, CSSProperties> = {
  card: {
    background: "#0b0f19",
    border: "1px solid #1f2937",
    borderRadius: 10,
    padding: "16px 18px",
    marginBottom: 14,
  },
  row: { display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" },
  net: { fontWeight: 700, fontSize: 15 },
  meta: { color: "#8b93a7", fontSize: 12 },
  sectionTitle: {
    color: "#8b93a7",
    fontSize: 11,
    textTransform: "uppercase",
    letterSpacing: 1,
    marginTop: 14,
    marginBottom: 6,
  },
  link: { color: "#60a5fa", fontFamily: "monospace", fontSize: 12, wordBreak: "break-all" },
  delta: { fontFamily: "monospace", fontSize: 15, fontWeight: 700 },
  pre: {
    background: "#0a0e17",
    border: "1px solid #1f2937",
    borderRadius: 8,
    padding: 12,
    fontSize: 11,
    lineHeight: 1.5,
    overflowX: "auto",
    color: "#a5d6ff",
    maxHeight: 320,
    overflowY: "auto",
  },
  err: { color: "#fda4af", fontSize: 13, marginTop: 8 },
  notes: { color: "#9ca3af", fontSize: 12, marginTop: 6 },
  reportBtn: {
    background: "transparent",
    color: "#60a5fa",
    border: "1px solid #1f2937",
    borderRadius: 6,
    padding: "5px 12px",
    cursor: "pointer",
    fontSize: 12,
  },
};

function EvidenceBlock({ s }: { s: ScanResult }) {
  // `result` carrega o payload completo do exploiter (scans /scan/execute)
  const r = (s.result ?? {}) as Record<string, unknown>;
  const source = (r?.contract_source_code as string) || null;
  const explorerUrl = (r?.explorer_url as string) || null;
  const txHash = s.trigger_tx_hash;
  const notes = (r?.notes as string[]) || [];
  const error = (r?.error as string) || null;

  // Delta positivo = prova de inconsistência (verde per spec), zero = seguro (vermelho)
  const deltaColor = s.balance_delta_wei > 0 ? "#86efac" : "#f87171";

  return (
    <div>
      <div style={styles.sectionTitle}>Evidência Técnica</div>

      <div style={styles.row}>
        <span style={styles.meta}>Tx Hash:</span>
        {txHash ? (
          explorerUrl ? (
            <a href={explorerUrl} target="_blank" rel="noreferrer" style={styles.link}>
              {txHash}
            </a>
          ) : (
            <code style={styles.link}>{txHash}</code>
          )
        ) : (
          <span style={styles.meta}>—</span>
        )}
      </div>

      <div style={{ ...styles.row, marginTop: 8 }}>
        <span style={styles.meta}>Delta de Saldo:</span>
        <span style={{ ...styles.delta, color: deltaColor }}>
          {s.balance_delta_wei > 0 ? "+" : ""}
          {formatWei(s.balance_delta_wei)}
        </span>
      </div>

      {error && <div style={styles.err}>⚠ {error}</div>}

      {notes.length > 0 && (
        <div style={styles.notes}>
          {notes.slice(0, 4).map((n, i) => (
            <div key={i}>• {n}</div>
          ))}
        </div>
      )}
      {Boolean(s.result?.strategy) && (
        <StrategyVisualizer result={s.result} />
      )}

      {(Array.isArray(s.result?.cycles) || Boolean(s.result?.bridge_result)) && (
        <ExploitVisualizer result={s.result} />
      )}

      {source && (
        <>
          <div style={styles.sectionTitle}>Contract Source Code (Solidity equivalente)</div>
          <pre style={styles.pre}>{source}</pre>
        </>
      )}
    </div>
  );
}

export function ScanResults({ scans, onViewReport, onClear }: Props) {
  if (!scans.length) {
    return <p style={{ color: "#8b93a7", fontSize: 14 }}>Nenhum scan executado ainda.</p>;
  }
  return (
    <div>
      {onClear && (
        <div style={{ display: "flex", justifyContent: "flex-end", marginBottom: 10 }}>
          <button
            style={{ ...styles.reportBtn, color: "#fda4af" }}
            onClick={onClear}
          >
            Limpar histórico
          </button>
        </div>
      )}
      {scans.map((s) => (
        <div key={s.scan_id} style={styles.card}>
          <div style={styles.row}>
            <span style={styles.net}>{s.network}</span>
            <VerdictBadge verdict={s.verdict} />
            <span style={styles.meta}>
              scan #{s.scan_id} · chain {s.chain_id} · block {s.block_number ?? "—"}
            </span>
            <span style={{ marginLeft: "auto" }}>
              {s.report_path && (
                <button style={styles.reportBtn} onClick={() => onViewReport(s.scan_id)}>
                  Ver relatório .md
                </button>
              )}
            </span>
          </div>
          <EvidenceBlock s={s} />
        </div>
      ))}
    </div>
  );
}

