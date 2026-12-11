import { CSSProperties } from "react";

/**
 * StrategySelector — "Modo de Ataque" do MultiVectorExploiter.
 * Cada modo ajusta os parâmetros do scan (loops p/ reentrância,
 * iterações p/ precisão). ROLLBACK é o detector DEBT original.
 */

export type StrategyType = "ROLLBACK" | "REENTRANCY" | "PRECISION" | "COLLISION" | "MEV" | "TOKEN";

interface StrategyDef {
  id: StrategyType;
  icon: string;
  label: string;
  desc: string;
  paramLabel?: string;
}

export const STRATEGY_ORDER: StrategyType[] = [
  "ROLLBACK",
  "REENTRANCY",
  "PRECISION",
  "COLLISION",
  "MEV",
  "TOKEN",
];

const STRATEGIES: StrategyDef[] = [
  { id: "ROLLBACK", icon: "⏪", label: "Rollback", desc: "SELFDESTRUCT+REVERT — crédito sobrevive ao rollback?" },
  { id: "REENTRANCY", icon: "🔄", label: "Reentrância", desc: "Bank reentrante + atacante recursivo — mede depth", paramLabel: "Loops" },
  { id: "PRECISION", icon: "📉", label: "Precisão", desc: "N micro-depósitos — ledger trunca sub-wei?", paramLabel: "Iterações" },
  { id: "COLLISION", icon: "🎯", label: "Collision", desc: "CREATE2 salt fixo — ocupação / redeploy ilegal" },
  { id: "MEV", icon: "⚡", label: "MEV", desc: "Tips diferentes — validador honra prioridade?" },
  { id: "TOKEN", icon: "🪙", label: "Token", desc: "MockWETH próprio — conversão nativo→token fiel?", paramLabel: "Depósitos" },
];

interface Props {
  value: StrategyType;
  onChange: (s: StrategyType) => void;
  param: number;
  onParam: (n: number) => void;
  disabled?: boolean;
}

export function StrategySelector({ value, onChange, param, onParam, disabled }: Props) {
  const active = STRATEGIES.find((s) => s.id === value);
  return (
    <div>
      <div style={styles.label}>Modo de Ataque</div>
      <div style={styles.grid}>
        {STRATEGIES.map((s) => {
          const on = s.id === value;
          return (
            <button
              key={s.id}
              style={{
                ...styles.card,
                borderColor: on ? "#7c3aed" : "#1f2937",
                background: on ? "#1e1b34" : "#0b0f19",
                opacity: disabled && !on ? 0.5 : 1,
              }}
              onClick={() => onChange(s.id)}
              disabled={disabled}
              title={s.desc}
            >
              <span style={styles.icon}>{s.icon}</span>
              <span style={{ ...styles.name, color: on ? "#c4b5fd" : "#c9d1e3" }}>
                {s.label}
              </span>
            </button>
          );
        })}
      </div>
      {active && <p style={styles.desc}>{active.desc}</p>}
      {active?.paramLabel && (
        <div style={styles.paramRow}>
          <span style={styles.desc}>{active.paramLabel}:</span>
          <input
            type="number"
            min={1}
            max={value === "REENTRANCY" ? 20 : 50}
            value={param}
            onChange={(e) => onParam(Math.max(1, Number(e.target.value) || 1))}
            style={styles.input}
            disabled={disabled}
          />
        </div>
      )}
    </div>
  );
}

const styles: Record<string, CSSProperties> = {
  label: {
    color: "#8b93a7",
    fontSize: 11,
    textTransform: "uppercase",
    letterSpacing: 1,
    marginBottom: 8,
  },
  grid: { display: "flex", gap: 8, flexWrap: "wrap" },
  card: {
    display: "flex",
    alignItems: "center",
    gap: 7,
    padding: "8px 13px",
    borderRadius: 8,
    border: "1px solid #1f2937",
    cursor: "pointer",
    fontSize: 13,
  },
  icon: { fontSize: 15 },
  name: { fontWeight: 600 },
  desc: { color: "#8b93a7", fontSize: 12, marginTop: 8 },
  paramRow: { display: "flex", alignItems: "center", gap: 10, marginTop: 6 },
  input: {
    width: 72,
    background: "#111827",
    border: "1px solid #1f2937",
    borderRadius: 6,
    color: "#c9d1e3",
    padding: "5px 8px",
    fontSize: 13,
  },
};
