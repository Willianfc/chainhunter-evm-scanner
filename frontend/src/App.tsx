import { CSSProperties, useCallback, useEffect, useState } from "react";
import { api, NetworkInfo, ScanResult } from "./services/api";
import { NetworkSelector } from "./components/NetworkSelector";
import { ScanResults } from "./components/ScanResults";
import { STRATEGY_ORDER, StrategySelector, StrategyType } from "./components/StrategySelector";
import { VulnerabilityReport } from "./components/VulnerabilityReport";

const styles: Record<string, CSSProperties> = {
  page: {
    fontFamily: "'Inter', system-ui, sans-serif",
    background: "#0b0f19",
    color: "#e6e9f0",
    minHeight: "100vh",
    padding: "32px 24px",
    boxSizing: "border-box",
  },
  container: { maxWidth: 1080, margin: "0 auto" },
  header: { marginBottom: 8 },
  title: { margin: 0, fontSize: 28, letterSpacing: 0.5 },
  subtitle: { color: "#8b93a7", marginTop: 6, fontSize: 14 },
  card: {
    background: "#121826",
    border: "1px solid #1f2937",
    borderRadius: 12,
    padding: 20,
    marginTop: 24,
  },
  button: {
    background: "#3b82f6",
    color: "#fff",
    border: "none",
    borderRadius: 8,
    padding: "10px 20px",
    fontSize: 14,
    fontWeight: 600,
    cursor: "pointer",
  },
  buttonDisabled: { opacity: 0.5, cursor: "not-allowed" },
  error: { color: "#f87171", marginTop: 12, fontSize: 14 },
};

export default function App() {
  const [networks, setNetworks] = useState<NetworkInfo[]>([]);
  const [selected, setSelected] = useState<string>("");
  const [scans, setScans] = useState<ScanResult[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reportScanId, setReportScanId] = useState<number | null>(null);
  const [strategy, setStrategy] = useState<StrategyType>("ROLLBACK");
  const [strategyParam, setStrategyParam] = useState(10);

  useEffect(() => {
    api.listNetworks().then((nets) => {
      setNetworks(nets);
      if (nets.length) setSelected(nets[0].network_id);
    }).catch((e) => setError(e.message));
    api.listScans().then(setScans).catch(() => undefined);
  }, []);

  const runScan = useCallback(async () => {
    if (!selected || running) return;
    setRunning(true);
    setError(null);
    try {
      const result = await api.runScan(selected);
      setScans((prev) => [result, ...prev]);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  }, [selected, running]);

  const clearHistory = useCallback(async () => {
    try {
      await api.clearScans();
      setScans([]);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  const runFullExploit = useCallback(async () => {
    if (!selected || running) return;
    setRunning(true);
    setError(null);
    try {
      const result = await api.fullExploit(selected);
      setScans((prev) => [result, ...prev]);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  }, [selected, running]);

  const runAllStrategies = useCallback(async () => {
    if (!selected || running) return;
    setRunning(true);
    setError(null);
    const errors: string[] = [];
    for (const st of STRATEGY_ORDER) {
      try {
        const r = await api.executeExploit(
          selected,
          st,
          strategyParam,
          strategyParam,
        );
        setScans((prev) => [r, ...prev]); // card aparece assim que termina
      } catch (e) {
        errors.push(`${st}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
    if (errors.length) setError(errors.join(" | "));
    setRunning(false);
  }, [selected, running, strategyParam]);

  const runExploit = useCallback(async () => {
    if (!selected || running) return;
    setRunning(true);
    setError(null);
    try {
      const result = await api.executeExploit(
        selected,
        strategy,
        strategyParam,
        strategyParam,
      );
      setScans((prev) => [result, ...prev]);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  }, [selected, running, strategy, strategyParam]);

  return (
    <div style={styles.page}>
      <div style={styles.container}>
        <header style={styles.header}>
          <h1 style={styles.title}>⛓️ ChainHunter</h1>
          <p style={styles.subtitle}>
            State Differential Testing — detecção de rollback inconsistency
            (DEBT/SELFDESTRUCT) em chains EVM via transações reais.
          </p>
        </header>

        <section style={styles.card}>
          <NetworkSelector
            networks={networks}
            selected={selected}
            onChange={setSelected}
          />
          <div style={{ marginTop: 16 }}>
            <StrategySelector
              value={strategy}
              onChange={setStrategy}
              param={strategyParam}
              onParam={setStrategyParam}
              disabled={running}
            />
          </div>
          <div style={{ marginTop: 16, display: "flex", gap: 10, alignItems: "center" }}>
            <button
              style={{
                ...styles.button,
                ...(running ? styles.buttonDisabled : {}),
              }}
              onClick={runScan}
              disabled={running || !selected}
            >
            <button
              style={{
                ...styles.button,
                background: "#0d9488",
                ...(running ? styles.buttonDisabled : {}),
              }}
              onClick={runAllStrategies}
              disabled={running || !selected}
            >
              {running ? "Executando…" : "🧪 Run All (5 vetores)"}
            </button>
              {running ? "Executando…" : "Run Deep Scan"}
            </button>
            <button
              style={{
                ...styles.button,
                background: "#dc2626",
                ...(running ? styles.buttonDisabled : {}),
              }}
              onClick={runExploit}
              disabled={running || !selected}
            >
              {running ? "Executando…" : `⚡ Execute ${strategy === "ROLLBACK" ? "Exploit" : strategy.charAt(0) + strategy.slice(1).toLowerCase()}`}
            </button>
            <button
              style={{
                ...styles.button,
                background: "#7c3aed",
                ...(running ? styles.buttonDisabled : {}),
              }}
              onClick={runFullExploit}
              disabled={running || !selected}
            >
              {running ? "Executando…" : "🪙 Full Exploit + Bridge"}
            </button>
            {running && (
              <span style={{ color: "#8b93a7", fontSize: 13 }}>
                Isso envia transações reais; pode levar 1–3 minutos.
              </span>
            )}
          </div>
          {error && <p style={styles.error}>{error}</p>}
        </section>

        <section style={styles.card}>
          <ScanResults
            scans={scans}
            onViewReport={setReportScanId}
            onClear={clearHistory}
          />
        </section>

        {reportScanId !== null && (
          <VulnerabilityReport
            scanId={reportScanId}
            onClose={() => setReportScanId(null)}
          />
        )}
      </div>
    </div>
  );
}
