/**
 * api.ts — Cliente HTTP tipado para o backend ChainHunter.
 * Em dev, o vite proxy redireciona /api para localhost:8000.
 */

export interface NetworkInfo {
  network_id: string;
  display_name: string;
  explorer_base_url: string;
  is_testnet: boolean;
}

export interface ScanResult {
  scan_id: number;
  network: string;
  chain_id: number;
  verdict: string;
  tester_address: string;
  probe_address: string | null;
  trigger_tx_hash: string | null;
  block_number: number | null;
  balance_delta_wei: number;
  report_path: string | null;
  result: Record<string, unknown>;
}

export interface ReportResponse {
  scan_id: number;
  markdown: string;
}

const BASE = "/api";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!res.ok) {
    const detail = await res.text().catch(() => res.statusText);
    throw new Error(`HTTP ${res.status}: ${detail}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  listNetworks: () => request<NetworkInfo[]>("/networks"),

  runScan: (networkId: string) =>
    request<ScanResult>("/scan", {
      method: "POST",
      body: JSON.stringify({ network_id: networkId }),
    }),

  executeExploit: (
    networkId: string,
    strategyType = "ROLLBACK",
    loops = 10,
    iterations = 10,
    walletAddress?: string,
  ) =>
    request<ScanResult>("/scan/execute", {
      method: "POST",
      body: JSON.stringify({
        network_id: networkId,
        wallet_address: walletAddress ?? null,
        strategy_type: strategyType,
        loops,
        iterations,
      }),
    }),

  fullExploit: (networkId: string, maxCycles = 5, sendBridgeTx = false) =>
    request<ScanResult>("/scan/full_exploit", {
      method: "POST",
      body: JSON.stringify({
        network_id: networkId,
        wallet_address: null,
        max_cycles: maxCycles,
        send_bridge_tx: sendBridgeTx,
      }),
    }),

  listScans: (limit = 50) => request<ScanResult[]>(`/scans?limit=${limit}`),

  clearScans: () =>
    request<{ deleted: number }>("/scans", { method: "DELETE" }),

  getReport: (scanId: number) =>
    request<ReportResponse>(`/scans/${scanId}/report`),
};
