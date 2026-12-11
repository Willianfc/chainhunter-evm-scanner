import { NetworkInfo } from "../services/api";

interface Props {
  networks: NetworkInfo[];
  selected: string;
  onChange: (id: string) => void;
}

export function NetworkSelector({ networks, selected, onChange }: Props) {
  return (
    <div>
      <label
        htmlFor="network-select"
        style={{ display: "block", fontSize: 13, color: "#8b93a7", marginBottom: 6 }}
      >
        Rede alvo
      </label>
      <select
        id="network-select"
        value={selected}
        onChange={(e) => onChange(e.target.value)}
        style={{
          background: "#0b0f19",
          color: "#e6e9f0",
          border: "1px solid #1f2937",
          borderRadius: 8,
          padding: "10px 12px",
          fontSize: 14,
          minWidth: 280,
        }}
      >
        {networks.map((n) => (
          <option key={n.network_id} value={n.network_id}>
            {n.display_name}
            {n.is_testnet ? " (testnet)" : ""}
          </option>
        ))}
      </select>
    </div>
  );
}
