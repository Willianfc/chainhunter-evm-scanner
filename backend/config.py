"""
config.py — Configuração central do ChainHunter.

Redes alvo são declaradas aqui; RPCs sensíveis podem ser sobrescritas via
variáveis de ambiente (ex: RPC_APECHAIN). Nunca commite chaves/URLs com
tokens em texto claro — use .env.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

# Carrega .env da raiz do projeto (bot-scanner/.env) se existir
try:
    from dotenv import load_dotenv

    load_dotenv(os.path.join(os.path.dirname(__file__), "..", ".env"))
except ImportError:
    pass  # python-dotenv é opcional — vars podem vir do ambiente


@dataclass(frozen=True)
class NetworkConfig:
    network_id: str            # identificador interno usado pela API
    display_name: str          # nome exibido no frontend
    rpc_url: str
    explorer_base_url: str
    is_testnet: bool = False
    # Cosmos EVM: saldo nativo vive no módulo x/bank — o exploiter faz uma
    # segunda leitura tardia p/ detectar dessincronia EVM↔bank.
    is_cosmos_evm: bool = False
    # Endereço do precompile/mecanismo de delegação de rendimento (quando a
    # rede expõe um, ex: yield nativo). None = delegação simulada via storage.
    yield_target: str | None = None


# Mnemonic fixa APENAS para desenvolvimento local reprodutível.
# Em produção deixe None — uma carteira aleatória é derivada por scan.
TEST_MNEMONIC: str | None = os.getenv("CHAINHUNTER_TEST_MNEMONIC") or None
# Chave privada crua (64 hex) — tem precedência sobre a mnemonic quando setada
TEST_PRIVATE_KEY: str | None = os.getenv("CHAINHUNTER_TEST_PRIVATE_KEY") or None
# fonte única do segredo da carteira de teste
TEST_SECRET: str | None = TEST_PRIVATE_KEY or TEST_MNEMONIC

DATABASE_URL: str = os.getenv(
    "DATABASE_URL",
    "sqlite:///./chainhunter.db",  # fallback local; compose usa Postgres
)

REPORTS_DIR: str = os.getenv("REPORTS_DIR", "./reports")

# Budgets de segurança: o scanner se recusa a operar com saldo abaixo do
# mínimo e nunca seeda o probe com mais do que funding_amount.
MIN_TESTER_BALANCE_WEI = int(os.getenv("MIN_TESTER_BALANCE_WEI", "30000000000000000"))
PROBE_FUNDING_WEI = int(os.getenv("PROBE_FUNDING_WEI", "5000000000000000"))


def _env(key: str, default: str) -> str:
    return os.getenv(key, default)


NETWORKS: dict[str, NetworkConfig] = {
    # ---- Prioridade máxima (caso original) ----
    "apechain": NetworkConfig(
        network_id="apechain",
        display_name="ApeChain Mainnet",
        rpc_url=_env("RPC_APECHAIN", "https://rpc.apechain.com/http"),
        explorer_base_url="https://apescan.io",
        # yield_target=None — delegação de yield simulada via storage slot0.
        # Configurar via código quando o endereço do mecanismo for confirmado.
    ),
    "apechain_curtis": NetworkConfig(
        network_id="apechain_curtis",
        display_name="ApeChain Curtis (Testnet)",
        rpc_url=_env("RPC_APECHAIN_CURTIS", "https://curtis.rpc.caldera.xyz/http"),
        explorer_base_url="https://curtis.apescan.io",
        is_testnet=True,
    ),
    # ---- Cosmos EVM: histórico de incidente real ----
    "mantra": NetworkConfig(
        network_id="mantra",
        display_name="MANTRA Chain",
        rpc_url=_env("RPC_MANTRA", "https://evm.mantrachain.io"),
        explorer_base_url="https://blockscout.mantrascan.io",
        is_cosmos_evm=True,
    ),
    "kiichain": NetworkConfig(
        network_id="kiichain",
        display_name="KiiChain",
        rpc_url=_env("RPC_KIICHAIN", "https://json-rpc.kiivalidator.com"),
        explorer_base_url=_env("EXPLORER_KIICHAIN", ""),  # explorer não confirmado
        is_cosmos_evm=True,
    ),
    "tac": NetworkConfig(
        network_id="tac",
        display_name="TAC Mainnet",
        rpc_url=_env("RPC_TAC", "https://rpc-public.tac.build"),
        explorer_base_url="https://explorer.tac.build",
        is_cosmos_evm=True,
    ),
    # ---- Cosmos EVM: auditoria arquitetural ----
    "warden": NetworkConfig(
        network_id="warden",
        display_name="Warden Protocol",
        rpc_url=_env("RPC_WARDEN", "https://evm.wardenprotocol.org"),
        explorer_base_url=_env("EXPLORER_WARDEN", ""),
        is_cosmos_evm=True,
    ),
    "mezo": NetworkConfig(
        network_id="mezo",
        display_name="Mezo Mainnet",
        rpc_url=_env("RPC_MEZO", "https://mezo-mainnet.boar.network"),
        explorer_base_url="https://explorer.mezo.org",
        is_cosmos_evm=True,
    ),
    "xrpl_evm": NetworkConfig(
        network_id="xrpl_evm",
        display_name="XRPL EVM Sidechain",
        rpc_url=_env("RPC_XRPL_EVM", "https://rpc.xrplevm.org"),
        explorer_base_url="https://explorer.xrplevm.org",
        is_cosmos_evm=True,
    ),
    "push_donut": NetworkConfig(
        network_id="push_donut",
        display_name="Push Chain (Donut Testnet)",
        rpc_url=_env("RPC_PUSH", "https://evm.donut.rpc.push.org/"),
        explorer_base_url="https://donut.push.network",
        is_testnet=True,  # mainnet ainda não lançada
        is_cosmos_evm=True,
    ),
    # Ondo e Stable: omitidas — ainda não há RPC EVM pública/mainnet
    # conhecida. Adicionar quando os endpoints forem publicados.
    #
    # ---- Referência/controle (implementações EVM padrão) ----
    "ethereum": NetworkConfig(
        network_id="ethereum",
        display_name="Ethereum Mainnet",
        rpc_url=_env(
            "RPC_ETHEREUM", "https://ethereum-rpc.publicnode.com"
        ),
        explorer_base_url="https://etherscan.io",
    ),
    "arbitrum": NetworkConfig(
        network_id="arbitrum",
        display_name="Arbitrum One",
        rpc_url=_env("RPC_ARBITRUM", "https://arb1.arbitrum.io/rpc"),
        explorer_base_url="https://arbiscan.io",
    ),
    "sepolia": NetworkConfig(
        network_id="sepolia",
        display_name="Sepolia Testnet",
        rpc_url=_env(
            "RPC_SEPOLIA", "https://ethereum-sepolia-rpc.publicnode.com"
        ),
        explorer_base_url="https://sepolia.etherscan.io",
        is_testnet=True,
    ),
    "polygon": NetworkConfig(
        network_id="polygon",
        display_name="Polygon PoS Mainnet",
        rpc_url=_env(
            "RPC_POLYGON", "https://polygon-bor-rpc.publicnode.com"
        ),
        explorer_base_url="https://polygonscan.com",
    ),
}


def get_network(network_id: str) -> NetworkConfig:
    if network_id not in NETWORKS:
        raise KeyError(f"Rede desconhecida: {network_id}. Disponíveis: {list(NETWORKS)}")
    return NETWORKS[network_id]


# ----------------------------------------------------------------------
# Bridges para o "Teste de Conversão Real" (fake balance -> cross-chain).
# kind: "oft" (LayerZero OFT send) | "native" (bridge nativa deposit/lock)
# bridge_address="" -> rede sem bridge configurada (validador reporta e
# cai no modo simulação). Sobrescreva via env BRIDGE_<NETWORK_ID>.
# ----------------------------------------------------------------------
BRIDGE_CONFIGS: dict[str, dict] = {
    "apechain": {
        "kind": "native",
        "bridge_address": _env("BRIDGE_APECHAIN", ""),
        "dest_network_id": "ethereum",
        "dest_chain_id": 1,
    },
    "mantra": {
        "kind": "native",
        "bridge_address": _env("BRIDGE_MANTRA", ""),
        "dest_network_id": "ethereum",
        "dest_chain_id": 1,
    },
    "push_donut": {
        "kind": "native",
        "bridge_address": _env("BRIDGE_PUSH_DONUT", ""),
        "dest_network_id": "ethereum",
        "dest_chain_id": 1,
    },
    "sepolia": {
        "kind": "native",
        "bridge_address": _env("BRIDGE_SEPOLIA", ""),
        "dest_network_id": "ethereum",
        "dest_chain_id": 1,
    },
}
