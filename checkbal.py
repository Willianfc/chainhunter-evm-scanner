"""Checa o saldo da carteira de teste em todas as redes configuradas."""

from web3 import Web3
from backend.config import NETWORKS
from genenv import ENV_PATH  # noqa: F401  (garante .env carregado lado a lado)

ADDR = "0x589C551F50AAc8614d34967b16b5125EDfa9981C"

for nid, net in NETWORKS.items():
    try:
        w3 = Web3(Web3.HTTPProvider(net.rpc_url, request_kwargs={"timeout": 10}))
        bal = w3.eth.get_balance(ADDR)
        print(f"{net.display_name:32s} {w3.from_wei(bal, 'ether')} ({bal} wei)")
    except Exception as exc:
        print(f"{net.display_name:32s} ERRO RPC: {exc}")
