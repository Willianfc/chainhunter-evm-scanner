"""Encontra as transações do tester nos blocos recentes da Push Donut."""

from web3 import Web3

RPC = "https://evm.donut.rpc.push.org/"
TESTER = "0x589C551F50AAc8614d34967b16b5125EDfa9981C".lower()

w3 = Web3(Web3.HTTPProvider(RPC, request_kwargs={"timeout": 15}))
latest = w3.eth.block_number

for n in range(latest - 30, latest + 1):
    try:
        block = w3.eth.get_block(n, full_transactions=True)
    except Exception:
        continue
    for tx in block["transactions"]:
        if (tx.get("from") or "").lower() == TESTER or (tx.get("to") or "").lower() == TESTER:
            rec = w3.eth.get_transaction_receipt(tx["hash"].hex())
            print(
                f"block {n}: {tx['hash'].hex()} "
                f"from={tx.get('from')} to={tx.get('to')} "
                f"value={w3.from_wei(tx.get('value', 0), 'ether')} "
                f"status={rec['status']} gas={rec['gasUsed']} nonce={tx['nonce']}"
            )
