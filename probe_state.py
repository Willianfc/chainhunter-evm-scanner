"""Inspeciona o estado do probe deployado na Push Donut após scan ERROR."""

from web3 import Web3

RPC = "https://evm.donut.rpc.push.org/"
TESTER = "0x589C551F50AAc8614d34967b16b5125EDfa9981C"
PROBE = "0x320cFCF2e5CCfcF7E7d781EC7aB10486253c5d53"
DEPLOY_TX = "0x86a6e48a7f9ba4c41f48f15c0c16810a88d86e988e7d93dd7a3a67c14b469eb9"

w3 = Web3(Web3.HTTPProvider(RPC, request_kwargs={"timeout": 15}))

print("block:", w3.eth.block_number)
print("tester balance:", w3.from_wei(w3.eth.get_balance(TESTER), "ether"), "PC")
code = w3.eth.get_code(PROBE)
print("probe code len:", len(code), code.hex() if code else "(vazio)")
print("probe balance:", w3.from_wei(w3.eth.get_balance(PROBE), "ether"), "PC")
print("probe slot0:", w3.eth.get_storage_at(PROBE, 0).hex())
rec = w3.eth.get_transaction_receipt(DEPLOY_TX)
print("deploy tx status:", rec["status"], "gas:", rec["gasUsed"])
print("nonce tester:", w3.eth.get_transaction_count(TESTER))
