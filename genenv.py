"""Gera uma mnemonic fixa e escreve .env na raiz do projeto.

Rode uma vez:  .venv\\Scripts\\python.exe genenv.py
Se .env já contém CHAINHUNTER_TEST_MNEMONIC, apenas re-imprime o endereço.
"""

import os
from eth_account import Account
from eth_account.hdaccount import generate_mnemonic

Account.enable_unaudited_hdwallet_features()

ENV_PATH = os.path.join(os.path.dirname(__file__), ".env")

mnemonic = None
if os.path.exists(ENV_PATH):
    for line in open(ENV_PATH, encoding="utf-8"):
        if line.startswith("CHAINHUNTER_TEST_MNEMONIC="):
            mnemonic = line.split("=", 1)[1].strip()
            break

if not mnemonic:
    mnemonic = generate_mnemonic(12, "english")
    with open(ENV_PATH, "w", encoding="utf-8") as fh:
        fh.write("# ChainHunter local - NAO commite este arquivo\n")
        fh.write(f"CHAINHUNTER_TEST_MNEMONIC={mnemonic}\n")
        fh.write("DATABASE_URL=sqlite:///./chainhunter.db\n")
        fh.write("REPORTS_DIR=./reports\n")
    print(".env criado")
else:
    print(".env ja existe - reutilizando mnemonic")

acc = Account.from_mnemonic(mnemonic, account_path="m/44'/60'/0'/0/0")

# Garante a chave privada no .env (MetaMask "Import account" pede hex)
lines = open(ENV_PATH, encoding="utf-8").read().splitlines()
if not any(l.startswith("CHAINHUNTER_TEST_PRIVATE_KEY=") for l in lines):
    lines.append(f"CHAINHUNTER_TEST_PRIVATE_KEY={acc.key.hex()}")
    open(ENV_PATH, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("private key adicionada ao .env")

print()
print("ENDERECO P/ FUNDING:", acc.address)
print("MNEMONIC          :", mnemonic)
print("PRIVATE KEY       :", acc.key.hex())
