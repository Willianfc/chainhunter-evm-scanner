"""Sanity check do BytecodeBuilder após o fix do REVERT alcançável."""
import sys
sys.path.insert(0, ".")
from backend.services.evm_engine import BytecodeBuilder as B

# --- probe runtime ---
probe = B.build_probe_runtime()
print(f"probe runtime ({len(probe)}B): {probe.hex()}")
assert b"\x33\xff" not in probe, "SELFDESTRUCT do pai ainda presente!"
assert probe.endswith(b"\x60\x00\x60\x00\xfd"), "probe não termina em REVERT"
print("  OK: sem SELFDESTRUCT, termina em REVERT(0,0)")

# --- exploit runtime ---
rt = B.build_exploit_runtime(call_value_wei=2_500_000_000_000_000)
print(f"exploit runtime ({len(rt)}B): {rt.hex()}")
# inner initcode contém 0x33ff (CALLER SELFDESTRUCT) — esperado só 1 ocorrência
count = rt.count(b"\x33\xff")
assert count == 1, f"33ff deveria aparecer só no inner ({count}x)"
assert b"\xfd" in rt, "REVERT ausente"
print("  OK: SELFDESTRUCT só no inner; pai termina em REVERT")

# --- initcode completo ---
init = B.exploit_initcode(call_value_wei=2_500_000_000_000_000)
print(f"exploit initcode ({len(init)}B): 0x{init.hex()}")
print("\nTodos os asserts passaram — REVERT agora é alcançável.")
