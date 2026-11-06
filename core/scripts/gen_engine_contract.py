"""Regenerate ``contracts/engine-cli.json`` from the engine's own ``--manifest``.

The C++ command table in ``main.cpp`` is the single source of truth; this script
is the only writer of the contract file, so the agent never reads a hand-written
description that has drifted from the binary.

    python core/scripts/gen_engine_contract.py           # write
    python core/scripts/gen_engine_contract.py --check   # fail on drift (CI)

Runs as the last step of ``build.bat``.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = next(
    (p for p in (Path(__file__).resolve(), *Path(__file__).resolve().parents)
     if (p / "xcore.json").is_file()),
    Path(__file__).resolve().parents[2],
)
_MANIFEST = json.loads((ROOT / "xcore.json").read_text(encoding="utf-8-sig"))
ENGINE = ROOT / _MANIFEST["paths"]["engine"]
CONTRACT = ROOT / "contracts" / "engine-cli.json"


def render() -> str:
    proc = subprocess.run(
        [str(ENGINE), "--manifest"],
        capture_output=True, text=True, encoding="utf-8", timeout=30,
    )
    if proc.returncode != 0:
        raise SystemExit(
            f"{ENGINE.name} --manifest failed ({proc.returncode}): {proc.stderr[-500:]}")
    payload = json.loads(proc.stdout)
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    if not ENGINE.exists():
        raise SystemExit(f"engine not built: {ENGINE}")
    text = render()

    if "--check" in sys.argv:
        if not CONTRACT.exists():
            print(f"MISSING {CONTRACT}")
            return 1
        current = CONTRACT.read_text(encoding="utf-8")
        if current != text:
            print(f"STALE {CONTRACT} (run gen_engine_contract.py)")
            return 1
        print(f"contract up to date ({len(json.loads(text)['commands'])} commands)")
        return 0

    CONTRACT.parent.mkdir(parents=True, exist_ok=True)
    CONTRACT.write_text(text, encoding="utf-8")
    commands = ", ".join(c["name"] for c in json.loads(text)["commands"])
    print(f"wrote {CONTRACT.relative_to(ROOT)}  [{commands}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
