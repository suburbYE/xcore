"""Print an absolute path declared in xcore.json (for build.bat / scripts).

    python core/scripts/resolve_path.py engine_src
    python core/scripts/resolve_path.py cache obj   # cache path + "obj"
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = next(
    (p for p in (Path(__file__).resolve(), *Path(__file__).resolve().parents)
     if (p / "xcore.json").is_file()),
    Path(__file__).resolve().parents[2],
)


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: resolve_path.py <manifest-path-key> [child ...]", file=sys.stderr)
        return 2
    manifest = json.loads((ROOT / "xcore.json").read_text(encoding="utf-8-sig"))
    key = sys.argv[1]
    rel = (manifest.get("paths") or {}).get(key)
    if not rel:
        print(f"xcore.json has no paths.{key}", file=sys.stderr)
        return 2
    path = ROOT / rel
    for child in sys.argv[2:]:
        path = path / child
    print(path.resolve().as_posix())
    return 0


if __name__ == "__main__":
    sys.exit(main())
