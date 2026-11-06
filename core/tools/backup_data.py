"""Data-safety utility: back up every core data asset with integrity proof.

The knowledge store, the case databases and the rule library are the parts of
this project that cannot be regenerated. Everything here is read-only w.r.t.
the originals.

The backup unit is one folder: `memory/` (the 记忆库 root). Output is a single
zip plus a manifest inside it, keeping the newest KEEP_BACKUPS archives.

Deliberately excluded (secrets, not assets): `memory/state/server_token` and
`memory/cloud.json`. The token is regenerated on demand; the cloud keys should
not be copied onto a second disk by a routine backup.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import time
import zipfile
from pathlib import Path

# The repository root is the directory holding xcore.json (layout contract:
# docs/layout.md). Counting parents would land in core/ now.
ROOT = next(
    (p for p in (Path(__file__).resolve(), *Path(__file__).resolve().parents)
     if (p / "xcore.json").is_file()),
    Path(__file__).resolve().parents[2],
)
BACKUP_ROOT = ROOT / "memory" / "backups"

# Each archive contains a full copy of the knowledge store and the case DB, so
# the directory grows by a few MB per run. Keep the recent ones and prune the
# rest, newest first — an unbounded backup directory is its own kind of mess.
KEEP_BACKUPS = 5

# (path, label) — the assets that matter
ASSETS = [
    ("memory/cases.db", "case database (L2)"),
    ("memory/cases_clean.db", "case database (cleaned)"),
    ("memory/state/agent.db", "target / claim ledger"),
    ("memory/state/memory.db", "memory index (L3/L4, derived)"),
    ("memory/state/usage.db", "usage ledger"),
    ("memory/state/models.json", "model catalog override"),
    ("memory/knowledge", "knowledge store (memory L1)"),
    ("memory/knowledge_quarantine_20260925", "quarantined knowledge (rejected LLM noise)"),
    ("memory/.xchat_session.json", "legacy session state"),
    ("core/rules/rules.json", "rule set"),
    ("core/rules/fingerprints", "fingerprint library"),
]


def prune(keep: int = KEEP_BACKUPS) -> list[str]:
    """Delete all but the newest `keep` backup archives."""
    if not BACKUP_ROOT.exists():
        return []
    archives = sorted(BACKUP_ROOT.glob("xcore-backup-*.zip"),
                      key=lambda p: p.name, reverse=True)
    removed = []
    for p in archives[keep:]:
        try:
            p.unlink()
            removed.append(p.name)
        except OSError:
            pass
    return removed


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(d: Path) -> tuple[int, str]:
    """(file count, combined digest) for a directory, order-independent."""
    h = hashlib.sha256()
    files = sorted(p for p in d.rglob("*") if p.is_file())
    for p in files:
        h.update(p.relative_to(d).as_posix().encode())
        h.update(sha256_file(p).encode())
    return len(files), h.hexdigest()


def check_sqlite(p: Path) -> str:
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        r = con.execute("PRAGMA integrity_check").fetchone()[0]
        con.close()
        return r
    except Exception as e:
        return f"ERROR {e}"


def main() -> int:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    dest = BACKUP_ROOT / f"xcore-backup-{stamp}.zip"

    manifest = {"created": stamp, "root": str(ROOT), "assets": []}
    problems = []

    print(f"backing up -> {dest}")
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for rel, label in ASSETS:
            src = ROOT / rel
            if not src.exists():
                print(f"  {rel:<34} ABSENT (skipped)")
                continue

            if src.is_dir():
                files = sorted(p for p in src.rglob("*") if p.is_file())
                for p in files:
                    z.write(p, arcname=p.relative_to(ROOT).as_posix())
                count, digest = tree_digest(src)
                entry = {"path": rel, "label": label, "kind": "dir",
                         "files": count, "digest": digest}
                print(f"  {rel:<34} dir   {count:>4} files  {digest[:16]}")
            else:
                z.write(src, arcname=rel)
                digest = sha256_file(src)
                entry = {"path": rel, "label": label, "kind": "file",
                         "bytes": src.stat().st_size, "digest": digest}
                extra = ""
                if src.suffix == ".db":
                    ok = check_sqlite(src)
                    entry["integrity"] = ok
                    extra = f" integrity={ok}"
                    if ok != "ok":
                        problems.append(f"{rel}: {ok}")
                print(f"  {rel:<34} file  {src.stat().st_size:>8} B  "
                      f"{digest[:16]}{extra}")

            manifest["assets"].append(entry)

        z.writestr("manifest.json",
                   json.dumps(manifest, ensure_ascii=False, indent=2))

    print()
    if problems:
        print("  !! INTEGRITY PROBLEMS:")
        for p in problems:
            print(f"     {p}")
    else:
        print("  all sqlite databases: integrity ok")

    pruned = prune()
    if pruned:
        print(f"  pruned {len(pruned)} old backup(s), keeping {KEEP_BACKUPS}: "
              f"{', '.join(pruned)}")
    remaining = len(list(BACKUP_ROOT.glob("xcore-backup-*.zip")))
    print(f"  backups retained: {remaining}")
    print(f"\n  archive: {dest}  ({dest.stat().st_size / (1 << 20):.1f} MB)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
