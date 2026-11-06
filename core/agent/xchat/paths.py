"""
The only place that turns `xcore.json` into paths.

The layout lives in a manifest at the repository root, not in this file: Python,
the Rust launcher and the Node modules all read the same manifest, so moving a
folder is a one-line edit instead of a five-place audit. See `docs/layout.md`.

Roots, split by lifecycle rather than by layer:

    core/     本体      replaced wholesale on upgrade
    studio/   客户端    replaced wholesale on upgrade
    memory/   记忆库    never replaced; the only thing worth backing up
    sandbox/  沙箱      disposable / rebuildable

Environment overrides:

    XCORE_ROOT         repository root (the directory holding xcore.json)
    XCORE_STATE_ROOT   redirects the *mutable* half of memory/ (state, sessions,
                       workbench, reports) — used by the test suite so a test run
                       cannot stamp entries into the user's real conversations
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

MANIFEST_NAME = "xcore.json"


def _find_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / MANIFEST_NAME).is_file():
            return candidate
    # Legacy fallback for a checkout that predates the manifest: xchat/ sat at
    # the root, so the package's third parent is the root.
    return start.parents[2] if len(start.parents) > 2 else start


ROOT = Path(os.environ.get("XCORE_ROOT") or _find_root(Path(__file__).resolve())).resolve()


@lru_cache(maxsize=1)
def manifest() -> dict:
    path = ROOT / MANIFEST_NAME
    if not path.is_file():
        return {}
    try:
        # utf-8-sig: a manifest edited by Windows tooling may carry a BOM.
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        # A broken manifest must not take the whole runtime down: fall back to
        # the defaults below, which are the same values it normally declares.
        return {}


def _declared(key: str, default: str) -> Path:
    """A path from the manifest, overridable with XCORE_<KEY>."""
    env = os.environ.get("XCORE_" + key.upper())
    if env:
        return Path(env).expanduser().resolve()
    return ROOT / manifest().get("paths", {}).get(key, default)


def _section(name: str) -> dict:
    return manifest().get(name, {}) or {}


# ── top-level roots ─────────────────────────────────────────────────────────
CORE = ROOT / _section("roots").get("core", "core")
STUDIO = ROOT / _section("roots").get("studio", "studio")
SANDBOX = ROOT / _section("roots").get("sandbox", "sandbox")

# The declared memory root. Mutable state can be redirected away from it by
# XCORE_STATE_ROOT; knowledge/ and cases.db are read-only inputs and stay put.
MEMORY_DIR = ROOT / _section("roots").get("memory", "memory")
_SEPARATE_STATE = os.environ.get("XCORE_STATE_ROOT")
_MUTABLE = Path(_SEPARATE_STATE).expanduser().resolve() if _SEPARATE_STATE else MEMORY_DIR

DOCS_DIR = _declared("docs", "docs")

# ── 本体 ────────────────────────────────────────────────────────────────────
AGENT_DIR = _declared("agent", "core/agent")
MODULES_DIR = _declared("modules", "core/modules")
ENGINE_BIN = _declared("engine", "core/engine/xcore.exe")

RULES_PATH = _declared("rules", "core/rules/rules.json")
RULES_DIR = RULES_PATH.parent
FINGERPRINTS_DIR = _declared("fingerprints", "core/rules/fingerprints")
POLICY_PATH = RULES_DIR / "policy.json"
CONTRACTS_DIR = _declared("contracts", "contracts")

# ── 记忆库 ──────────────────────────────────────────────────────────────────
KNOWLEDGE_DIR = _declared("knowledge", "memory/knowledge")
CASES_DB = _declared("cases", "memory/cases.db")
CLOUD_CONFIG = _declared("cloud", "memory/cloud.json")

STATE_DIR = _MUTABLE / "state"
SESSIONS_DIR = _MUTABLE / "sessions"
WORKBENCH_DIR = _MUTABLE / "workbench"
REPORTS_DIR = _MUTABLE / "reports"

USAGE_DB = STATE_DIR / "usage.db"
MODELS_OVERRIDE = STATE_DIR / "models.json"
SERVER_TOKEN_FILE = STATE_DIR / "server_token"
# The pre-multi-session transcript file; read by the migration path only.
SESSION_FILE = MEMORY_DIR / ".xchat_session.json"

# ── 沙箱 / 可重建产物 ───────────────────────────────────────────────────────
TEMP_DIR = _declared("temp", "sandbox/var/temp")
CACHE_DIR = _declared("cache", "sandbox/var/cache")
LLAMA_RUNTIME = _declared("llama_runtime", "sandbox/toolchains/llama-cpp")
LLAMA_MODEL = _declared("llama_model", "sandbox/models/qwen2.5-3b-q4.gguf")
OUTPUT_DIR = _declared("output", "sandbox/var/output")

# ── 服务端 ──────────────────────────────────────────────────────────────────
SERVER_PORT = int(
    os.environ.get("XCORE_PORT")
    or _section("server").get("port", 8787)
)
SERVER_MODULE = _section("python").get("serverModule", "xchat.server")

# ── local inference (llama.cpp server) ──────────────────────────────
_LLM = _section("llm")
LLM_HOST = _LLM.get("host", "127.0.0.1")
LLM_PORT = int(os.environ.get("XCORE_LLM_PORT") or _LLM.get("port", 8080))
LLM_ALIAS = _LLM.get("alias", "qwen2.5:3b")
