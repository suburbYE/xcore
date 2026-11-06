"""Start / stop / inspect the local llama.cpp server.

One server, one model, one alias — the agent talks OpenAI-compatible HTTP to it
at ``LOCAL_LLM_URL`` (default http://127.0.0.1:8080). The binary and the GGUF
live under ``sandbox/`` (disposable, not versioned); paths come from xcore.json.

    python core\\scripts\\llm_server.py start
    python core\\scripts\\llm_server.py status
    python core\\scripts\\llm_server.py stop
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = next(
    (p for p in (Path(__file__).resolve(), *Path(__file__).resolve().parents)
     if (p / "xcore.json").is_file()),
    Path(__file__).resolve().parents[2],
)
MANIFEST = json.loads((ROOT / "xcore.json").read_text(encoding="utf-8"))
LLM = MANIFEST.get("llm", {})
HOST = LLM.get("host", "127.0.0.1")
PORT = int(LLM.get("port", 8080))
ALIAS = LLM.get("alias", "qwen2.5:3b")
CTX = int(LLM.get("ctx", 8192))
GPU_LAYERS = str(LLM.get("gpu_layers", "99"))

RUNTIME = ROOT / MANIFEST.get("paths", {}).get(
    "llama_runtime", "sandbox/toolchains/llama-cpp") / "llama-server.exe"
MODEL = ROOT / MANIFEST.get("paths", {}).get(
    "llama_model", "sandbox/models/qwen2.5-3b-q4.gguf")
PID_FILE = ROOT / "sandbox" / "var" / "llama-server.pid"
LOG_FILE = ROOT / "sandbox" / "var" / "llama-server.log"
URL = f"http://{HOST}:{PORT}"


def _up(timeout: float = 3) -> bool:
    try:
        with urllib.request.urlopen(f"{URL}/v1/models", timeout=timeout):
            return True
    except Exception:
        return False


def status() -> int:
    if _up():
        try:
            data = json.loads(urllib.request.urlopen(f"{URL}/v1/models", timeout=3).read())
            names = [m.get("id") or m.get("name")
                     for m in (data.get("data") or data.get("models") or [])]
        except Exception:
            names = []
        print(f"llama.cpp server: UP at {URL}  model={', '.join(n for n in names if n) or '?'}")
        return 0
    print(f"llama.cpp server: DOWN ({URL})")
    return 1


def stop() -> int:
    if not PID_FILE.exists():
        print("no pid file; nothing to stop")
        return 0
    pid = PID_FILE.read_text(encoding="utf-8").strip()
    if pid:
        subprocess.run(["taskkill", "/PID", pid, "/T", "/F"],
                       capture_output=True, text=True)
    PID_FILE.unlink(missing_ok=True)
    print(f"stopped pid {pid}")
    return 0


def start() -> int:
    if _up():
        print(f"already up at {URL}")
        return 0
    if not RUNTIME.exists():
        print(f"missing runtime: {RUNTIME}")
        print("expected the llama.cpp server binary at the path above; "
              "install a llama.cpp build there (see docs/layout.md)")
        return 2
    if not MODEL.exists():
        print(f"missing model: {MODEL}")
        return 2
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    args = [str(RUNTIME), "-m", str(MODEL), "--host", HOST, "--port", str(PORT),
            "--alias", ALIAS, "-c", str(CTX), "--jinja", "-ngl", GPU_LAYERS]
    log = open(LOG_FILE, "ab")
    proc = subprocess.Popen(args, cwd=str(RUNTIME.parent), stdout=log,
                            stderr=subprocess.STDOUT,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    PID_FILE.write_text(str(proc.pid), encoding="utf-8")
    for _ in range(120):
        if _up():
            print(f"llama.cpp server up at {URL} (pid {proc.pid}, alias {ALIAS})")
            return 0
        if proc.poll() is not None:
            print(f"server exited with {proc.returncode}; tail of {LOG_FILE}:")
            print("\n".join(LOG_FILE.read_text(encoding="utf-8", errors="replace")
                            .splitlines()[-15:]))
            return 1
        time.sleep(1)
    print(f"timed out waiting for {URL}; see {LOG_FILE}")
    return 1


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    return {"start": start, "stop": stop, "status": status}.get(cmd, status)()


if __name__ == "__main__":
    sys.exit(main())
