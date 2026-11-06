"""Regressions from the 2026-10-30 X-Core run.

Four failures the agent hit, each with a root cause worth pinning:

  1. `chcp` / `for` were not allow-listed, so an ordinary read-only batch line
     came back `prompt` (which is a refusal with no approval channel).
  2. `del` anywhere in a compound line rejected the whole line — including the
     harmless parts. Workspace-local cleanup of a bare filename is legitimate;
     paths, wildcards and /s are not.
  3. The verify.gate negative control was refused as "destructive" with no hint
     that a negative control only has to fail benignly.
  4. The system prompt named fs.patch / fs.search / knowledge.learn / ... but a
     message with no intent words was sent only memory.recall + sh.run.

Run:  python tests/test_policy_regressions.py
"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  — must precede every xchat import below

from xchat.config import WORKBENCH_DIR
from xchat.kernel import bootstrap, policy as P
from xchat.kernel.contract import InvokeContext
from xchat.kernel.providers.agent import TOOL_CORE, select_tools

checks: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    checks.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


async def call(registry, cap: str, **params):
    events = []
    async for e in registry.invoke(cap, params, InvokeContext(session_id="policy_reg")):
        events.append(e)
    value = next((e.data.get("value") for e in events if e.type == "result"), None)
    error = next((e.data for e in events if e.type == "error"), None)
    return value, error


async def main() -> int:
    pol = P.default_policy()

    print("== allow-list: batch verbs and inline python ==")
    v = pol.classify_command('chcp 65001 >nul & type "x.txt" & echo =====', cwd=WORKBENCH_DIR)
    check("chcp + type line allowed", v["decision"] == P.ALLOW, v["reason"])
    v = pol.classify_command(
        'cd /d "C:\\Users" & chcp 65001 >nul & for %f in ("a.txt") do @(echo %f & type "%f")',
        cwd=WORKBENCH_DIR)
    check("cd + chcp + for line allowed", v["decision"] == P.ALLOW, v["reason"])
    v = pol.classify_command('python -c "print(\'inline-ok\')"', cwd=WORKBENCH_DIR)
    check("python -c allowed", v["decision"] == P.ALLOW, v["reason"])

    print("\n== destructive verbs are scoped ==")
    v = pol.classify_command("echo x>probe.txt & del probe.txt", cwd=WORKBENCH_DIR)
    check("bare-file del in workspace allowed", v["decision"] == P.ALLOW, v["reason"])
    for cmd in ("del /s /q *", "del C:\\Windows\\x", "del ..\\x", "del *"):
        v = pol.classify_command(cmd, cwd=WORKBENCH_DIR)
        check(f"{cmd!r} still denied", v["decision"] != P.ALLOW, v["reason"])
    v = pol.classify_command("py ok.py & del C:\\Windows\\x", cwd=WORKBENCH_DIR)
    check("offender names the destructive segment", (v.get("offender") or [""])[0].lower() == "del",
          str(v.get("offender")))

    print("\n== sh.run and verify.gate ==")
    registry = bootstrap()
    value, error = await call(registry, "sh.run",
                              command="echo x>probe.txt & type probe.txt & del probe.txt & echo WRITE-OK")
    check("sh.run executes workspace cleanup", bool(value) and value["exit_code"] == 0
          and "WRITE-OK" in value.get("stdout", ""), str(error))

    value, error = await call(registry, "verify.gate", claim="probe",
                              check='python -c "raise SystemExit(0)"',
                              negative_control="del probe.txt")
    check("destructive negative control has a dedicated error",
          bool(error) and error.get("code") == "negative_control_policy",
          (error or {}).get("code", ""))
    check("error says a benign failure is enough",
          "benign" in (error or {}).get("message", ""),
          (error or {}).get("message", "")[:80])

    value, error = await call(registry, "verify.gate", claim="probe",
                              check='python -c "raise SystemExit(0)"',
                              negative_control='python -c "raise SystemExit(1)"')
    check("benign negative control verifies", bool(value and value.get("verified")), str(error))

    print("\n== the prompt's promised tools are always sent ==")
    tools, reverse, stats = select_tools(registry, "hello")
    names = set(reverse)
    promised = {"sh_run", "fs_patch", "fs_search", "memory_recall", "memory_record",
                "knowledge_learn", "goal_get", "ledger_stats", "job_output"}
    check("generic message still gets the core tool set", promised <= names,
          f"missing={sorted(promised - names)}")
    check("core list matches what is sent", len(TOOL_CORE) >= len(promised),
          f"core={len(TOOL_CORE)} sent={len(names)}")

    failed = [n for n, ok, _ in checks if not ok]
    print(f"\n{len(checks) - len(failed)}/{len(checks)} PASS"
          + (f", FAILED: {failed}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
