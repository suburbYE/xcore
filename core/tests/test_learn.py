"""Test CaseLearner deep analysis with AES S-box binary."""
import asyncio
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401  — must precede every xchat import below

from xchat import LLMRouter, CaseLearner


async def test():
    import os
    if os.environ.get("XCORE_TEST_LLM") != "1":
        # Running this writes a real entry into memory/knowledge, which the test
        # isolation does not cover (KNOWLEDGE_DIR is not redirected). Make it
        # explicit: this is an opt-in live-model test, not part of the suite.
        print("[SKIP] set XCORE_TEST_LLM=1 to run the live-model knowledge test")
        return
    router = LLMRouter()
    learner = CaseLearner(router)

    # Check if models are available
    try:
        if not router.has_model("qwen2.5:3b"):
            print("[SKIP] qwen2.5:3b not available")
            return
    except Exception:
        print("[SKIP] local llama.cpp server not running (python core/scripts/llm_server.py start)")
        return

    # Create a minimal test binary with AES S-box
    # resolve() 是必需的：__file__ 可能是相对路径，从别的 cwd 运行时
    # Path(__file__).parent 会漂移出 tests/ 目录（曾产出 tests/tests/ 残留）
    test_bin = Path(__file__).resolve().parent / "test_crypto.bin"
    aes_sbox = bytes([
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
        0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    ])
    test_bin.write_bytes(aes_sbox)
    data = test_bin.read_bytes()

    pipe_hits = {
        "hits": [
            {"id": 1, "algos": ["AES", "S-Box"], "sim": 0.97, "status": "hard-lock"}
        ]
    }

    print("=== learn test 1 ===")
    result = await learner.analyze("test_crypto.bin", data, pipe_hits)
    if result:
        algos = result.get("algorithms", [])
        print(f"algos: {algos}")
        summary = result.get("summary", "N/A")
        if summary:
            if isinstance(summary, bytes):
                summary = summary.decode("utf-8", errors="replace")
            elif not isinstance(summary, str):
                summary = str(summary)
            # Encode→decode via ascii to catch non-ASCII before print
            safe_summary = summary.encode("ascii", errors="replace").decode("ascii")
            print(f"summary: {safe_summary[:200]}")
    else:
        print("[INFO] No result from learner (model may have returned empty)")

    print()
    print("=== learn test 2 (empty hits, should skip) ===")
    result2 = await learner.analyze("empty.bin", b"\x00\x00\x00\x00", {"hits": []})
    print(f"Result: {result2}")

    # Clean up
    if test_bin.exists():
        test_bin.unlink()
    # This test drives CaseLearner.analyze() directly, which does not persist
    # anything, so there is nothing of its own to remove. It used to delete
    # every *.json under xchat/knowledge — the wrong directory (the real store
    # is <root>/knowledge, per config.KNOWLEDGE_DIR) and a data-loss hazard if
    # that path ever came into existence. Assert the real store is intact
    # instead of assuming it.
    from xchat.config import KNOWLEDGE_DIR as kb_dir
    if kb_dir.exists():
        kept = len(list(kb_dir.glob("*.json")))
        print(f"knowledge/ intact: {kept} entries")
        assert kept > 0, "knowledge/ is empty — something deleted the L1 store"

    print("\n[PASS]")


asyncio.run(test())

