"""
LLM Router: 3b ↔ 7b ↔ cloud orchestration.

Single dialog layer: 3B handles all user interaction and decides
when to delegate to 7B or Cloud for deeper analysis.
"""

import asyncio
import json

from .config import (DIALOG_MODEL, DIALOG_TIMEOUT, LOCAL_MODELS,
                     MAX_CLOUD_TOKENS, TIMEOUT_CLOUD)
from .sanitizer import Sanitizer
from .api_key import APIKeyManager
from .tools.mcp_server import invoke_capability


XC_SYS_PROMPT = """You are X-Chat, a crypto reverse engineering assistant built into a CLI tool.
You answer questions about scanned binary files. You have access to:

1. SCAN CONTEXT: algorithm detection hits from the xcore engine
2. 7B ANALYZER: local model for deep algorithm analysis
3. CLOUD ANALYZER: expert cloud model (GPT-4o-mini/DeepSeek) for tasks beyond 7B's capability

RULES:
- Answer directly from SCAN CONTEXT for simple questions about detected algorithms.
- For deeper analysis (library origin, encryption parameters, implementation details), respond with EXACTLY:
  NEED_7B: <your specific question for the 7B analyzer>
- For expert-level analysis that needs more than 7B can provide:
  NEED_CLOUD: <your specific question for the cloud analyzer>
- When you receive results prefixed with "7B_RESULT:" or "CLOUD_RESULT:", synthesize a concise final answer.
- Be concise. Skip beginner-level explanations. The user is a reverse engineer.
- If asked something unrelated to binary analysis, answer briefly."""

NEED_7B_MARKER = "NEED_7B:"
NEED_CLOUD_MARKER = "NEED_CLOUD:"


def _downstream_prompt(ctx_str: str, question: str, sub_question: str) -> str:
    """Assemble the prompt handed to the 7B / cloud tier.

    Must carry the user's ORIGINAL request, not just the local model's refined
    sub-question: users routinely paste pseudocode or disassembly straight into
    the question, and forwarding only the sub-question leaves the downstream
    model analysing evidence it cannot see.
    """
    parts = []
    if ctx_str:
        parts.append(ctx_str)
    parts.append(f"Original request:\n{question}")
    sub = (sub_question or "").strip()
    # 与原始请求重复时不必再发一遍（本地模型常把问题原样回显）
    if sub and sub != question.strip():
        parts.append(f"Focused sub-question: {sub}")
    return "\n\n".join(parts)


class LLMRouter:
    def __init__(self):
        self.models_available = self._probe_local()

    def _probe_local(self) -> list[str]:
        """What the local llama.cpp server serves (one model, one alias)."""
        from . import local_llm
        names = local_llm.available_models()
        available = [n for n in names if n in LOCAL_MODELS]
        if not available and names:
            # The server's --alias is authoritative; trust it even if the config
            # constant drifted, otherwise every call fails a name check.
            available = names[:1]
        if available:
            print(f"  [local] llama.cpp: {', '.join(available)}")
        else:
            print("  [local] llama.cpp server not reachable — "
                  "run: python core/scripts/llm_server.py start")
        return available

    def has_model(self, name: str) -> bool:
        return name in self.models_available

    async def _local_chat(self, model: str, prompt: str, timeout: int) -> dict:
        """One completion from the local llama.cpp server."""
        from . import local_llm
        res = await asyncio.to_thread(local_llm.chat_text, prompt, model, timeout)
        return {"ok": res["ok"], "answer": res["answer"], "error": res["error"]}

    async def _local_chat_tools(self, model: str, messages: list[dict],
                                 tools: list[dict], timeout: int) -> dict:
        """Tool-calling round; arguments are normalised to dicts."""
        from . import local_llm
        res = await asyncio.to_thread(local_llm.chat, messages, tools,
                                      model=model, timeout=timeout)
        return {"ok": res["ok"] or bool(res["tool_calls"]),
                "answer": res["answer"],
                "tool_calls": res["tool_calls"],
                "error": res["error"]}

    async def ask_with_tools(self, question: str, context: dict | None = None, cloud_ok: bool = False) -> str:
        """Tool-augmented dialog: model decides whether to call xcore tools,
        executes them in a loop until a final answer is produced.
        Fallback: if no tools available or model errors, delegates to ask_3b.

        The tool list comes from the capability registry by way of the agent's
        own intent-based selection, not from a hand-written list. The old list
        had drifted: it advertised `so_path` where the registry — and therefore
        every MCP client — said `so`, so the local model was being told to call
        a parameter that the rest of the system does not use.
        """
        from .kernel import bootstrap
        from .kernel.providers import agent as agent_provider

        registry = bootstrap()
        tools_local, reverse, _stats = agent_provider.select_tools(registry, question)
        if not tools_local:
            return await self.ask_3b(question, context, cloud_ok=cloud_ok)
        known = set(reverse)

        model = DIALOG_MODEL
        if not self.has_model(model):
            return (f"[!] No local model available ({model}). Start it with: "
                    "python core/scripts/llm_server.py start")

        ctx_str = ""
        if context:
            hits = context.get("hits", [])
            if hits:
                ctx_str = "SCAN CONTEXT:\n" + "\n".join(
                    f"  #{h.get('id','?')}: {','.join(h.get('algos',[]))} (sim={h.get('sim','N/A')}, status={h.get('status','?')})"
                    for h in hits
                ) + f"\n  Total hits: {len(hits)}"
            f = context.get("file")
            if f:
                ctx_str += f"\n  Current file: {f}"

        def _fn(t):
            return t.get("function", t)

        sys_prompt = (
            f"{XC_SYS_PROMPT}\n\n"
            "You have access to these tools. Call a tool when the user asks you to "
            "scan/classify/analyze a file or generate a probe; otherwise answer directly.\n"
            "Tool list:\n"
            + "\n".join(
                f"- {_fn(t)['name']}: {_fn(t).get('description', '')} "
                f"args={list((_fn(t).get('parameters') or {}).get('properties', {}).keys())}"
                for t in tools_local
            )
            + "\n\nCRITICAL RULES:\n"
            "- Use the EXACT argument names listed above.\n"
            "- When a tool returns an error or empty result, report it honestly to the user. NEVER invent scan results, hits, or analysis that the tool did not return.\n"
            "- Tool results are the ground truth; summarize them, do not fabricate details.\n"
        )

        messages = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": f"{ctx_str}\n\nUser: {question}"},
        ]

        timeout = DIALOG_TIMEOUT

        for _round in range(5):  # max 5 tool rounds
            resp = await self._local_chat_tools(model, messages, tools_local, timeout)
            if not resp["ok"]:
                return f"[!] Model error: {resp.get('error', 'unknown')}"
            tool_calls = resp.get("tool_calls") or []
            if not tool_calls:
                return resp["answer"] or "[!] No response"

            messages.append({
                "role": "assistant",
                "content": resp["answer"] or "",
                "tool_calls": tool_calls,
            })
            for tc in tool_calls:
                fn = tc.get("function", {})
                name = fn.get("name", "")
                args = fn.get("arguments", {})
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except Exception:
                        args = {"raw": args}
                if not name or name not in known:
                    err = f"Unknown tool name '{name}'"
                    print(f"  [tool] !! {err}", flush=True)
                    messages.append({"role": "tool", "content": f"TOOL ERROR: {err}"})
                    continue
                print(f"  [tool] {name}({json.dumps(args, ensure_ascii=False)})", flush=True)
                try:
                    # Same selection, same ids: the name the model was shown maps
                    # straight back to the capability, so there is no second
                    # name table to keep in step.
                    result = await asyncio.to_thread(
                        invoke_capability, reverse[name], args or {})
                    result_text = json.dumps(result, ensure_ascii=False, default=str)[:4000]
                except Exception as e:
                    result_text = f"TOOL ERROR: {type(e).__name__}: {e}"
                messages.append({"role": "tool", "content": result_text})

        return "[!] Tool call loop exceeded limit"

    async def ask_3b(self, question: str, context: dict | None = None, cloud_ok: bool = False) -> str:
        """Single dialog layer: DIALOG_MODEL → (7B) → Cloud → DIALOG_MODEL → user.
        Cloud only talks to the dialog model, never to user directly.

        本地只保留 DIALOG_MODEL 时，NEED_7B 与 NEED_CLOUD 都汇入云端——
        这正是「本地轻量、重活上云」想要的行为。
        """
        has_local = self.has_model(DIALOG_MODEL)

        if not has_local:
            return (f"[!] No local model available ({DIALOG_MODEL}). Start it with: "
                    "python core/scripts/llm_server.py start")

        # Build context string
        ctx_str = ""
        if context:
            hits = context.get("hits", [])
            if hits:
                ctx_str = "SCAN CONTEXT:\n" + "\n".join(
                    f"  #{h.get('id','?')}: {','.join(h.get('algos',[]))} (sim={h.get('sim','N/A')}, status={h.get('status','?')})"
                    for h in hits
                ) + f"\n  Total hits: {len(hits)}"

        # Step 1: Ask the local dialog model
        prompt_3b = (
            f"{XC_SYS_PROMPT}\n\n"
            f"{ctx_str}\n\n"
            f"User: {question}\n"
        )
        r1 = await self._local_chat(DIALOG_MODEL, prompt_3b, DIALOG_TIMEOUT)
        if not r1["ok"]:
            return f"[!] {DIALOG_MODEL} error: {r1.get('error', 'unknown')}"

        ans1 = r1["answer"]

        # Helper: synthesize with the local model after an external result
        async def _synthesize(source_label: str, result_text: str) -> str:
            prompt_synth = (
                f"{XC_SYS_PROMPT}\n\n"
                f"{ctx_str}\n\n"
                f"User: {question}\n\n"
                f"{source_label}: {result_text}\n\n"
                f"Synthesize a concise final answer for the user. Do NOT output NEED_7B or NEED_CLOUD markers."
            )
            r3 = await self._local_chat(DIALOG_MODEL, prompt_synth, DIALOG_TIMEOUT)
            if r3["ok"]:
                ans = r3["answer"]
                # Strip any leaked routing markers from synthesis output
                for marker in (NEED_7B_MARKER, NEED_CLOUD_MARKER):
                    if marker in ans:
                        idx = ans.find(marker)
                        ans = ans[:idx].strip()
                return ans if ans else f"[{source_label}] {result_text}"
            return f"[{source_label}] {result_text}"

        # 2a: NEED_CLOUD — local model explicitly requests cloud
        if NEED_CLOUD_MARKER in ans1:
            idx = ans1.find(NEED_CLOUD_MARKER)
            q_cloud = ans1[idx + len(NEED_CLOUD_MARKER):].strip()
            if cloud_ok:
                print("  [local → Cloud]", flush=True)
                cloud_ans = await self._cloud_query(
                    _downstream_prompt(ctx_str, question, q_cloud), context)
                if cloud_ans:
                    return await _synthesize("CLOUD_RESULT", cloud_ans)
                print("  [!] Cloud failed, falling back to local models...", flush=True)
            # Remove NEED_CLOUD marker, fall through to NEED_7B/14B below
            ans1 = ans1[:idx] + ans1[idx + len(NEED_CLOUD_MARKER) + len(q_cloud):].strip()

        # 2b: NEED_7B — the single local tier cannot go deeper, so this is a
        # cloud hand-off. The old 7B/14B local tiers are gone with Ollama; the
        # local model is one alias and the heavy lift is the cloud's job.
        if NEED_7B_MARKER in ans1:
            idx = ans1.find(NEED_7B_MARKER)
            q7b = ans1[idx + len(NEED_7B_MARKER):].strip()
            # 下游模型必须看到原始请求本体，见 _downstream_prompt 的说明
            full_prompt = _downstream_prompt(ctx_str, question, q7b)
            if cloud_ok:
                print("  [local → Cloud]", flush=True)
                cloud_ans = await self._cloud_query(full_prompt, context)
                if cloud_ans:
                    return await _synthesize("CLOUD_RESULT", cloud_ans)
                print("  [!] Cloud failed; no deeper local tier configured", flush=True)
            return ans1.replace(NEED_7B_MARKER, "").strip()

        return ans1

    # Cloud provider registry: name -> (endpoint, default model)
    CLOUD_PROVIDERS = {
        "openai":   ("https://api.openai.com/v1/chat/completions", "gpt-4o-mini"),
        "gemini":   ("https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", "gemini-3.6-flash"),
        "deepseek": ("https://api.deepseek.com/v1/chat/completions", "deepseek-chat"),
    }

    async def _cloud_query(self, prompt: str, context: dict | None = None, provider: str | None = None) -> str:
        """Send a pre-sanitized prompt to cloud. Returns raw answer or '' on failure.

        Tries the requested provider first (default: primary), then falls back
        to every other configured provider until one answers.
        """
        cfg = APIKeyManager.load()
        if not cfg:
            print("  [!] No cloud API key configured. Type 'cloud' to set one.")
            return ""

        providers = cfg.get("providers", {})
        if not providers:
            print("  [!] No cloud API key configured. Type 'cloud' to set one.")
            return ""

        # Build the provider attempt order: requested → primary → rest
        primary = cfg.get("primary")
        order: list[str] = []
        if provider and provider in providers:
            order.append(provider)
        if primary and primary in providers and primary not in order:
            order.append(primary)
        for p in providers:
            if p not in order:
                order.append(p)

        # 脱敏必须作用在真正发出去的文本上：原实现算了 safe_prompt 却把裸 prompt
        # 塞进 payload，等于完全没脱敏（路径/哈希原样出境）。
        safe_prompt = Sanitizer.prompt(prompt, context or {})
        import urllib.request
        last_err = ""
        for p in order:
            api_key = providers[p]
            spec = self.CLOUD_PROVIDERS.get(p)
            if not spec:
                print(f"  [cloud:{p}] unknown provider spec")
                continue
            url, model = spec
            headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
            payload = json.dumps({
                "model": model,
                "messages": [{"role": "user", "content": safe_prompt}],
                "max_tokens": MAX_CLOUD_TOKENS,
            }).encode()
            try:
                loop = asyncio.get_running_loop()

                def _req():
                    req = urllib.request.Request(url, data=payload, headers=headers)
                    return urllib.request.urlopen(req, timeout=TIMEOUT_CLOUD).read()

                resp = await loop.run_in_executor(None, _req)
                data = json.loads(resp)
                answer = data["choices"][0]["message"]["content"].strip()
                if answer:
                    if p != order[0]:
                        print(f"  [cloud] primary failed, {p} answered")
                    return answer
                last_err = "empty answer"
            except Exception as e:
                error_msg = str(e)
                if "401" in error_msg or "403" in error_msg or "auth" in error_msg.lower():
                    print(f"  [cloud:{p}] auth failed — check API key with 'cloud' command")
                elif "timeout" in error_msg.lower():
                    print(f"  [cloud:{p}] timeout: {e}")
                else:
                    print(f"  [cloud:{p}] error: {e}")
                last_err = error_msg
        print(f"  [!] All cloud providers failed: {last_err}")
        return ""
