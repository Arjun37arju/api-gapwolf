"""Optional local explanation of a finding through Ollama. Off unless GAPWOLF_AI=true.

It never detects anything. Only the title, severity, impact and fix are sent,
never evidence, and only to 127.0.0.1.
"""
import os

import httpx

URL = "http://127.0.0.1:11434/api/generate"


def explain(finding, client=None):
    if os.getenv("GAPWOLF_AI", "").lower() != "true":
        return ""
    prompt = "Explain this API security finding in 3 short sentences for a developer.\n"
    prompt += "\n".join("%s: %s" % (k, finding.get(k, ""))
                        for k in ("title", "severity", "impact", "fix"))
    body = {"model": os.getenv("GAPWOLF_AI_MODEL", "llama3.2"), "prompt": prompt, "stream": False}
    try:
        r = (client or httpx).post(URL, json=body, timeout=90)
        r.raise_for_status()
        return str(r.json().get("response", "")).strip()[:1500]
    except (httpx.HTTPError, ValueError):
        return ""
