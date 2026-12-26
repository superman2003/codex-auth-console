"""本车智商测试：随机抽一个成员号，跑一组确定性题目，出量化分数。

设计对齐 llmtap / llm-downgrade-check 的思路：
  * 固定题库 + 确定答案 + 正则/精确判分（不需要裁判模型）
  * 推理强度固定，分数跨车/跨时间可比
  * 只读操作：纯答题，不改动任何账号状态

调用链：POST /backend-api/codex/responses（Codex CLI 身份头 + 账号 token，走代理）。
"""
from __future__ import annotations

import json
import random
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Optional

import requests

import db
from proxy_chain import ProxyLease, resolve_account_spec

RESPONSES_URL = "https://chatgpt.com/backend-api/codex/responses"
MODELS_URL = "https://chatgpt.com/backend-api/codex/models"
CODEX_UA = "codex_cli_rs/0.177.3 (Ubuntu 22.4.0; x86_64) xterm-256color"
CODEX_VERSION = "0.177.3"
INSTRUCTIONS = "You are Codex, a coding assistant. Answer the user's question directly and concisely."


class IQError(Exception):
    pass


# --------------------------------------------------------------------------
# 题库：全部确定性答案，正则判分，权重合计 100
# --------------------------------------------------------------------------
_FILLER = " ".join(
    ["the", "quick", "brown", "fox", "jumps", "over", "the", "lazy", "dog", "near",
     "the", "river", "bank", "every", "morning", "without", "any", "particular", "hurry", "or"]
) * 40

QUESTIONS: list[dict[str, Any]] = [
    {
        "id": "instruct",
        "name": "指令遵循",
        "weight": 10,
        "prompt": 'Reply with exactly the single word "ORANGE" and nothing else.',
        "check": re.compile(r"^\s*ORANGE\s*$", re.I),
    },
    {
        "id": "bat-ball",
        "name": "球棒陷阱",
        "weight": 15,
        "prompt": ("A bat and a ball cost $1.10 in total. The bat costs $1.00 more than the ball. "
                   "How many cents does the ball cost? Reply with only the number."),
        "check": re.compile(r"^\s*0?5\s*$"),
    },
    {
        "id": "mult",
        "name": "乘法",
        "weight": 15,
        "prompt": "What is 238 × 47? Reply with only the number.",
        "check": re.compile(r"^\s*11,?186\s*$"),
    },
    {
        "id": "base64",
        "name": "Base64 解码",
        "weight": 15,
        "prompt": "Decode this Base64 string and reply with only the decoded text: SGVsbG8gV29ybGQh",
        "check": re.compile(r"Hello\s+World!"),
    },
    {
        "id": "needle",
        "name": "大海捞针",
        "weight": 15,
        "prompt": ("Read the text and reply with only the 4-digit secret code hidden in it.\n\n"
                   + _FILLER[:600] + " The secret code is 7394. " + _FILLER[:600]),
        "check": re.compile(r"7394"),
    },
    {
        "id": "dedup",
        "name": "集合去重",
        "weight": 10,
        "prompt": "How many distinct values are in the list [4, 4, 7, 7, 7, 2, 9]? Reply with only the number.",
        "check": re.compile(r"^\s*4\s*$"),
    },
    {
        "id": "logic",
        "name": "逻辑排序",
        "weight": 20,
        "prompt": ("Three friends - Amy, Ben, and Cara - finished a race in different positions (1st, 2nd, 3rd). "
                   "Amy finished ahead of Ben. Cara finished behind Ben. "
                   "Who finished 2nd? Reply with only the name."),
        "check": re.compile(r"\bBen\b", re.I),
    },
]


# --------------------------------------------------------------------------
# Codex Responses 调用（SSE 流式）
# --------------------------------------------------------------------------
def _codex_headers(token: str, workspace_id: str) -> dict[str, str]:
    return {
        "Authorization": "Bearer " + token,
        "chatgpt-account-id": workspace_id,
        "User-Agent": CODEX_UA,
        "originator": "codex_cli_rs",
        "version": CODEX_VERSION,
        "OpenAI-Beta": "responses=experimental",
        "session_id": str(uuid.uuid4()),
        "Accept": "text/event-stream",
        "Content-Type": "application/json",
    }


def _ask(token: str, workspace_id: str, model: str, prompt: str,
         sess: requests.Session, timeout: float = 90.0) -> dict[str, Any]:
    """发一道题，返回 {text, latency_ms, error}。"""
    body = {
        "model": model,
        "instructions": INSTRUCTIONS,
        "input": [{"type": "message", "role": "user",
                   "content": [{"type": "input_text", "text": prompt}]}],
        "tools": [],
        "tool_choice": "auto",
        "parallel_tool_calls": False,
        "reasoning": {"effort": "low", "summary": "auto"},
        "store": False,
        "stream": True,
        "include": [],
    }
    t0 = time.time()
    resp = None
    conn_err = ""
    for attempt in range(3):  # 代理抖动重试：网络错误不该扣智商分
        try:
            resp = sess.post(RESPONSES_URL, headers=_codex_headers(token, workspace_id),
                             json=body, stream=True, timeout=timeout)
            break
        except requests.RequestException as exc:
            conn_err = str(exc)[:200]
            if attempt < 2:
                try:
                    sess.close()
                except Exception:  # noqa: BLE001
                    pass
                time.sleep(1.0 + attempt)
    if resp is None:
        return {"text": "", "latency_ms": int((time.time() - t0) * 1000),
                "error": "网络错误(已重试): " + conn_err}
    latency = int((time.time() - t0) * 1000)
    if resp.status_code != 200:
        return {"text": "", "latency_ms": latency,
                "error": f"HTTP {resp.status_code}: {resp.text[:200]}"}
    text_parts: list[str] = []
    error = ""
    try:
        for raw in resp.iter_lines():
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", "replace")
            if not raw or not raw.startswith("data:"):
                continue
            payload = raw[5:].strip()
            if payload == "[DONE]":
                break
            try:
                ev = json.loads(payload)
            except ValueError:
                continue
            et = ev.get("type", "")
            if et == "response.output_text.delta":
                text_parts.append(ev.get("delta") or "")
            elif et in ("response.failed", "response.incomplete", "error"):
                error = json.dumps(ev)[:200]
    except requests.RequestException as exc:
        error = str(exc)[:200]
    return {"text": "".join(text_parts).strip(),
            "latency_ms": int((time.time() - t0) * 1000), "error": error}


def pick_model(sess: requests.Session, token: str, workspace_id: str) -> str:
    """取 /codex/models 里优先级最高的模型，失败则返回空。"""
    try:
        r = sess.get(MODELS_URL, params={"client_version": CODEX_VERSION},
                     headers={**_codex_headers(token, workspace_id), "Accept": "application/json"},
                     timeout=30)
        if r.status_code == 200:
            items = (r.json().get("models") or r.json().get("data") or [])
            items = [m for m in items if isinstance(m, dict)]
            items.sort(key=lambda m: m.get("priority") or 999)
            if items:
                return items[0].get("slug") or items[0].get("id") or ""
    except requests.RequestException:
        pass
    return ""


PELICAN_PROMPT = (
    "Draw a pelican riding a bicycle as an SVG image. "
    "Reply with ONLY the SVG markup (starting with <svg and ending with </svg>), no explanations, no code fences."
)


def extract_svg(text: str) -> str:
    """从模型回复里提取 SVG（容忍 code fence 和前后废话）。"""
    t = (text or "").strip()
    m = re.search(r"<svg[\s\S]*?</svg>", t, re.I)
    return m.group(0) if m else ""


def svg_stats(svg: str) -> dict[str, Any]:
    """机械统计（参考值，不是判分）：是否合法 XML、元素数、圆形数（轮子）、是否有路径细节。"""
    if not svg:
        return {"valid": False, "elements": 0, "circles": 0, "paths": 0}
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(svg)
        elements = len(list(root.iter()))
        circles = len(re.findall(r"<circle[\s>]", svg, re.I))
        paths = len(re.findall(r"<path[\s>]", svg, re.I))
        return {"valid": True, "elements": elements, "circles": circles, "paths": paths}
    except ET.ParseError:
        return {"valid": False, "elements": 0, "circles": 0, "paths": 0}


def draw_pelican(sess: requests.Session, token: str, workspace_id: str, model: str) -> dict[str, Any]:
    """让模型现场画「鹈鹕骑自行车」SVG。不计分 —— 肉眼验收才是最准的判分。"""
    r = _ask(token, workspace_id, model, PELICAN_PROMPT, sess, timeout=180.0)
    svg = extract_svg(r.get("text") or "")
    out = {"svg": svg[:60000], "latency_ms": r["latency_ms"], "error": r.get("error") or ""}
    out.update({"stats": svg_stats(svg)})
    return out


# --------------------------------------------------------------------------
# 车主流程
# --------------------------------------------------------------------------
def run_iq_test(cfg: dict[str, Any], account: dict[str, Any], proxy_url: str,
                log: Optional[Callable[[str], None]] = None) -> dict[str, Any]:
    """用指定成员账号测智商。调用方必须已持有代理 lease（proxy_url 非空）。"""
    log = log or (lambda _m: None)
    ws = (cfg.get("workspace_id") or "").strip()
    if not ws:
        raise IQError("配置没有 workspace_id")

    sess = requests.Session()
    sess.trust_env = False
    sess.proxies = {"http": proxy_url, "https": proxy_url}

    model = pick_model(sess, account["access_token"], ws)
    if not model:
        raise IQError("无法获取可用模型列表")
    log(f"抽中账号 {account['email']}，模型 {model}")

    def do(q: dict[str, Any]) -> dict[str, Any]:
        r = _ask(account["access_token"], ws, model, q["prompt"], sess)
        ok = bool(not r["error"] and q["check"].search(r["text"] or ""))
        return {"id": q["id"], "name": q["name"], "weight": q["weight"],
                "ok": ok, "answer": (r["text"] or "")[:120],
                "latency_ms": r["latency_ms"], "error": r["error"]}

    t0 = time.time()
    with ThreadPoolExecutor(max_workers=4) as ex:
        items = list(ex.map(do, QUESTIONS))
    total_w = sum(q["weight"] for q in QUESTIONS)
    score = round(100 * sum(i["weight"] for i in items if i["ok"]) / total_w)
    grade = "pass" if score >= 85 else ("suspect" if score >= 60 else "downgraded")

    # 鹈鹕骑自行车 SVG：不参与评分（像不像只有肉眼能判），作为直观附图 + 机械统计
    pelican = draw_pelican(sess, account["access_token"], ws, model)
    log(f"鹈鹕 SVG：{'生成成功' if pelican.get('svg') else '失败'} ({pelican.get('latency_ms', 0)//1000}s)")

    return {
        "score": score, "grade": grade,
        "account": account["email"], "account_id": account["id"],
        "model": model, "items": items, "pelican": pelican,
        "duration_ms": int((time.time() - t0) * 1000),
        "tested_at": int(time.time()),
    }


def pick_random_member_account(cfg: dict[str, Any], api) -> dict[str, Any]:
    """从本车当前成员里随机挑一个「已导入控制台且有 token」的账号。"""
    member_emails = {(u.get("email") or "").lower() for u in api.all_users()}
    cands = [a for a in db.list_accounts()
             if a["email"].strip().lower() in member_emails and a.get("access_token")]
    if not cands:
        raise IQError("本车成员里没有已导入且有 token 的账号（先把成员账号导入控制台并完成授权）")
    return random.choice(cands)
