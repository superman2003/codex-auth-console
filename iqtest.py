"""本车智商测试：抽一个成员号，让模型现场画「鹈鹕骑自行车」SVG。

设计思路：
  * 固定提示词（要求高细节），输出复杂度跨车/跨时间可比
  * 分数全部来自 SVG 机械结构统计（元素数/轮子/路径/颜色），不需要裁判模型
  * 图本身是最终证据：肉眼一眼定真伪，分数只是参考
  * 只读操作：纯生成，不改动任何账号状态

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
    """机械统计：是否合法 XML、元素数、轮子数（圆+椭圆）、路径细节、颜色丰富度。"""
    empty = {"valid": False, "elements": 0, "wheels": 0, "circles": 0, "paths": 0, "colors": 0}
    if not svg:
        return empty
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(svg)
        elements = len(list(root.iter()))
        circles = len(re.findall(r"<circle[\s>]", svg, re.I))
        ellipses = len(re.findall(r"<ellipse[\s>]", svg, re.I))
        paths = len(re.findall(r"<path[\s>]", svg, re.I))
        colors = len(set(re.findall(r"(?:fill|stroke)[=:\"\s]+(#[0-9a-fA-F]{3,8}|[a-zA-Z]{3,20})", svg)))
        return {"valid": True, "elements": elements, "wheels": circles + ellipses,
                "circles": circles, "paths": paths, "colors": colors}
    except ET.ParseError:
        return empty


def score_pelican(stats: dict[str, Any]) -> dict[str, Any]:
    """从 SVG 机械统计出量化分（0-100）。固定高细节提示词下，复杂度跨时间可比。

    构成：合法 XML 20 + 元素复杂度 50（100 元素饱和）+ 双轮 10 + 路径细节 10（8 条饱和）+ 颜色 10（5 色饱和）
    """
    if not stats.get("valid"):
        return {"score": 5 if stats.get("elements") else 0, "grade": "downgraded",
                "breakdown": {"xml": 0, "elements": 0, "wheels": 0, "paths": 0, "colors": 0}}
    xml = 20
    elem = round(50 * min(stats["elements"], 100) / 100)
    wheels = 10 if stats.get("wheels", 0) >= 2 else (5 if stats.get("wheels") == 1 else 0)
    paths = round(10 * min(stats.get("paths", 0), 8) / 8)
    colors = round(10 * min(stats.get("colors", 0), 5) / 5)
    score = xml + elem + wheels + paths + colors
    grade = "pass" if score >= 75 else ("suspect" if score >= 45 else "downgraded")
    return {"score": score, "grade": grade,
            "breakdown": {"xml": xml, "elements": elem, "wheels": wheels, "paths": paths, "colors": colors}}


def draw_pelican(sess: requests.Session, token: str, workspace_id: str, model: str) -> dict[str, Any]:
    """让模型现场画「鹈鹕骑自行车」SVG —— 本测试的唯一考题。"""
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
    if proxy_url:
        sess.proxies = {"http": proxy_url, "https": proxy_url}

    model = pick_model(sess, account["access_token"], ws)
    if not model:
        raise IQError("无法获取可用模型列表")
    log(f"抽中账号 {account['email']}，模型 {model}")

    t0 = time.time()
    pelican = draw_pelican(sess, account["access_token"], ws, model)
    log(f"鹈鹕 SVG：{'生成成功' if pelican.get('svg') else '失败'} ({pelican.get('latency_ms', 0)//1000}s)")

    sc = score_pelican(pelican.get("stats") or {})
    pelican["score_breakdown"] = sc["breakdown"]
    if pelican.get("error") and not pelican.get("svg"):
        raise IQError("鹈鹕生成失败: " + pelican["error"])

    return {
        "score": sc["score"], "grade": sc["grade"],
        "account": account["email"], "account_id": account["id"],
        "model": model, "items": [], "pelican": pelican,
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
