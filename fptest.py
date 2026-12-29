"""模型指纹测试（Dubias / lm.ikale.io 开源方案，github.com/Ikaleio/dubias MIT）。

原理：让模型「随手」写 ~300 个 1-355 的整数。LLM 的随机数分布并不均匀 ——
每个模型对数值/区间/末位数字有稳定偏好。用 lmfpd 参考库比对分布，给出
库内最接近的候选模型排名 + 置信度。

和鹈鹕图互补：鹈鹕看「能力降没降」，指纹看「模型换没换」。

用法：复用 iqtest 的 codex responses 通道（SSE），自己采样后用 lmfpd 离线评分。
注意：闭集排名 —— 库外模型也会得到「最接近」候选，结果要结合多轮一致性判断。
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Optional

import requests

import iqtest

try:
    import lmfpd
except ImportError:  # pragma: no cover
    lmfpd = None


class FPError(Exception):
    pass


_detector = None


def get_detector():
    """lmfpd 检测器单例（首次加载下载 ~7.5MB 参考库并缓存到本地）。"""
    global _detector
    if lmfpd is None:
        raise FPError("lmfpd 未安装（pip install lmfpd）")
    if _detector is None:
        _detector = lmfpd.load()
    return _detector


def _make_session(proxy_url: str) -> requests.Session:
    sess = requests.Session()
    sess.trust_env = False
    if proxy_url:
        sess.proxies = {"http": proxy_url, "https": proxy_url}
    return sess


def _sample_one(token: str, workspace_id: str, model: str, prompt: str,
                proxy_url: str, timeout: float = 180.0) -> dict[str, Any]:
    """每路采样用独立 session，避免并发共享连接。"""
    sess = _make_session(proxy_url)
    try:
        return iqtest._ask(token, workspace_id, model, prompt, sess, timeout=timeout)
    finally:
        try:
            sess.close()
        except Exception:  # noqa: BLE001
            pass


def run_fp_test(cfg: dict[str, Any], account: dict[str, Any], proxy_url: str,
                log: Optional[Callable[[str], None]] = None,
                rounds: int = 3, model: str = "") -> dict[str, Any]:
    """对指定账号跑一轮指纹采样（默认 3 题并行），离线评分返回排名。"""
    log = log or (lambda _m: None)
    ws = (cfg.get("workspace_id") or "").strip()
    if not ws:
        raise FPError("配置没有 workspace_id")
    det = get_detector()

    if not model:
        sess = _make_session(proxy_url)
        try:
            model = iqtest.pick_model(sess, account["access_token"], ws)
        finally:
            sess.close()
    if not model:
        raise FPError("无法获取可用模型列表")
    log(f"指纹采样 {account['email']}，模型 {model}")

    challenges = lmfpd.generate_challenges(max(1, min(rounds, 5)))
    t0 = time.time()

    def one(ch):
        r = _sample_one(account["access_token"], ws, model, ch["prompt"], proxy_url)
        return {"id": ch["id"], "expected_count": ch["expected_count"],
                "text": r.get("text") or "", "latency_ms": r.get("latency_ms") or 0,
                "error": r.get("error") or ""}

    with ThreadPoolExecutor(max_workers=len(challenges)) as ex:
        samples = list(ex.map(one, challenges))

    valid = []
    for s in samples:
        nums = lmfpd.parse_numbers(s["text"]) if s["text"] else []
        s["num_count"] = len(nums)
        need = max(80, -(-s["expected_count"] * 55 // 100))
        s["valid"] = len(nums) >= need and not s["error"]
        if s["valid"]:
            valid.append({"text": s["text"], "expected_count": s["expected_count"]})
        log(f"  样本 {s['id'][:14]}：{len(nums)} 个数字 / 要求 {s['expected_count']}"
            + ("" if s["valid"] else f"（无效{': ' + s['error'][:60] if s['error'] else ''}）"))

    if not valid:
        raise FPError("三道题全部无效（模型没有按题面输出数字）")

    analysis = det.analyze(valid, strict=False)
    ranking = []
    for item in (analysis.get("results") or [])[:8]:
        ranking.append({"model": item.get("model", ""),
                        "family": item.get("family", ""),
                        "score": item.get("score"),
                        "probability": item.get("probability")})

    result = {
        "account": account["email"], "account_id": account["id"],
        "model": model,
        "decision": analysis.get("decision", ""),
        "prediction": analysis.get("prediction", "") or "",
        "family_prediction": analysis.get("family_prediction", "") or "",
        "probability": analysis.get("probability"),
        "ranking": ranking,
        "samples": [{"id": s["id"], "expected": s["expected_count"], "got": s["num_count"],
                     "valid": s["valid"], "latency_ms": s["latency_ms"],
                     "error": s["error"][:120]} for s in samples],
        "duration_ms": int((time.time() - t0) * 1000),
        "tested_at": int(time.time()),
    }
    log(f"指纹结果：{result['decision']} → {result['prediction'] or '(无排名)'}"
        + (f" ({result['probability']:.0%})" if result.get("probability") else ""))
    return result
