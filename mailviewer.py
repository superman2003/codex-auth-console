"""域名邮箱取件站 —— 轻量独立服务（端口 8788）。

输入邮箱号 → 拉取 CloudMail 收件箱 → 邮件列表 + 正文 + 验证码提取。
仅代理转发，token 不出服务端。
"""
from __future__ import annotations

import re
import time
from typing import Any

import requests
from flask import Flask, jsonify, request

CLOUDMAIL_URL = "http://146.56.102.18:20201/api/cloudmail/messages"
CLOUDMAIL_TOKEN = "cmr_96fc3ae7c137ffff49a1130993bb903b265f994d8e0e5c3b"

app = Flask(__name__)

_TAG_RE = re.compile(r"<[^>]+>")
_CODE_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")


def extract_code(content: str) -> str:
    text = _TAG_RE.sub(" ", re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", content or ""))
    text = re.sub(r"&[a-z#0-9]+;", " ", text)
    codes = _CODE_RE.findall(text)
    return codes[0] if codes else ""


@app.get("/api/mail")
def api_mail():
    email = (request.args.get("email") or "").strip()
    if not email or "@" not in email:
        return jsonify({"ok": False, "error": "邮箱格式不对"}), 400
    try:
        resp = requests.post(
            CLOUDMAIL_URL,
            headers={"Authorization": f"Bearer {CLOUDMAIL_TOKEN}", "Content-Type": "application/json"},
            json={"email": email}, timeout=25,
        )
    except requests.RequestException as exc:
        return jsonify({"ok": False, "error": f"上游请求失败: {str(exc)[:160]}"}), 502
    if resp.status_code >= 400:
        return jsonify({"ok": False, "error": f"上游 HTTP {resp.status_code}"}), 502
    data = resp.json()
    msgs = []
    for m in (data.get("messages") or []):
        content = m.get("content") or ""
        msgs.append({
            "id": m.get("id"),
            "from": m.get("from") or "",
            "subject": m.get("subject") or "(无主题)",
            "receivedAt": m.get("receivedAt") or "",
            "text": (m.get("text") or "")[:2000],
            "content": content[:200000],
            "code": extract_code(content) or extract_code(m.get("text") or ""),
        })
    return jsonify({"ok": True, "email": email, "messages": msgs, "fetched_at": int(time.time())})


@app.get("/")
def index():
    return PAGE


PAGE = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>取件站</title>
<style>
/* hallmark: app screen · utilitarian editorial · paper/ink/coral · signature: 验证码即取即走 */
:root {
  --paper: #f7f5f0;
  --panel: #fffdf9;
  --ink: #1c1a16;
  --ink-2: #5c574d;
  --ink-3: #98928a;
  --line: #e4dfd4;
  --line-2: #d2ccbe;
  --coral: #c2432b;
  --coral-soft: #fbeae5;
  --green: #2e6b45;
  --green-soft: #e7f2ea;
  --amber-soft: #fdf3e0;
  --amber: #8a6413;
  --sans: "PingFang SC", "Microsoft YaHei", -apple-system, "Segoe UI", sans-serif;
  --mono: "SF Mono", "Cascadia Mono", Consolas, "Courier New", monospace;
  --r: 10px;
}
html, body { overflow-x: clip; }
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--paper);
  color: var(--ink);
  font-family: var(--sans);
  font-size: 15px;
  line-height: 1.55;
  min-height: 100vh;
}
button { font-family: inherit; cursor: pointer; }
button:focus-visible, input:focus-visible {
  outline: 2px solid var(--coral);
  outline-offset: 2px;
}
.wrap { max-width: 880px; margin: 0 auto; padding: 28px 20px 60px; }

/* ---- 顶栏 ---- */
.mast { display: flex; align-items: baseline; gap: 14px; margin-bottom: 22px; }
.mast h1 { font-size: 21px; font-weight: 650; letter-spacing: 0; }
.mast .sub { color: var(--ink-3); font-size: 12.5px; }

/* ---- 查询区 ---- */
.querybar {
  display: flex; gap: 10px; align-items: stretch;
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: var(--r);
  padding: 12px;
  box-shadow: 0 1px 2px rgba(28,26,22,.04);
}
.querybar input[type=text] {
  flex: 1; border: 1px solid var(--line-2); border-radius: 7px;
  padding: 10px 13px; font-size: 15px; font-family: var(--mono);
  background: var(--paper); color: var(--ink);
}
.querybar input[type=text]::placeholder { color: var(--ink-3); }
.btn {
  border: 1px solid var(--line-2); background: var(--panel); color: var(--ink);
  border-radius: 7px; padding: 10px 16px; font-size: 14px;
  transition: background-color .15s ease, border-color .15s ease, transform .1s ease;
}
.btn:hover { background: var(--paper); border-color: var(--ink-3); }
.btn:active { transform: translateY(1px); }
.btn.primary { background: var(--ink); color: var(--paper); border-color: var(--ink); }
.btn.primary:hover { background: #35311f; }
.btn.icon { padding: 10px 12px; }
.btn[disabled] { opacity: .45; cursor: default; }

/* ---- 历史邮箱 ---- */
.hist { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.hist button {
  border: 1px solid var(--line); background: transparent; color: var(--ink-2);
  font-family: var(--mono); font-size: 12px; border-radius: 99px; padding: 4px 11px;
  transition: border-color .15s ease, color .15s ease;
}
.hist button:hover { border-color: var(--coral); color: var(--coral); }
.hist button.on { border-color: var(--ink); color: var(--ink); background: var(--panel); }

/* ---- 状态行 ---- */
.statusline {
  display: flex; align-items: center; gap: 10px;
  margin: 18px 2px 10px; color: var(--ink-3); font-size: 12.5px;
}
.statusline .spacer { flex: 1; }
.spin {
  width: 13px; height: 13px; border-radius: 50%;
  border: 2px solid var(--line-2); border-top-color: var(--ink-2);
  animation: rot .8s linear infinite; display: none;
}
.spin.on { display: inline-block; }
@keyframes rot { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .spin { animation: none; } }

/* ---- 验证码条 ---- */
.codes { display: none; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.codes.on { display: flex; }
.code-chip {
  display: flex; align-items: center; gap: 9px;
  background: var(--green-soft); border: 1px solid #c8ddce;
  border-radius: 8px; padding: 8px 12px;
}
.code-chip .num {
  font-family: var(--mono); font-size: 19px; font-weight: 650;
  color: var(--green); letter-spacing: 2px;
}
.code-chip .meta { font-size: 11px; color: var(--ink-2); line-height: 1.3; }
.code-chip button {
  border: 1px solid #c8ddce; background: transparent; color: var(--green);
  font-size: 11.5px; border-radius: 6px; padding: 3px 9px;
}
.code-chip button:hover { background: var(--green); color: #fff; }
.code-chip.old { background: var(--amber-soft); border-color: #eeddb8; }
.code-chip.old .num { color: var(--amber); }
.code-chip.old button { border-color: #eeddb8; color: var(--amber); }
.code-chip.old button:hover { background: var(--amber); color: #fff; }

/* ---- 邮件列表 ---- */
.msgs { display: flex; flex-direction: column; gap: 8px; }
.msg {
  background: var(--panel); border: 1px solid var(--line); border-radius: var(--r);
  overflow: clip;
}
.msg-head {
  display: grid; grid-template-columns: 1fr auto; gap: 4px 12px;
  padding: 12px 15px; cursor: pointer; user-select: none;
  transition: background-color .12s ease;
}
.msg-head:hover { background: var(--paper); }
.msg-subj { font-weight: 600; font-size: 14.5px; overflow-wrap: break-word; min-width: 0; }
.msg-from { grid-column: 1; color: var(--ink-2); font-size: 12px; font-family: var(--mono); overflow-wrap: break-word; min-width: 0; }
.msg-time { grid-column: 2; grid-row: 1 / span 2; align-self: center; color: var(--ink-3); font-size: 12px; white-space: nowrap; }
.msg-code-badge {
  display: inline-block; margin-left: 8px; vertical-align: 2px;
  font-family: var(--mono); font-size: 11.5px; color: var(--green);
  background: var(--green-soft); border-radius: 5px; padding: 1px 7px; letter-spacing: 1px;
}
.msg-body { display: none; border-top: 1px solid var(--line); }
.msg.open .msg-body { display: block; }
.msg-body iframe {
  width: 100%; border: 0; min-height: 320px; background: #fff;
}
.msg-text { padding: 14px 16px; white-space: pre-wrap; font-size: 13.5px; color: var(--ink-2); font-family: var(--mono); }

/* ---- 空/错误态 ---- */
.empty {
  text-align: center; color: var(--ink-3); padding: 46px 20px; font-size: 13.5px;
}
.empty .big { font-size: 15px; color: var(--ink-2); margin-bottom: 6px; }
.errbox {
  display: none; background: var(--coral-soft); border: 1px solid #efc7bc; color: var(--coral);
  border-radius: 8px; padding: 10px 14px; font-size: 13px; margin-bottom: 12px;
}
.errbox.on { display: block; }

/* ---- toast ---- */
.toast {
  position: fixed; left: 50%; bottom: 26px; transform: translateX(-50%) translateY(10px);
  background: var(--ink); color: var(--paper); font-size: 13px;
  border-radius: 8px; padding: 9px 16px; opacity: 0; pointer-events: none;
  transition: opacity .18s ease, transform .18s ease;
}
.toast.on { opacity: 1; transform: translateX(-50%) translateY(0); }
</style>
</head>
<body>
<div class="wrap">
  <div class="mast">
    <h1>取件站</h1>
    <span class="sub">域名邮箱收件箱直查</span>
  </div>

  <div class="querybar">
    <input type="text" id="email" placeholder="输入邮箱号，如 npkxcmjyz60@b.ailoveskfc.top" autofocus spellcheck="false">
    <button class="btn primary" id="go">查询</button>
    <button class="btn icon" id="refresh" title="刷新当前邮箱">刷新</button>
    <button class="btn icon" id="auto" title="自动刷新开关">自动:关</button>
  </div>
  <div class="hist" id="hist"></div>

  <div class="statusline">
    <span class="spin" id="spin"></span>
    <span id="status">输入邮箱开始</span>
    <span class="spacer"></span>
    <span id="ftime"></span>
  </div>

  <div class="errbox" id="err"></div>
  <div class="codes" id="codes"></div>
  <div class="msgs" id="msgs"></div>
  <div class="empty" id="empty" style="display:none">
    <div class="big">收件箱是空的</div>
    <div>邮件到达后点刷新，或开自动刷新守着</div>
  </div>
</div>
<div class="toast" id="toast"></div>

<script>
const $ = s => document.querySelector(s);
let currentEmail = "";
let autoTimer = null, autoCountdown = 0, countdownTimer = null;

function toast(t) {
  const el = $("#toast");
  el.textContent = t;
  el.classList.add("on");
  setTimeout(() => el.classList.remove("on"), 1600);
}

function loadHist() {
  let h = [];
  try { h = JSON.parse(localStorage.getItem("mailhist") || "[]"); } catch (e) {}
  const box = $("#hist");
  box.innerHTML = "";
  for (const em of h.slice(0, 12)) {
    const b = document.createElement("button");
    b.textContent = em;
    if (em === currentEmail) b.classList.add("on");
    b.onclick = () => { $("#email").value = em; startFetch(em); };
    box.appendChild(b);
  }
}
function pushHist(em) {
  let h = [];
  try { h = JSON.parse(localStorage.getItem("mailhist") || "[]"); } catch (e) {}
  h = [em, ...h.filter(x => x !== em)].slice(0, 12);
  localStorage.setItem("mailhist", JSON.stringify(h));
  loadHist();
}

function relTime(raw) {
  // receivedAt 是 UTC 'YYYY-MM-DD HH:MM:SS'
  if (!raw) return "";
  const t = Date.parse(raw.replace(" ", "T") + "Z");
  if (!t) return raw;
  const diff = (Date.now() - t) / 1000;
  if (diff < 60) return "刚刚";
  if (diff < 3600) return Math.floor(diff / 60) + " 分钟前";
  if (diff < 86400) return Math.floor(diff / 3600) + " 小时前";
  return Math.floor(diff / 86400) + " 天前";
}
function isFresh(raw) {
  const t = Date.parse((raw || "").replace(" ", "T") + "Z");
  return t && (Date.now() - t) < 10 * 60 * 1000;
}

function render(data) {
  const msgs = data.messages || [];
  $("#empty").style.display = msgs.length ? "none" : "block";
  // 验证码区：有码的邮件，新→旧
  const coded = msgs.filter(m => m.code);
  const cbox = $("#codes");
  if (coded.length) {
    cbox.classList.add("on");
    cbox.innerHTML = "";
    for (const m of coded.slice(0, 6)) {
      const fresh = isFresh(m.receivedAt);
      const chip = document.createElement("div");
      chip.className = "code-chip" + (fresh ? "" : " old");
      chip.innerHTML = `<span class="num">${m.code}</span>
        <span class="meta">${relTime(m.receivedAt)}${fresh ? " · 新鲜" : " · 较早"}<br>${escapeHtml((m.subject || "").slice(0, 26))}</span>`;
      const btn = document.createElement("button");
      btn.textContent = "复制";
      btn.onclick = () => {
        navigator.clipboard.writeText(m.code).then(() => toast("验证码 " + m.code + " 已复制"));
      };
      chip.appendChild(btn);
      cbox.appendChild(chip);
    }
  } else {
    cbox.classList.remove("on");
    cbox.innerHTML = "";
  }
  // 列表
  const box = $("#msgs");
  box.innerHTML = "";
  for (const m of msgs) {
    const div = document.createElement("div");
    div.className = "msg";
    const head = document.createElement("div");
    head.className = "msg-head";
    head.innerHTML = `
      <div class="msg-subj">${escapeHtml(m.subject)}${m.code ? `<span class="msg-code-badge">${m.code}</span>` : ""}</div>
      <div class="msg-from">${escapeHtml(m.from)}</div>
      <div class="msg-time" title="${escapeHtml(m.receivedAt)} UTC">${relTime(m.receivedAt)}</div>`;
    const body = document.createElement("div");
    body.className = "msg-body";
    head.onclick = () => {
      const was = div.classList.contains("open");
      document.querySelectorAll(".msg.open").forEach(x => x.classList.remove("open"));
      if (!was) {
        div.classList.add("open");
        if (!body.dataset.loaded) {
          body.dataset.loaded = "1";
          if (m.content && m.content.trim().startsWith("<")) {
            const f = document.createElement("iframe");
            f.setAttribute("sandbox", "");
            f.srcdoc = m.content;
            body.appendChild(f);
          } else {
            const t = document.createElement("div");
            t.className = "msg-text";
            t.textContent = m.text || m.content || "(空邮件)";
            body.appendChild(t);
          }
        }
      }
    };
    div.appendChild(head);
    div.appendChild(body);
    box.appendChild(div);
  }
}

function escapeHtml(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

let fetching = false;
async function startFetch(em, silent) {
  em = (em || "").trim();
  if (!em || !em.includes("@")) { showErr("先输入正确邮箱"); return; }
  if (fetching) return;
  fetching = true;
  $("#spin").classList.add("on");
  if (!silent) $("#status").textContent = "拉取中…";
  hideErr();
  try {
    const r = await fetch("/api/mail?email=" + encodeURIComponent(em));
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || ("HTTP " + r.status));
    currentEmail = em;
    render(d);
    pushHist(em);
    const n = (d.messages || []).length;
    $("#status").textContent = em + " · " + n + " 封邮件";
    $("#ftime").textContent = "更新于 " + new Date().toLocaleTimeString("zh-CN", { hour12: false });
  } catch (e) {
    showErr("拉取失败: " + (e.message || e));
    $("#status").textContent = "失败";
  } finally {
    fetching = false;
    $("#spin").classList.remove("on");
  }
}

function showErr(t) { const e = $("#err"); e.textContent = t; e.classList.add("on"); }
function hideErr() { $("#err").classList.remove("on"); }

$("#go").onclick = () => startFetch($("#email").value);
$("#refresh").onclick = () => {
  if (!currentEmail) { startFetch($("#email").value); return; }
  startFetch(currentEmail);
};
$("#email").addEventListener("keydown", e => { if (e.key === "Enter") startFetch($("#email").value); });

$("#auto").onclick = () => {
  if (autoTimer) {
    clearInterval(autoTimer); clearInterval(countdownTimer);
    autoTimer = null;
    $("#auto").textContent = "自动:关";
    return;
  }
  if (!currentEmail) { toast("先查一个邮箱再开自动"); return; }
  autoCountdown = 15;
  $("#auto").textContent = "自动:" + autoCountdown + "s";
  autoTimer = setInterval(() => {
    autoCountdown = 15;
    if (currentEmail) startFetch(currentEmail, true);
  }, 15000);
  countdownTimer = setInterval(() => {
    autoCountdown--;
    if (autoCountdown < 0) autoCountdown = 15;
    $("#auto").textContent = "自动:" + autoCountdown + "s";
  }, 1000);
  toast("每 15 秒自动刷新");
};

loadHist();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8788, threaded=True)
