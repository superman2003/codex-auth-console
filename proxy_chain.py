"""代理链路：自动探测本地代理 + 上游动态代理经由本地代理端口转发（CONNECT 链）。

支持的上游代理写法：
    host:port:user:pass          例如 proxy.example.com:3010:user-region-US-sid-xxx:pass
    host:port
    user:pass@host:port
    http://user:pass@host:port
    socks5://user:pass@host:port
    auto / local / local:7890    直接使用本地探测到的代理
    direct / none                不走代理，直连

本地代理自动探测来源：环境变量 -> Windows 系统代理设置 -> 常见本地端口探测。
每个授权任务租用一个临时本地中转端口（127.0.0.1:随机端口），上游连接经由本地代理建立；
任务结束即关闭，上游动态代理的会话（sid）在任务内保持不变，保证整个登录流程出口 IP 一致。
"""
from __future__ import annotations

import base64
import os
import random
import re
import select
import socket
import socketserver
import string
import threading
import time
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import unquote, urlparse

import requests

# 常见本地代理端口（Clash / v2ray / FlClash / Shadowsocks / System 等）
COMMON_LOCAL_PORTS = [
    7890, 7897, 7891, 10809, 10808, 1080, 2080, 8889, 20171, 20170, 20172, 8080, 8118, 1087, 1086,
]

_TEST_HOST = ("auth.openai.com", 443)
_detect_lock = threading.Lock()
_detect_cache: dict[str, Any] = {"ts": 0.0, "result": None}


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


# --------------------------------------------------------------------------
# 解析
# --------------------------------------------------------------------------
@dataclass
class ProxySpec:
    scheme: str          # http / https / socks5 / socks5h
    host: str
    port: int
    username: str = ""
    password: str = ""

    def url(self) -> str:
        auth = ""
        if self.username or self.password:
            auth = f"{self.username}:{self.password}@"
        return f"{self.scheme}://{auth}{self.host}:{self.port}"

    def masked(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    def connect_auth_header(self) -> dict[str, str]:
        if self.username or self.password:
            return {"Proxy-Authorization": "Basic " + _b64(f"{self.username}:{self.password}")}
        return {}


def parse_proxy(spec: str) -> Optional[ProxySpec]:
    """解析代理字符串，空 / auto / local / direct 返回 None。非法抛 ValueError。"""
    s = (spec or "").strip()
    if not s or s.lower() in ("auto", "local", "direct", "none"):
        return None
    if s.lower().startswith("local:") or s.lower().startswith("local://"):
        rest = s.split(":", 1)[1] if ":" in s else s
        rest = rest.lstrip("/")
        host, _, port = rest.partition(":")
        return ProxySpec("http", host or "127.0.0.1", int(port or 7890))

    if "://" in s:
        u = urlparse(s)
        scheme = (u.scheme or "http").lower()
        if scheme not in ("http", "https", "socks5", "socks5h", "socks"):
            raise ValueError(f"不支持的代理协议: {scheme}")
        if scheme == "socks":
            scheme = "socks5"
        if not u.hostname or not u.port:
            raise ValueError("代理地址缺少 host:port")
        return ProxySpec(scheme, u.hostname, int(u.port), unquote(u.username or ""), unquote(u.password or ""))

    if "@" in s:
        cred, _, hostport = s.rpartition("@")
        user, _, pw = cred.partition(":")
        host, _, port = hostport.partition(":")
        if not host or not port.isdigit():
            raise ValueError("代理地址缺少 host:port")
        return ProxySpec("http", host, int(port), user, pw)

    parts = s.split(":")
    if len(parts) == 2 and parts[1].isdigit():
        return ProxySpec("http", parts[0], int(parts[1]))
    if len(parts) >= 4 and parts[1].isdigit():
        # host:port:user:pass  （密码里可能还有冒号，按第 4 段合并）
        return ProxySpec("http", parts[0], int(parts[1]), parts[2], ":".join(parts[3:]))
    raise ValueError("无法识别的代理格式，支持 host:port:user:pass / user:pass@host:port / http://...")


def utc_now_ts() -> float:
    return time.time()


# --------------------------------------------------------------------------
# 本地代理探测
# --------------------------------------------------------------------------
def _probe_http_connect(host: str, port: int, timeout: float = 1.5) -> bool:
    """检测本地端口能否作为 HTTP 代理完成 CONNECT。"""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return False
    try:
        sock.settimeout(timeout)
        sock.sendall(f"CONNECT {_TEST_HOST[0]}:{_TEST_HOST[1]} HTTP/1.1\r\nHost: {_TEST_HOST[0]}:{_TEST_HOST[1]}\r\n\r\n".encode())
        data = sock.recv(256)
        return data.startswith(b"HTTP/1.") and b" 200" in data.split(b"\r\n", 1)[0]
    except OSError:
        return False
    finally:
        sock.close()


def _windows_system_proxy() -> Optional[str]:
    try:
        import winreg  # type: ignore
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            try:
                enabled, _ = winreg.QueryValueEx(k, "ProxyEnable")
            except OSError:
                enabled = 0
            if not enabled:
                return None
            server, _ = winreg.QueryValueEx(k, "ProxyServer")
            if not server:
                return None
            server = str(server).strip()
            if "=" in server:  # 形如 http=127.0.0.1:7890;https=127.0.0.1:7890
                for part in server.split(";"):
                    proto, _, addr = part.partition("=")
                    if proto.lower() in ("https", "http"):
                        server = addr
                        break
            if "://" not in server:
                server = "http://" + server
            return server
    except Exception:  # noqa: BLE001
        return None


def detect_local_proxies(use_cache: bool = True) -> dict[str, Any]:
    """返回 {found: bool, proxy: 'http://127.0.0.1:7890'|None, candidates: [...], sources: [...]}"""
    with _detect_lock:
        if use_cache and _detect_cache["result"] and time.time() - _detect_cache["ts"] < 30:
            return _detect_cache["result"]

    candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()

    def add(source: str, url: str) -> None:
        try:
            spec = parse_proxy(url)
        except ValueError:
            return
        if not spec or spec.host in ("0.0.0.0",):
            return
        key = (spec.host, spec.port)
        if key in seen:
            return
        seen.add(key)
        candidates.append({"source": source, "url": spec.url(), "masked": f"{spec.host}:{spec.port}", "host": spec.host, "port": spec.port})

    # 1) 环境变量
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        val = os.environ.get(name)
        if val:
            add(f"env:{name}", val if "://" in val else "http://" + val)
            break

    # 2) Windows 系统代理
    sysproxy = _windows_system_proxy()
    if sysproxy:
        add("windows-system", sysproxy)

    # 3) 常见本地端口
    for port in COMMON_LOCAL_PORTS:
        add("port-scan", f"http://127.0.0.1:{port}")

    result: dict[str, Any] = {"found": False, "proxy": None, "candidates": [], "checked_at": int(time.time())}
    from concurrent.futures import ThreadPoolExecutor

    def _check(c: dict[str, Any]) -> bool:
        # 非环回地址的候选（比如环境变量里的远程代理）只检查 TCP 连通性，不做 CONNECT 探测
        if c["host"] in ("127.0.0.1", "localhost", "::1"):
            return _probe_http_connect(c["host"], c["port"])
        return _probe_tcp(c["host"], c["port"])

    with ThreadPoolExecutor(max_workers=min(16, max(1, len(candidates)))) as ex:
        oks = list(ex.map(_check, candidates))
    for c, ok in zip(candidates, oks):
        c["ok"] = ok
        result["candidates"].append(c)
        if ok and not result["found"]:
            result["found"] = True
            result["proxy"] = c["url"]

    with _detect_lock:
        _detect_cache.update({"ts": time.time(), "result": result})
    return result


def _probe_tcp(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def get_local_proxy() -> Optional[ProxySpec]:
    """获取本机探测到的代理；没有返回 None。"""
    res = detect_local_proxies()
    if res.get("found") and res.get("proxy"):
        return parse_proxy(res["proxy"])
    return None


def clear_detect_cache() -> None:
    with _detect_lock:
        _detect_cache.update({"ts": 0.0, "result": None})


# --------------------------------------------------------------------------
# 经由本地代理连接上游代理
# --------------------------------------------------------------------------
def _open_via_local(local: Optional[ProxySpec], target_host: str, target_port: int, timeout: float = 15.0) -> socket.socket:
    """建立到 target_host:target_port 的隧道：若有本地代理则先经由本地代理。"""
    if local is None:
        return socket.create_connection((target_host, target_port), timeout=timeout)

    if local.scheme.startswith("socks"):
        try:
            import socks  # PySocks
        except ImportError as exc:
            raise RuntimeError("本地代理是 SOCKS 协议但未安装 PySocks: pip install PySocks") from exc
        s = socks.socksocket()
        s.set_proxy(socks.SOCKS5, local.host, local.port,
                    username=local.username or None, password=local.password or None)
        s.settimeout(timeout)
        s.connect((target_host, target_port))
        return s

    sock = socket.create_connection((local.host, local.port), timeout=timeout)
    req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
    for k, v in local.connect_auth_header().items():
        req += f"{k}: {v}\r\n"
    req += "\r\n"
    sock.sendall(req.encode())
    resp = _read_until(sock, b"\r\n\r\n", timeout)
    first = resp.split(b"\r\n", 1)[0]
    if b" 200" not in first:
        sock.close()
        raise RuntimeError(f"本地代理 CONNECT 失败: {first.decode('latin1', 'replace')[:100]}")
    return sock


def _read_until(sock: socket.socket, marker: bytes, timeout: float) -> bytes:
    sock.settimeout(timeout)
    buf = b""
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) > 65536:
            break
    return buf


def _connect_upstream_tunnel(local: Optional[ProxySpec], upstream: ProxySpec, target_host: str, target_port: int,
                             timeout: float = 15.0) -> socket.socket:
    """经由本地代理连接上游代理，并在上游代理上 CONNECT 到目标站点。"""
    if upstream.scheme.startswith("socks"):
        # SOCKS 上游：经由本地代理建立到上游的 TCP，再走 SOCKS5 握手
        sock = _open_via_local(local, upstream.host, upstream.port, timeout)
        _socks5_handshake(sock, upstream, target_host, target_port, timeout)
        return sock
    sock = _open_via_local(local, upstream.host, upstream.port, timeout)
    req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
    for k, v in upstream.connect_auth_header().items():
        req += f"{k}: {v}\r\n"
    req += "\r\n"
    sock.sendall(req.encode())
    resp = _read_until(sock, b"\r\n\r\n", timeout)
    first = resp.split(b"\r\n", 1)[0]
    if b" 200" not in first:
        sock.close()
        raise RuntimeError(f"上游代理 CONNECT 失败: {first.decode('latin1', 'replace')[:120]}")
    return sock


def _socks5_handshake(sock: socket.socket, upstream: ProxySpec, host: str, port: int, timeout: float) -> None:
    sock.settimeout(timeout)
    if upstream.username:
        sock.sendall(b"\x05\x01\x02")
        if sock.recv(2) != b"\x05\x02":
            sock.close()
            raise RuntimeError("上游 SOCKS5 要求认证或不支持用户名密码认证")
        u, p = upstream.username.encode(), upstream.password.encode()
        sock.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        if sock.recv(2)[1:2] != b"\x00":
            sock.close()
            raise RuntimeError("上游 SOCKS5 认证失败")
    else:
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            sock.close()
            raise RuntimeError("上游 SOCKS5 握手失败")
    hb = host.encode()
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + port.to_bytes(2, "big"))
    rep = sock.recv(4)
    if len(rep) < 2 or rep[1] != 0:
        sock.close()
        raise RuntimeError(f"上游 SOCKS5 CONNECT 失败: {rep[:2]!r}")
    atyp = rep[3] if len(rep) > 3 else 1
    if atyp == 1:
        sock.recv(4 + 2)
    elif atyp == 3:
        n = sock.recv(1)[0]
        sock.recv(n + 2)
    elif atyp == 4:
        sock.recv(16 + 2)


# --------------------------------------------------------------------------
# 会话 ID 轮换（动态代理）
# --------------------------------------------------------------------------
_SID_RE = re.compile(r"(sid[-_=])([A-Za-z0-9]+)")


def rotate_session_id(spec: ProxySpec) -> ProxySpec:
    """把用户名里的 sid-xxxx 替换为随机值，使上游分配新的出口 IP（会话）。"""
    if not _SID_RE.search(spec.username):
        return spec
    alphabet = string.ascii_letters + string.digits
    new_sid = "".join(random.choice(alphabet) for _ in range(10))
    new_user = _SID_RE.sub(lambda m: m.group(1) + new_sid, spec.username, count=1)
    return ProxySpec(spec.scheme, spec.host, spec.port, new_user, spec.password)


# 死出口黑名单：sid 级记忆，避免每次租约都浪费一次死探测（进程级，重启后一次探测重建）
_dead_exits: dict[str, float] = {}
_dead_lock = threading.Lock()
_DEAD_TTL = 6 * 3600  # 出口可能恢复，黑名单 6 小时过期


def _exit_key(spec: ProxySpec) -> str:
    return f"{spec.host}:{spec.port}:{spec.username}"


def _mark_dead(spec: ProxySpec) -> None:
    with _dead_lock:
        _dead_exits[_exit_key(spec)] = time.time()


def _is_dead(spec: ProxySpec) -> bool:
    with _dead_lock:
        ts = _dead_exits.get(_exit_key(spec), 0)
    return bool(ts) and (time.time() - ts) < _DEAD_TTL


# --------------------------------------------------------------------------
# 本地中转服务
# --------------------------------------------------------------------------
class _RelayHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:  # noqa: C901
        server: "ChainedRelayServer" = self.server  # type: ignore[assignment]
        client: socket.socket = self.request
        upstream: Optional[socket.socket] = None
        try:
            client.settimeout(20)
            buf = _read_until(client, b"\r\n\r\n", 20)
            if not buf:
                return
            first = buf.split(b"\r\n", 1)[0].decode("latin1", "replace")
            parts = first.split()
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]
            if method != "CONNECT":
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                return
            host, _, port_s = target.rpartition(":")
            port = int(port_s or 443)
            upstream = _connect_upstream_tunnel(server.local_proxy, server.upstream, host, port, timeout=server.connect_timeout)
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            _pipe(client, upstream, server.idle_timeout)
        except Exception as exc:  # noqa: BLE001
            try:
                client.sendall(f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nX-Relay-Error: {str(exc)[:120]}\r\n\r\n".encode("latin1", "replace"))
            except OSError:
                pass
        finally:
            for s in (upstream, client):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass


def _pipe(a: socket.socket, b: socket.socket, idle_timeout: float) -> None:
    a.setblocking(False)
    b.setblocking(False)
    sockets = [a, b]
    while True:
        r, _, _ = select.select(sockets, [], [], idle_timeout)
        if not r:
            return
        for s in r:
            other = b if s is a else a
            try:
                data = s.recv(65536)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                return
            if not data:
                return
            try:
                other.setblocking(True)
                other.sendall(data)
                other.setblocking(False)
            except OSError:
                return


class ChainedRelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, upstream: ProxySpec, local_proxy: Optional[ProxySpec], connect_timeout: float = 15.0, idle_timeout: float = 90.0):
        self.upstream = upstream
        self.local_proxy = local_proxy
        self.connect_timeout = connect_timeout
        self.idle_timeout = idle_timeout
        super().__init__(("127.0.0.1", 0), _RelayHandler)
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)

    def start(self) -> "ChainedRelayServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        try:
            self.shutdown()
            self.server_close()
        except Exception:  # noqa: BLE001
            pass

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class ProxyLease:
    """为一个任务租用代理出口。

    用法：
        with lease(proxy_spec_string, rotate_sid=False) as proxy_url:
            requests.get(..., proxies={"http": proxy_url, "https": proxy_url})
    """

    def __init__(self, spec: str, rotate_sid: bool = False, local_proxy: Optional[ProxySpec] = None,
                 connect_timeout: float = 15.0, strict: bool = False, probe: bool = True):
        self.raw = (spec or "").strip()
        self.rotate_sid = rotate_sid
        self.strict = strict
        self.connect_timeout = connect_timeout
        self.probe = probe
        self._explicit_local = local_proxy
        self.relay: Optional[ChainedRelayServer] = None
        self.url: Optional[str] = None
        self.description: str = "direct"
        self.upstream: Optional[ProxySpec] = None

    def __enter__(self) -> Optional[str]:
        s = self.raw.lower()
        local = self._explicit_local

        if s in ("direct", "none"):
            if self.strict:
                raise RuntimeError("代理被显式设为 direct，但当前为强制代理模式 —— 已拒绝直连以保护真实 IP")
            self.description = "direct"
            self.url = None
            return None

        if not s or s in ("auto", "local") or s.startswith("local:"):
            if local is None:
                local = get_local_proxy()
            if local is None:
                if self.strict:
                    raise RuntimeError("无可用代理（未配置账号代理/全局代理，且未探测到本地代理）—— 已拒绝直连以保护真实 IP")
                self.description = "direct (no local proxy detected)"
                self.url = None
                return None
            if s.startswith("local:"):
                local = parse_proxy(self.raw)
            self.description = f"local {local.host}:{local.port}"
            self.url = local.url()
            return self.url

        upstream = parse_proxy(self.raw)
        if upstream is None:
            self.description = "direct"
            self.url = None
            return None
        if self.rotate_sid:
            upstream = rotate_session_id(upstream)
        elif _SID_RE.search(upstream.username or "") and _is_dead(upstream):
            upstream = rotate_session_id(upstream)  # 已知死出口，直接换新 sid
        self.upstream = upstream

        # 上游是本地代理本身（127.0.0.1 且无认证）→ 直接使用
        if upstream.host in ("127.0.0.1", "localhost") and not upstream.username:
            self.description = f"local {upstream.host}:{upstream.port}"
            self.url = upstream.url()
            return self.url

        if local is None:
            local = get_local_proxy()
        if local is not None and local.host in ("127.0.0.1", "localhost") and local.port == upstream.port:
            local = None

        self.relay = ChainedRelayServer(upstream, local, connect_timeout=self.connect_timeout).start()
        self.url = self.relay.url

        # 出口健康探测：住宅代理按 sid 分配出口，部分出口是死的（TLS 中途断流）。
        # 派生 sid 每账号固定 —— 不探测就会把账号永久钉在死出口上。探测失败则轮换
        # sid 重试（中继按连接读取 upstream，换底后新连接即走新出口，租约 URL 不变）。
        if self.probe:
            probes = {"http": self.url, "https": self.url}
            last_exc: Optional[Exception] = None
            healthy = False
            for attempt in range(5):
                try:
                    sess = requests.Session()
                    sess.trust_env = False
                    resp = sess.get("https://auth.openai.com/.well-known/openid-configuration",
                                    proxies=probes, timeout=8)
                    if resp.status_code == 200:
                        healthy = True
                        break
                    # 403/429 等 = 出口 IP 被边缘封锁 —— 连接虽通但等于死出口, 必须轮换
                    last_exc = RuntimeError(f"出口被封锁 HTTP {resp.status_code}")
                except Exception as exc:  # noqa: BLE001 —— 网络族错误都视为死出口
                    last_exc = exc
                _mark_dead(self.relay.upstream)
                rotated = rotate_session_id(self.relay.upstream)
                if rotated.username == self.relay.upstream.username:
                    break  # 无 sid 可换（静态代理），再试也是同样结果
                self.relay.upstream = rotated
                self.upstream = rotated
            if not healthy:
                self.relay.stop()
                self.relay = None
                self.url = None
                raise RuntimeError(f"代理出口不可用（已尝试轮换 {5} 次）: {str(last_exc)[:160]}")

        via = f" via local {local.host}:{local.port}" if local else " (direct)"
        sid_note = ""
        m = _SID_RE.search((self.upstream or upstream).username or "")
        if m:
            sid_note = f" sid-{m.group(2)[:8]}"
        self.description = f"upstream {upstream.host}:{upstream.port}{sid_note}{via}"
        return self.url

    def __exit__(self, *exc: Any) -> None:
        if self.relay is not None:
            self.relay.stop()
            self.relay = None


# --------------------------------------------------------------------------
# 代理连通性测试（给 Web 控制台用）
# --------------------------------------------------------------------------
def test_proxy(spec: str, rotate_sid: bool = False, timeout: float = 20.0) -> dict[str, Any]:
    """经租用链路访问 ipify 与 auth.openai.com，返回出口 IP / 连通性 / 耗时。"""
    out: dict[str, Any] = {"ok": False, "proxy": spec, "rotate_sid": rotate_sid}
    t0 = time.time()
    try:
        with ProxyLease(spec, rotate_sid=rotate_sid) as url:
            out["relay"] = url
            proxies = {"http": url, "https": url} if url else None
            try:
                r = requests.get("https://api.ipify.org", proxies=proxies, timeout=timeout)
                out["ip"] = r.text.strip()
            except Exception as exc:  # noqa: BLE001
                out["ip_error"] = str(exc)[:200]
            try:
                r2 = requests.get("https://auth.openai.com/.well-known/openid-configuration", proxies=proxies, timeout=timeout)
                out["openai_status"] = r2.status_code
            except Exception as exc:  # noqa: BLE001
                out["openai_error"] = str(exc)[:200]
            out["ok"] = bool(out.get("ip") and out.get("openai_status") == 200)
    except Exception as exc:  # noqa: BLE001
        out["error"] = str(exc)[:300]
    out["elapsed_ms"] = int((time.time() - t0) * 1000)
    return out


# --------------------------------------------------------------------------
# 账号代理解析（fail-closed）
# --------------------------------------------------------------------------
import hashlib


def derive_account_sid(seed: str) -> str:
    """从账号标识派生确定性 sid（每账号稳定且互不相同的出口 IP）。"""
    return hashlib.sha256(seed.encode()).hexdigest()[:10]


def with_derived_sid(spec_str: str, seed: str) -> str:
    """把 spec 里 username 的 sid-xxxx 替换为按 seed 派生的固定值。无 sid 模式则原样返回。"""
    try:
        spec = parse_proxy(spec_str)
    except ValueError:
        return spec_str
    if spec is None or not spec.username or not _SID_RE.search(spec.username):
        return spec_str
    new_user = _SID_RE.sub(lambda m: m.group(1) + derive_account_sid(seed), spec.username, count=1)
    spec = ProxySpec(spec.scheme, spec.host, spec.port, new_user, spec.password)
    return spec.url()


def resolve_account_spec(account_proxy: str, account_key: str, global_default: str = "") -> tuple[str, bool]:
    """解析账号应使用的代理 spec。返回 (spec, rotate_sid 是否强制关闭)。

    规则（fail-closed，绝不回退直连）：
      1. 账号配了显式 spec（非 auto/local/空）→ 原样使用（rotate_sid 由账号自身开关决定）
      2. 否则用全局默认代理，并按账号派生固定 sid（稳定独立 IP）
      3. 两者都没有 → 抛 RuntimeError，调用方必须中止操作
    """
    raw = (account_proxy or "").strip()
    if raw and raw.lower() not in ("auto", "local", "direct", "none"):
        return raw, False
    g = (global_default or "").strip()
    if not g:
        raise RuntimeError(f"账号 {account_key} 未配置代理且全局默认代理为空 —— 已拒绝操作以保护真实 IP")
    derived = with_derived_sid(g, account_key)
    return derived, False
