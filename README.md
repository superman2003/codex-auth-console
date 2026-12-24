# Codex 协议授权控制台

纯协议复现 ChatGPT/Codex CLI 的 OAuth 登录流程（无浏览器），输入 邮箱 + 密码 + 2FA secret 即可一键完成授权并拿到 `access_token` / `refresh_token` / `id_token`，带 Web 控制台与 sub2api 兼容导出。

协议细节与 sub2api（`backend/internal/pkg/openai/oauth.go`）对齐：
client_id `app_EMoamEEZ73f0CkXaXp7hrann`、redirect `http://localhost:1455/auth/callback`、PKCE S256（verifier 为 64 字节 hex）、
scope `openid profile email offline_access`、`codex_cli_simplified_flow=true`、`id_token_add_organizations=true`。

## 授权链路（7 步，全部有抓包证据）

| 步骤 | 请求 | 说明 |
|---|---|---|
| 1 | `GET https://auth.openai.com/oauth/authorize` | 拿到 `oai-did` / `auth-session-minimized` 等会话 cookie |
| 2 | `POST /api/accounts/authorize/continue` | 提交邮箱 + `openai-sentinel-token`(flow=`authorize_continue`) |
| 3 | `POST /api/accounts/password/verify` | 提交密码 + sentinel(flow=`password_verify`) |
| 4 | `POST /api/accounts/mfa/issue_challenge` | 申请 TOTP 挑战（无需 sentinel） |
| 5 | `POST /api/accounts/mfa/verify` | 提交 TOTP 验证码 + sentinel(flow=`verify_mfa`) |
| 6 | `POST /api/accounts/workspace/select` | 选择 workspace，返回 `localhost:1455/auth/callback?code=...` |
| 7 | `POST https://auth.openai.com/oauth/token` | 用 code + `code_verifier` 兑换 token |

### Sentinel token（无需打码 API）

抓包里的 `openai-sentinel-token = {p, t, c, id, flow}`：
- `p`：requirements 包（`gAAAAAC` + base64(JSON 浏览器指纹) + `~S`）
- `c`：`POST https://sentinel.openai.com/backend-api/sentinel/req` 返回的 token
- `t`：对响应里的 `proofofwork{seed, difficulty}` 求解（`fnv1a(seed+i)` 十六进制前缀 ≤ difficulty），答案是 `f"{i}~S"` 的 base64

`codex_client.py` 的 `SentinelProvider` 纯算法实现了这套流程，实测服务端接受（不带 sentinel 时密码校验返回 401，带上后进入 MFA 挑战）。

## 启动

```bash
pip install -r requirements.txt
python app.py --port 8787
# 打开 http://127.0.0.1:8787
```

## 功能

- **账号授权**：添加/批量导入（`邮箱----密码----2FAsecret [----proxy]`）、单个或批量授权、实时日志
- **快速登录**：不入库，直接返回 token（POST `/api/login`）
- **任务日志**：任务状态与实时日志查看
- **导出 / 刷新**：导出 sub2api `ImportCodexSession` 可导入的 JSON；刷新 `refresh_token`
- **Token 查看**：access / refresh / id token 展示与一键复制

### API

- `POST /api/accounts` `{email, password, totp_secret, proxy?, prefer_workspace?}` — 添加账号（`prefer_workspace`: `auto`(默认, 优先 team) / `team` / `personal` / 具体 workspace_id）
- `POST /api/accounts/{id}/authorize` — 提交授权任务
- `POST /api/authorize/batch` `{ids:[...]}` — 批量授权
- `GET /api/jobs`、`GET /api/jobs/{id}` — 任务状态 / 日志
- `GET /api/accounts/{id}/tokens` — 查看 token
- `POST /api/login` `{email, password, totp_secret, proxy?, prefer_workspace?}` — 一键授权返回 token
- `POST /api/refresh` `{refresh_token, proxy?}` — 刷新 token
- `POST /api/accounts/{id}/refresh` — 刷新账号 token
- `GET /api/export?ids=1,2` — 导出 sub2api 导入 JSON

## 说明

- **workspace 选择**：默认 `auto` 优先选 team（`kind=organization`），没有 team 再选 `personal`，最后取第一个。同一账号选 team 可能返回 `self_serve_business_prolite`，选 `personal` 则是 `free`。`prefer_workspace` 还支持 `team`、`personal` 或直接填 workspace_id。
- **2FA**：支持 base32 secret、`otpauth://` URI、或直接填当前 6 位验证码。
- **打码 API**：当前不需要。若某天 sentinel 强制要求 turnstile/so 校验，可在 `SentinelProvider` 上接入外部 solver。
- 代理：账号级或请求参数传 `http://host:port` 即可。
- 默认监听 `127.0.0.1`（含明文密码/token，勿直接暴露公网）。

## 文件

- `codex_client.py` — 协议客户端（授权、sentinel PoW、token 兑换/刷新、JWT 解析）
- `manager.py` — 线程池任务执行器、TOTP、日志
- `db.py` — SQLite（`data/codex_auth.db`）
- `app.py` — Flask Web 控制台 + REST API
- `static/index.html` — 控制台页面
