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
| 5.5 | `POST /api/accounts/email-otp/send` | （可选）IP 风控触发邮箱二次验证时发码，page=`email_otp_verification` |
| 5.6 | `POST /api/accounts/email-otp/validate` | （可选）提交邮箱验证码 `{code}` + sentinel(flow=`email_otp_validate`) |
| 6 | `POST /api/accounts/workspace/select` | 选择 workspace，返回 `localhost:1455/auth/callback?code=...`；纯个人号无 workspace 时直接用已返回的 `continue_url` 里的 code |
| 7 | `POST https://auth.openai.com/oauth/token` | 用 code + `code_verifier` 兑换 token |

**邮箱验证码（email OTP）**：当 TOTP 通过后返回 `page=email_otp_send`（通常因代理 IP 被风控），客户端自动 `email-otp/send` 发码，经 Cloudmail 接码 API（`mail_provider.py`，可用 `CLOUDMAIL_URL` / `CLOUDMAIL_TOKEN` 环境变量覆盖）轮询收件箱提取 6 位验证码，`email-otp/validate` 提交后继续流程。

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

可选依赖：`pip install PySocks`（仅当本地代理是 SOCKS 协议或上游是 SOCKS5 时需要）。

## 功能

- **账号授权**：添加/批量导入（`邮箱----密码----2FAsecret [----proxy]`）、单个或批量授权、实时日志
- **快速登录**：不入库，直接返回 token（POST `/api/login`）
- **任务日志**：任务状态与实时日志查看
- **导出 / 刷新**：导出 sub2api `ImportCodexSession` 可导入的 JSON；刷新 `refresh_token`
- **Token 查看**：access / refresh / id token 展示与一键复制

### API

- `POST /api/accounts` `{email, password, totp_secret, proxy?, rotate_sid?, prefer_workspace?}` — 添加账号（`prefer_workspace`: `auto`(默认, 优先 team) / `team` / `personal` / 具体 workspace_id）
- `POST /api/accounts/{id}/authorize` — 提交授权任务
- `POST /api/authorize/batch` `{ids:[...]}` — 批量授权
- `GET /api/jobs`、`GET /api/jobs/{id}` — 任务状态 / 日志
- `GET /api/accounts/{id}/tokens` — 查看 token
- `POST /api/login` `{email, password, totp_secret, proxy?, rotate_sid?, prefer_workspace?}` — 一键授权返回 token
- `POST /api/refresh` `{refresh_token, proxy?}` — 刷新 token
- `POST /api/accounts/{id}/refresh` — 刷新账号 token
- `GET /api/export?ids=1,2` — 导出 sub2api 导入 JSON
- `GET /api/proxy/detect?force=1` — 探测本地代理
- `POST /api/proxy/test` `{proxy, rotate_sid?}` — 测试代理链路（返回出口 IP、OpenAI 可达性、耗时）
- `POST /api/proxy/parse` `{proxy}` — 解析/规范化代理字符串

## Team 控制台（邀请 / 踢人 / 席位轮换）

控制台新增「Team 控制台」标签页，纯协议调用（使用 workspace owner/admin 的 OAuth access_token）：

| 功能 | 接口（chatgpt.com/backend-api） |
|---|---|
| 成员列表 | `GET /accounts/{ws}/users?limit=100&offset=0` |
| 邀请成员 | `POST /accounts/{ws}/invites`（`email_addresses` / `role` / `seat_type`） |
| 取消邀请 | `DELETE /accounts/{ws}/invites`（body `email_address`） |
| 踢出成员 | `DELETE /accounts/{ws}/users/{user_id}` |
| 席位统计 | `GET /accounts/{ws}/users/seat_type_counts` |
| 订阅/席位容量 | `GET /subscriptions?account_id={ws}` |
| 高级席位费用预览 | `POST /subscriptions/update/preview`（`updated_seat_quantities`，只读不提交） |

`seat_type` 取值：`prolite`=高级席位(Premium，默认) / `default`=标准席位 / `usage_based`=按量 / `automation`；席位容量见 `GET admin.openai.com/api/workspaces/{ws}/billing/premium-seat-capacity`（`seat_capacity[].type`），`prolite.paid` 为已购高级席位数。

请求头需要 `Authorization: Bearer <access_token>` 与 `chatgpt-account-id: <workspace_id>`，token 必须是该 workspace 的 owner/admin。
账号 token 过期时会用 refresh_token 自动刷新。

### 导入母号（Cookie / access_token）

**高级席位价格查询**：Team 控制台工具栏「高级席位价格」按钮调用 `/api/team/{cid}/premium-seat-cost`，实时返回新增 1 个 prolite 席位的费用预览 —— 立即应付金额（按当前计费周期剩余时间 prorate）、高级席位单价/计费周期、币种、续费时间。协议上 `updated_seat_quantities` 必须同时携带 `default`（保持现值）与 `prolite`（+1）两类目标总数，否则 422；该接口纯预览，不产生订阅变更。

**强制代理（fail-closed）**：全局默认代理存服务端 `settings.default_proxy`（控制台「代理设置 → 设为默认」持久化）。所有对外请求（账号授权、测活、pipeline、母号邀请/踢人、智商测试）都经 `resolve_account_spec` 解析：账号显式 spec → 全局默认（按账号邮箱派生固定 sid，每号稳定独立 IP）→ 都没有则**拒绝执行绝不直连**。`ProxyLease(strict=True)` 下 auto 探测失败或显式 direct 都会抛错。

**拿 token / 推送解耦**：pipeline 拿到 token 后默认不推送 sub2api。配置里「自动推送 sub2api」总开关（默认关）控制 pipeline 完成、401 复活（refresh/重授权）后的自动推送；席位行「推送」按钮和 `POST /api/team/{cid}/sub2api-push`（可带 emails 过滤）手动推送不受开关限制。

**邀请/授权解耦**：默认只邀请 —— 不接受、不拿 token、不推送。三个层级的「指定」方式：① 每车总开关「自动接受+授权+推送」（默认关）——任何途径（手动/定时/补位）邀请成功都自动跑 pipeline；② 邀请框旁「这批自动授权+推送」单次指定，不改动总开关；③ 席位行「授权入团」手动补跑单个。队列轮换补位跟随总开关。

**TTL 从拿到 token 起算（默认 5 小时）**：pipeline 写入团队 token 的时刻启动席位倒计时（`kick_at = token 时间 + TTL`），调度器不再用接受时间覆盖 pipeline 成功席位的到期时间。买家可用时长以 token 实际到手为准。新配置默认 18000s（5h）。

**代理出口健康探测+自动轮换**：住宅代理按 sid 分配出口，部分出口是死的（TLS 中途断流）。租约建立时自动探测 auth.openai.com 连通性，死出口自动轮换 sid 重试（最多 3 次）；死 sid 进进程级黑名单（6h），后续租约直接预轮换不浪费探测。中继服务器按连接读取 upstream，换底后新连接即走新出口。

**席位类型可配**：每车可选 prolite（高级，默认/生产）或 default（普通·测试用），邀请路径全部读取配置。

**一站式成员粘贴**：Team 控制台「立即邀请」和「轮换队列」输入框都支持 `email----密码----2FA密钥` 格式（与账号授权页批量导入同格式，可混排纯邮箱）。粘贴后自动解析：凭证行写入/更新账号库（pipeline 自动登录要用），邮箱部分用于邀请/入队。密码本身含 `----` 也能正确解析（首段=邮箱、末段=2FA、中间全部=密码）。完整自动链：粘贴 → 邀请 → 子号登录接受 → 团队空间重登出 token → 推送 sub2api 分组，全程无需人工。

**sub2api 自动推送**：「账号授权 → sub2api 推送」填地址+管理员key（`x-api-key` 认证，走 {code,message,data} 信封）。每车配置选分组（下拉自动拉取分组列表）。触发点：pipeline 完成、401 测活复活（refresh 或完整重授权）后自动 `POST /api/v1/admin/accounts/import/codex-session`（`update_existing=true`，重复推送是更新不是新增），也可 `POST /api/team/{cid}/sub2api-push` 手动批量推本车全部成员。推送记录进 Team 日志。推送走直连（目标是自有服务器，不经动态代理）。

**本车智商测试**：Team 控制台「测本车智商」→ 随机抽一个本车成员号（需已导入+有 token），经代理调 `POST /backend-api/codex/responses`（Codex CLI 身份头，模型取 /codex/models 优先级最高者，reasoning effort=low）跑 7 道确定性题（指令遵循/球棒陷阱/乘法/Base64/大海捞针/集合去重/逻辑排序），正则判分无裁判模型，满分 100。≥85 正常 / 60-84 可疑 / <60 疑似降智。结果入 `iq_tests` 表，面板显示分数环+明细+抽测账号+时间戳，可下载 PNG 报告卡。

**席位策略**：只发高级席位 `prolite`（后端硬编码，UI 锁定）；每车默认 8 个轮换席位（seat_limit=8）；高级席位容量不足时邀请报错附开通提示。

**测活（sub2api 对齐）**：`POST /api/accounts/{id}/health` 或批量 `POST /api/health`，用 `GET /backend-api/wham/usage` 探测 token（200=活，附 5h/7d 额度、plan；401=死）。401 时自动修复：先 `refresh_token` 续期，失败且账号有密码+2FA 则自动提交完整重新授权任务。账号列表显示 活/死 徽章与 5h/7d 用量百分比。

**邀请后自动 pipeline（自动接受+授权）**：团队配置勾选「自动接受+授权」（默认开）后，每次邀请成功（手动/调度/补位）自动后台执行：
1. 子号 OAuth 登录（个人空间）→ 拿 token（此时 workspace 列表通常已能看到被邀团队空间）
2. `POST /backend-api/accounts/{ws}/invites/accept`（子号 token，空 body）→ 接受邀请入团，无需读邮件
3. 子号再次 OAuth 登录并强制 `workspace/select` 团队空间 → 团队 scope AT/RT
4. token 写入账号行，导出页即 sub2api `ImportCodexSession` JSON

协议参考：`akihitohyh/chatgpt-register-sub2api`（joiner.py 的 invites/accept）与 `Wei-Shaw/sub2api`（wham/usage 测活头）。席位行的 `pipeline` 徽章显示每步状态，失败原因进 Team 日志。前置：被邀请账号必须已导入控制台（密码+2FA），否则 pipeline 跳过并日志说明。

「Team 控制台 → 导入母号」支持两种方式，导入后页面直接显示该母号的成员/邀请/席位，便于管理：

1. **Cookie**：浏览器登录 chatgpt.com 后，F12 → Application → Cookies → 复制
   `__Secure-next-auth.session-token`（或直接复制整段 `document.cookie`，也兼容 EditThisCookie 导出的 JSON）。
   后端用该 Cookie 请求 `https://chatgpt.com/api/auth/session` 换取 `accessToken` 和 `workspace_id`，
   Cookie 保存在本机数据库，token 过期时自动续期。
2. **access_token**：从 `https://chatgpt.com/api/auth/session` 的响应里复制 `accessToken`（以 `eyJ` 开头）。

导入后 Team 页面顶部会显示「母号: email (plan)」、席位统计、成员与邀请列表。
相关接口：`POST /api/team/import` `{cookie|access_token, workspace_id?, name?, preview?}` 新建配置；
`POST /api/team/{id}/import` 导入到已有配置；`preview: true` 只预览不落库。

### 定时 / 轮换规则

- **席位有效期（TTL）**：每个被邀请的人从「发出邀请」或「接受邀请」（可配置 `TTL 从接受开始`）起计时，到期自动处理。
- **到期动作**：已加入的成员 → `DELETE /users/{id}` 踢出；仍处于邀请中的 → `DELETE /invites` 取消邀请。
- **自动补位**：踢出后若「轮换席位数量」未满，自动从轮换队列按顺序邀请下一个邮箱，新成员重新开始计时，循环往复。
- **定时拉人**：队列项可设置延迟邀请（`schedule_invite_at`）；成员/邀请也可设置定时踢出（`kick_at`）。
- **调度线程**：服务内后台线程每 15 秒执行一次（`TeamScheduler`），也可点「立即执行一次」手动触发。
- 所有操作写入 Team 日志，可在页面查看/清空。
- 「TTL 从接受开始」：成员加入时间（`created_time`）早于现在时，到点时间 = 加入时间 + TTL（保留已消耗的时长），不会因为轮询同步被重置。

### Team API

- `GET/POST /api/team/configs`、`PATCH/DELETE /api/team/configs/{id}` — 配置（管理账号 / workspace / role / seat_type / TTL / seat_limit / auto_refill / enabled；调试可直接填 `token_override`）
- `GET /api/team/{id}/snapshot` — 实时成员、邀请、席位、订阅
- `GET /api/team/{id}/seats` — 本地席位/队列记录
- `POST /api/team/{id}/invite` `{emails, ttl_seconds?}` — 立即邀请
- `POST /api/team/{id}/remove` `{emails}` — 立即踢出/取消邀请
- `POST /api/team/{id}/schedule` `{email, kick_in_seconds?|kick_at?, invite_in_seconds?|schedule_invite_at?}` — 定时踢出 / 定时邀请
- `POST /api/team/{id}/queue` `{emails, invite_in_seconds?}` — 加入轮换队列
- `POST /api/team/{id}/run` — 立即执行一次调度
- `GET/DELETE /api/team/{id}/logs` — 日志

已知限制：Team 是否允许邀请取决于订阅状态，欠费团队会返回 `workspace_subscription_delinquent`；邀请消耗席位，席位不足需要先在 OpenAI 后台购买。

## 说明

- **workspace 选择**：默认 `auto` 优先选 team（`kind=organization`），没有 team 再选 `personal`，最后取第一个。同一账号选 team 可能返回 `self_serve_business_prolite`，选 `personal` 则是 `free`。`prefer_workspace` 还支持 `team`、`personal` 或直接填 workspace_id。
- **代理 / 动态代理**：支持上游代理（`host:port:user:pass`、`user:pass@host:port`、`http://...`、`socks5://...`）并**自动经由本地代理端口转发**（CONNECT 链）。本地代理自动探测顺序：环境变量 → Windows 系统代理 → 常见本地端口（7890/7897/10809/1080/...），控制台「检测本地代理」可一键检测，「测试链路」经中转发访问 ipify 与 auth.openai.com 并显示出口 IP。每个授权任务租用一个临时本地中转端口（`127.0.0.1:随机端口`），任务结束即关闭；动态代理勾选「每次授权轮换 sid」后会把 username 中的 `sid-xxxx` 随机替换，每次授权换一个出口 IP（同一任务内 sid 不变，保证全流程同 IP）。账号级 `proxy` 支持：`auto`/空（自动检测本地代理）、`direct`/`none`（直连）、`host:port:user:pass`、`http://...`、`socks5://...`。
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
- `proxy_chain.py` — 本地代理探测、上游代理经本地端口中转（CONNECT 链）、sid 轮换、代理测试
- `team.py` — Team 成员/邀请纯协议客户端、席位轮换调度器
