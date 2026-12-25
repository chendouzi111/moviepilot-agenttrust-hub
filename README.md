# MoviePilot Relay Hub

<p align="center">多个 MoviePilot Relay Gateway 的共享中心服务：统一保存小程序 AppID/AppSecret，提供登录换 uid、订阅消息配额与推送；Gateway 不保存 AppSecret 和真实 openid。</p>

## 定位

- 解决「多个自托管 Gateway 共用同一个小程序」的问题：小程序配置（AppID/AppSecret/模板 ID）只存在 Hub，Gateway 不再持有。
- Gateway 通过 `POST /api/hub/v1/auth/exchange` 用 `wx.login` code 换取 `uid`；订阅消息配额/推送全部经 Hub。
- 管理页 `/admin` 创建 Gateway（`gateway_id` + 一次性 `gateway_secret`）、设置配额、查看推送记录。
- **Hub 是必须的中心服务，不存在“可选 Hub”或单机模式**：所有 Relay Gateway（独立或内嵌）都必须配置 Hub 地址/Gateway ID/Gateway Secret；网关管理页负责填写 Hub 配置，小程序 AppID/AppSecret/模板 ID 只在 Hub 管理页配置。

## 功能特性

- Gateway 注册与凭证轮换（`rotate-secret`）、启用/禁用/改名。
- 网关 API（`/api/hub/v1/*`）：配置获取、登录换 uid、配额查询/授予、订阅消息推送。
- 管理页登录：独立登录页 + HttpOnly/Secure/SameSite=Strict Cookie + CSRF；管理员密码 scrypt 哈希存 SQLite；同一 IP 连续失败 5 次锁定 10 分钟；会话默认 12 小时。
- 推送记录与配额概览。
- 首次启动管理员账号引导创建；之后环境变量密码不再读取。

## 部署教程（Docker Compose）

1. 准备服务器与 HTTPS 域名（如 `hub.example.com`；反向代理到本机 `8787`，并开启 WebSocket/流式支持不需要，Hub 仅常规 HTTP）。
2. 复制 `.env.example` 为 `.env` 并填写（不要提交到 Git）：
   ```env
   HUB_DB=/data/hub.db
   HUB_MASTER_KEY_FILE=/data/master.key
   HUB_WX_APPID=wx...
   HUB_WX_SECRET=...
   HUB_WX_TEMPLATE_ID=...
   HUB_WX_STATE=formal
   HUB_ADMIN_USER=admin
   HUB_ADMIN_PASSWORD=强密码（仅首次引导创建管理员时使用）
   ```
3. 启动：
   ```bash
   docker compose up -d --build
   curl https://hub.example.com/healthz
   ```
4. 打开 `https://hub.example.com/admin` 登录（首次可用环境变量账号；登录后在管理页修改密码，之后可从 `.env` 删除密码）。
5. 在管理页「网关」创建网关，保存只显示一次的 `gateway_id`、`gateway_secret`。
6. 把 Hub 域名加入小程序后台 request 合法域名；在 Gateway 管理页（独立 Gateway 的 `/admin`，或微信互联网关版的内嵌网关管理页）填写 Hub 地址、Gateway ID、Gateway Secret（必选，无“开启 Hub”开关）。
7. 确认 `GET /api/hub/v1/config`（由 Gateway 签名调用）返回 ready，且 `POST /api/hub/v1/auth/exchange` 可换 uid。

## 使用教程

- 管理员登录后：
  - 概览：网关数量、启用状态、配额/推送概况；
  - 网关卡：创建/改名/启停/轮换 Secret/删除；查看配额；
  - 账号：修改管理员密码（需当前密码）。
- Gateway 侧：
  - 独立 Gateway `/admin` → Hub 配置：填 Hub 地址/Gateway ID/Gateway Secret/启用；保存后验证 `/api/hub/v1/config`；
  - 插件内嵌网关（AgentTrustRelay）：Hub 配置在「网关管理页」填写（插件页提供入口与首次设置管理员账号提示），插件表单不再显示 Hub 字段；关闭内嵌网关接外部 Gateway 时，Hub 仍在 Gateway 管理页配置。
- 小程序登录：`POST /api/relay/auth/wx` → Gateway 调 Hub `auth/exchange` 换 uid → 返回绑定站点/token。
- 订阅消息：配额由 Hub 统一管理（每用户上限 200），`push/subscribe` 由 Hub 用共享 AppSecret 发送。

## 接口文档

- 管理页 API：`/api/hub-admin/*`（Cookie 会话/CSRF 或 HTTP Basic 兼容脚本）。
- Gateway API：`/api/hub/v1/*`（HMAC 签名，见下）。
- 健康检查：`GET /healthz`。

完整列表：[docs/api.md](docs/api.md)。

### Gateway 签名

```
canonical = METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + BODY
signature = hex(hmac_sha256(key=sha256_hex(gateway_secret), msg=utf8(canonical)))
```

`PATH` 为 Hub API 路径（如 `/api/hub/v1/auth/exchange`，含查询字符串），不含部署前缀；请求头 `X-Hub-Gateway-Id`、`X-Hub-Timestamp`、`X-Hub-Signature`。

## 项目架构

```text
┌──────────────────────┐        HTTPS(JSON)         ┌──────────────────────────┐
│ 多个 Relay Gateway    │ ─────────────────────────▶ │ MoviePilot Relay Hub     │
│ （独立网关/插件内嵌）  │ ◀───────────────────────── │ FastAPI + SQLite + /admin│
└──────────┬───────────┘    HMAC 签名 /api/hub/v1/*  └────────────┬─────────────┘
           ▼                                                        ▼
   MP小程序公共版（用户）                                   微信 API（code2session / 订阅消息）
```

```text
app.py               FastAPI 应用：管理页 API、Gateway API、登录/签名/微信调用
admin_page.html      管理页单页应用
Dockerfile / docker-compose.yml / requirements.txt
```

详细架构：[docs/architecture.md](docs/architecture.md)。

## 安全与隐私

- AppSecret 加密保存在 Hub（主密钥 `HUB_MASTER_KEY_FILE` 保管于部署方）；Gateway/插件无需也不保存 AppSecret。
- Gateway 使用 HMAC 签名调用；`gateway_secret` 只在创建/轮换时显示一次。
- 管理页 Cookie + CSRF + 登录失败锁定；密码 scrypt 哈希。
- 仓库脱敏：`.env.example` 为占位符，不含真实 AppID/AppSecret/域名/密码。

## 版本

- 当前仓库支持：Gateway 注册/轮换、Hub 登录换 uid、配额授予/查询、订阅消息推送、管理页独立登录与 CSRF、管理员首次引导；历史变更见 Git 提交记录。
