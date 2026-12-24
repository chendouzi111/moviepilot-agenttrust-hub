# 项目架构（MoviePilot Relay Hub）

## 组件

```text
app.py               FastAPI：管理页 API、Gateway API、签名校验、管理员会话、微信 API 调用
admin_page.html      单页管理界面（登录/概览/网关/配额）
docker-compose.yml   Hub 容器，挂载 /data（SQLite 数据库、主密钥）
requirements.txt     fastapi、uvicorn、httpx 等
```

## 连接架构

```text
MP小程序公共版 ──HTTPS──▶ Relay Gateway（多个）
                                │  HMAC 签名请求
                                ▼
                        MoviePilot Relay Hub
                         ├─ 保存 AppID/AppSecret（加密）
                         ├─ auth/exchange：wx.login code → uid
                         ├─ quota：每用户订阅次数（上限 200）
                         └─ push/subscribe：调用微信订阅消息 API
```

- Gateway 不持有 AppSecret 与真实 openid；微信 code 换 uid 在 Hub 完成，Gateway 仅拿到 uid 并映射到本站点用户。
- 管理页为独立登录页面（Cookie/CSRF），API 兼容 HTTP Basic 供脚本调用。

## 数据模型（SQLite）

| 表 | 用途 |
| --- | --- |
| `admin_users` | 管理员账号（scrypt 哈希） |
| `gateways` | 网关 ID、名称、Secret 哈希/密文、启用状态、配额等 |
| `sessions` / `admin_sessions` | Gateway 会话、管理员会话 |
| `quotas` | 用户订阅消息可用次数 |
| `push_logs` | 推送记录（可选） |

具体表结构以 `app.py` 初始化 SQL 为准。

## 安全模型

- Gateway HMAC 签名 + 时间戳防重放；Secret 只在创建/轮换时显示一次。
- 小程序 AppSecret 加密存储，管理页不回显。
- 管理页：scrypt 密码哈希、HttpOnly/Secure/SameSite=Strict Cookie、CSRF、IP 失败锁定（5 次/10 分钟）。
- 日志不记录 Secret/AppSecret/完整 token。
- 仓库脱敏，不含任何真实部署凭据。

## 本地开发

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
HUB_DB=/tmp/hub.db HUB_MASTER_KEY_FILE=/tmp/master.key HUB_WX_APPID=wx_test \
HUB_WX_SECRET=test HUB_WX_TEMPLATE_ID=test HUB_ADMIN_USER=admin HUB_ADMIN_PASSWORD=admin \
uvicorn app:app --host 127.0.0.1 --port 8787
```
