# MoviePilot Relay Hub

统一保存小程序 AppID/AppSecret，为多个自托管 Relay Gateway 提供登录换 uid、订阅消息配额和推送服务。Gateway 不保存 AppSecret 和真实 openid。

## 配置（.env，不提交到 Git）

```env
HUB_DB=/data/hub.db
HUB_MASTER_KEY_FILE=/data/master.key
HUB_WX_APPID=wx...
HUB_WX_SECRET=...
HUB_WX_TEMPLATE_ID=...
HUB_WX_STATE=formal
HUB_ADMIN_USER=admin
HUB_ADMIN_PASSWORD=...
```

## 启动

```bash
docker compose up -d --build
```

- 健康检查：`GET /healthz`
- 管理页：`https://<hub-domain>/admin`（HTTP Basic，使用 `HUB_ADMIN_USER/HUB_ADMIN_PASSWORD`）
- 网关 API 前缀：`/api/hub/v1/*`，使用 `X-Hub-Gateway-Id`、`X-Hub-Timestamp`、`X-Hub-Signature` 鉴权。

## 网关签名

Gateway 使用 `sha256(gateway_secret)` 的十六进制字符串作为 HMAC key：

```
canonical = METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + BODY
signature = hex(hmac_sha256(key=sha256_hex(gateway_secret), msg=utf8(canonical)))
```

`PATH` 为 Hub API 路径（如 `/api/hub/v1/auth/exchange`，包含查询字符串），不包含部署前缀。

## 管理流程

1. 打开 `/admin`，创建网关，保存只显示一次的 `gateway_id` 和 `gateway_secret`。
2. 把网关的 HTTPS 域名加入小程序后台 request 合法域名。
3. 在网关管理页或全能版插件配置里填写 Hub 地址、Gateway ID、Gateway Secret，开启 Hub 模式。
4. 网关通过 `POST /api/hub/v1/auth/exchange` 换 uid；订阅消息 push 全部经过 Hub。


## 管理员账号

- 管理员账号密码保存在 Hub SQLite 数据库的 `admin_users` 表，密码使用 scrypt 哈希，不保存明文。
- `HUB_ADMIN_USER` / `HUB_ADMIN_PASSWORD` 只在首次启动、数据库还没有管理员时用于引导创建；之后不再读取环境变量密码，可以从 `.env` 删除。
- 管理页内可修改密码；`/api/hub-admin/account` 需要当前密码校验。
- 登录失败保护：同一来源 IP 连续失败 5 次锁定 10 分钟。


## 管理页登录

- `/admin` 为独立登录页面：账号密码表单登录，登录成功后写入 HttpOnly + Secure + SameSite=Strict 的会话 Cookie，写操作需要页面自动携带的 CSRF 令牌。
- 登录失败 5 次锁定 10 分钟；会话默认 12 小时；管理页内可修改密码。
- API 仍兼容 HTTP Basic（用于脚本调用），普通浏览器不再弹出 Basic 认证框。
