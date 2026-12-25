# 安装教程（MoviePilot Relay Hub）

1. 准备一台可公网访问的 Linux 服务器、HTTPS 域名与反向代理（Nginx/Caddy 指向 Hub 容器端口，建议 8787）。
2. 获取本仓库并创建 `.env`（不要提交到 Git）：
   ```env
   HUB_DB=/data/hub.db
   HUB_MASTER_KEY_FILE=/data/master.key
   HUB_WX_APPID=wx...
   HUB_WX_SECRET=...
   HUB_WX_TEMPLATE_ID=...
   HUB_WX_STATE=formal
   HUB_ADMIN_USER=admin
   HUB_ADMIN_PASSWORD=首次引导密码
   HUB_COOKIE_SECURE=1
   ```
3. 启动：`docker compose up -d --build`；检查 `curl https://hub.example.com/healthz`。
4. 打开 `https://hub.example.com/admin`：
   - 首次用环境变量管理员账号登录；
   - 登录后在「账号」修改密码（scrypt 哈希存库）；随后可从 `.env` 删除 `HUB_ADMIN_PASSWORD`；
   - 创建网关，记录一次性显示的 `gateway_id`/`gateway_secret`。
5. 在小程序后台把 Hub/网关 HTTPS 域名加入 request 合法域名。
6. 在 Gateway 管理页（独立网关 `/admin` 或「微信互联网关版」插件页的「打开网关管理页」）填写 Hub 地址、Gateway ID、Gateway Secret（必选，无开关）；小程序 AppID/AppSecret/订阅消息模板 ID 只在 Hub 管理页配置。
7. 用 Gateway 调 `GET /api/hub/v1/config`（带签名）确认 ready；小程序登录验证 `auth/exchange`。

详细接口：`docs/api.md`；架构：`docs/architecture.md`。
