# 使用教程（MoviePilot Relay Hub）

- **管理员**：`/admin` 登录 → 概览/网关/配额/账号。创建网关后 Secret 只显示一次；丢失只能轮换。轮换后立即更新 Gateway/插件中的 Secret。
- **Gateway 接入**：在 Gateway 管理页填写 Hub 地址、Gateway ID、Gateway Secret（微信互联网关版插件页点击「打开网关管理页」，首次进入需设置管理员账号密码）；保存后通过 `/api/hub/v1/config` 验证。
- **小程序登录**：`wx.login` 后 Gateway 调 Hub `/api/hub/v1/auth/exchange` 换取 uid；Gateway 不保存 AppSecret/真实 openid。
- **订阅消息**：小程序授权后 Gateway 调 Hub `/api/hub/v1/quota/grant` 增加次数（上限 200）；发送走 `/api/hub/v1/push/subscribe`，由 Hub 统一调用微信 API。
- **安全操作**：管理页 5 次密码错误锁定 10 分钟；会话 12 小时；修改密码需验证当前密码；不在日志/聊天中暴露 Secret。
- **排错**：签名失败检查 `sha256_hex(gateway_secret)` 作为 HMAC key 的算法、PATH 是否含查询串、时间戳是否同步；AppSecret 推送失败检查 Hub 外网访问微信 API。
