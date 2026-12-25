# 版本功能与区别（MoviePilot Relay Hub）

## v1.0.1（安全修复）

- 管理登录/基本认证失败锁定改用真实客户端 IP：优先 `X-Real-IP`，其次 `X-Forwarded-For` 最后一跳，防止客户端伪造 XFF 首跳绕过锁定。
- 配合 Nginx 反代透传 `X-Real-IP`，登录失败 5 次锁定 10 分钟按真实来源生效。

## 当前功能

- Gateway 注册、启停、改名、删除、Secret 轮换。
- Hub API：配置就绪检查、`wx.login` code → uid 交换、订阅配额查询/授予、订阅消息推送。
- 管理页：独立登录页、HttpOnly/Secure/SameSite=Strict Cookie、CSRF、scrypt 密码哈希、IP 失败锁定、管理员首次引导。
- SQLite 存储，数据挂在 `/data` 持久化；AppSecret 加密保存（主密钥在 `HUB_MASTER_KEY_FILE`）。

## 与其他组件区别

| 组件 | 是否保存小程序 AppSecret | 作用 |
| --- | --- | --- |
| Relay Hub（本仓库，必须） | 是（加密，唯一保存点） | 所有 Relay Gateway 共享小程序的中心：换 uid、配额、推送 |
| 独立 Relay Gateway | 否（Hub 必选） | 站点/设备/加密中转；只持 Hub 地址/Gateway ID/Gateway Secret |
| 微信互联网关版插件 | 否（Hub 必选） | 内嵌网关/连接器/可选 ESA；Hub 配置在内嵌网关管理页填写 |

## 兼容说明

- 旧版 Hub 的 `legacy` 旧 openid 映射参数：本系列插件/网关已移除迁移功能；Hub 仍兼容接收但不作为推荐流程。
- Hub 配置在网关管理页填写；环境变量仅作为未保存时的部署默认值。小程序 AppID/AppSecret/模板 ID 只在 Hub 保存。
