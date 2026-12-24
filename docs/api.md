# 接口文档（MoviePilot Relay Hub）

## 1. 通用

- 部署建议：`https://hub.example.com`；健康检查 `GET /healthz` 返回 `{ok:true}`。
- 管理页 API 认证：Cookie 会话（`/admin` 登录）或 HTTP Basic（脚本兼容）；写操作需要 CSRF 令牌。
- Gateway API 认证：`X-Hub-Gateway-Id`、`X-Hub-Timestamp`、`X-Hub-Signature`（HMAC 签名）。

## 2. 管理页 API（`/api/hub-admin/*`）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/hub-admin/login` | 管理员登录（写会话 Cookie） |
| POST | `/api/hub-admin/logout` | 退出登录 |
| GET | `/api/hub-admin/me` | 当前管理员信息 |
| PUT | `/api/hub-admin/account` | 修改管理员密码（需当前密码） |
| GET | `/api/hub-admin/overview` | 概览（网关数/配额/推送概况） |
| POST | `/api/hub-admin/gateways` | 创建网关；返回一次性 `gateway_secret` |
| PUT | `/api/hub-admin/gateways/{gateway_id}` | 修改网关（名称/启用等） |
| DELETE | `/api/hub-admin/gateways/{gateway_id}` | 删除网关 |
| POST | `/api/hub-admin/gateways/{gateway_id}/rotate-secret` | 轮换 Secret（旧 Secret 立即失效） |
| GET | `/api/hub-admin/gateways/{gateway_id}/quotas` | 查看网关用户订阅配额 |

## 3. Gateway API（`/api/hub/v1/*`，HMAC 签名）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/hub/v1/config` | 返回小程序配置就绪状态（不返回 AppSecret） |
| POST | `/api/hub/v1/auth/exchange` | body `{code}`：`wx.login` code 换 `uid`/会话信息 |
| GET | `/api/hub/v1/quota` | 查询配额（按 uid） |
| POST | `/api/hub/v1/quota/grant` | 增加订阅授权次数（按 uid，上限 200） |
| POST | `/api/hub/v1/push/subscribe` | 发送订阅消息（按 uid/模板/数据，Hub 负责微信 access_token 与发送） |

### 签名算法

```
canonical = METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + BODY
signature = hex(hmac_sha256(key=sha256_hex(gateway_secret), msg=utf8(canonical)))
```

- `PATH` 为 Hub API 路径（如 `/api/hub/v1/auth/exchange`，含查询字符串），不含部署前缀。
- 请求头：`X-Hub-Gateway-Id`、`X-Hub-Timestamp`、`X-Hub-Signature`。
- `BODY` 为原始请求体字符串（空体为空串）。

## 4. 示例

```bash
# 健康检查
curl https://hub.example.com/healthz
# 管理页登录（Cookie 保存）
curl -c cookies.txt -X POST https://hub.example.com/api/hub-admin/login \
  -H 'Content-Type: application/json' -d '{"username":"admin","password":"***"}'
# 创建网关（需 Cookie + CSRF 令牌，见管理页文档）
```

## 5. 错误格式

失败通常返回 `{detail: "..."}` 或 `{success:false,message:"..."}`，HTTP 4xx/5xx；签名错误返回 401/403，时间戳偏差过大拒绝。
