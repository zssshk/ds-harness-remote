# 多账号隔离（本 fork 的分叉功能）

> **与上游的有意分叉**：上游 `liguobao/ds-harness-remote` 的 `apps/server` 是单账号最小自部署 Server，仓库 `AGENTS.md` 明确把“多账号 Server”与“Admin 前后端”列为禁止实现。本 fork（`zssshk/ds-harness-remote`）按仓库所有者的决定实现了多账号隔离与管理员网页端，不再与上游该条规则保持一致。合上游更新时 `apps/server/src/{store,server,gateway}.ts`、`apps/server/tests/`、`apps/server/web/src/` 与本文档存在冲突，需要人工处理。

## 方案

方案 A：各账号完全隔离。每个账号只能看到自己的主机和设备，互相看不到；同一台 DSH 主机上的会话仍是共用的——隔离的单位是“账号能看到哪些主机/设备”，不是 DSH 会话本身。

## 数据结构（`data/state.json`，version 2）

- `accounts`：邮箱 → `{ salt, verifier, isAdmin, createdAt }`。密码只存 scrypt 校验值（每账号独立 salt，`scryptSync(password, salt, 32)`），绝不存明文。
- 每个设备加 `account` 字段，每个 token 加 `account` 字段。
- Web 登录会话（内存）绑定到账号：`{ account, isAdmin, expires }`。

## 迁移（v1 → v2，首次启动自动完成）

- v1 的账号沿用其 salt 与 verifier 原样成为首个管理员账号（`isAdmin: true`），**不需要知道原密码、不用改密码**。
- 全部已有设备和 token 归属该账号，**不撤销、不清 token**，已注册的主机无需重注册，手机 App 不断连。
- 之后环境变量 `DSH_SERVER_ACCOUNT` / `DSH_SERVER_PASSWORD` 只作首次启动引导：accounts 已存在时改环境变量不会覆盖已存密码、不会丢设备或 token。改密码走下面的接口。

## 管理接口（须管理员会话）

以下示例用占位值，`$TOKEN` 为管理员登录返回的 token。

```bash
# 登录（返回 token、isAdmin）
curl -X POST https://dsh.allclb.com/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"<管理员密码>"}'

# 列出账号（只返回 email / isAdmin / createdAt / deviceCount，绝无 salt 与 verifier）
curl https://dsh.allclb.com/api/v1/admin/accounts \
  -H "Authorization: Bearer $TOKEN"

# 建账号（密码至少 12 位；isAdmin 省略为 false）
curl -X POST https://dsh.allclb.com/api/v1/admin/accounts \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"email":"guest@example.com","password":"<新账号密码>","isAdmin":false}'

# 管理员重置某账号密码（会结束该账号的全部 Web 会话；设备 token 不受影响）
curl -X POST https://dsh.allclb.com/api/v1/admin/accounts/guest%40example.com/password \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"password":"<新密码>"}'

# 删账号（删不掉自己、删不掉不存在的账号；删除会撤销该账号的全部设备与 token）
curl -X DELETE https://dsh.allclb.com/api/v1/admin/accounts/guest%40example.com \
  -H "Authorization: Bearer $TOKEN"
```

账号自己改密码（须验旧密码，改完当前 Web 会话失效，需重登录）：

```bash
curl -X POST https://dsh.allclb.com/api/v1/auth/password \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"currentPassword":"<旧密码>","newPassword":"<新密码>"}'
```

## 网页端账号管理（仅管理员）

- 入口：登录后在“我的设备”页眉点“账号管理”，或直接打开 `/app/admin`。
- 只有管理员会话能进：普通账号打开 `/app/admin` 会被送回“我的设备”，页眉里也不显示入口；未登录打开会被送到登录页。是否管理员以后端会话的 `isAdmin` 为准，前端只做展示与跳转，后端接口仍会再校验。
- 功能：列出全部账号（邮箱、角色、设备数、创建时间）、创建账号（邮箱 + 密码，密码至少 12 位，可勾“设为管理员”）、删除账号（二次确认；不能删自己、不能删最后一个管理员）、管理员重置某账号密码（改完该账号的全部 Web 会话失效）。
- 没有自助注册：登录页没有注册入口，新账号只能由管理员在这里创建。
- 实现：`apps/server/web/src/AdminAccountsPage.tsx`（路由与守卫在 `main.tsx`，入口在 `DevicesPage.tsx`）。

## 隔离规则

- 设备列表、单个设备查询、改名、删除、`/api/v1/devices`、presence、TURN 凭据全部按账号过滤。
- 跨账号访问一律按“设备不存在”（`DEVICE_NOT_FOUND` 404）处理，不返回无权，以防泄露对方设备存在。
- 网关 `connect.request`：对方账号的主机按 `HOST_OFFLINE` 处理，不下发 `connect.incoming`。
- 删账号会撤销其设备与 token；改 Web 密码不影响设备 bearer token（两者已解耦）。

## 部署注意事项

- 部署前备份数据卷（`dsh-relay-data`）、`/root/dsh-relay/.env` 与 `compose.yaml`；出问题用备份回滚到上游镜像即可。
- 换镜像后首次启动自动迁移 v1 state，旧账号无需重注册；先确认旧账号能登录、主机重连在线，再通知用户在手机 App 里确认。
- 新账号的邮箱和密码由管理员在需要时创建，不要写进仓库、聊天记录或记忆文件。

## 验证

`apps/server/tests/multi-account.test.ts`（合成数据，临时目录）：

- v1 合成 state 迁移后旧密码仍能登录、设备与 token 保留、文件已是 version 2；
- A/B 账号 REST 隔离（列表、单个查询、改名、删除均为不存在）；
- B 的 client 连不到 A 的 host（`HOST_OFFLINE`），同账号可连；
- 管理员建删账号、改密码、自改密码、错误密码登录失败；
- accounts 已存在时换环境变量密码不丢数据（另见 `refresh-recovery.test.ts` 与 `server.test.ts` 的对应用例）。

## 设备扫码配对（上游 #1091/#1094/#1097，`dsh-pairing-v1`）与账号隔离

上游配对按单账号设计，本 fork 按账号隔离重接，规则如下：

- 双端都是新设备：拒绝，`PAIRING_REQUIRED`（上游 #1097）。自部署实例不再为两个陌生设备创建 device-only 所有者；至少一端须先用标准账号登记。旧 state 里已有的 device-only 行（`dsh-device:<uuid>`）保留原样防 identityKey 复用，但已冻结：不能再认证、刷新、参与新配对或转移进标准账号，membership 也不再生效；管理员也不能创建同名前缀的密码账号冒充它。
- 一端已登记到标准账号：另一端新设备归入该账号，新设备 `pairingRestricted=true`，只与本次配对的对端建立 membership，看不到同账号的其他主机。
- 双端已登记且所有者不同（含两个标准账号、标准账号与 device-only）：claim 阶段即失败 `PAIRING_ACCOUNT_CONFLICT`，不合并账号、不转移设备。
- membership 校验（设备列表、单设备查询、网关 `connect.request`）先按账号隔离：跨账号目标一律按不存在处理（REST 404、网关 `HOST_OFFLINE`），同账号但无 membership 才回 `MEMBERSHIP_REQUIRED`。配对受限 / device-only 设备不能用 `register-owned-role` 扩权，也不能被通用注册重新登记。`POST /api/v1/devices/reauthorize`（上游 #1069）同样锚定登录账号：跨账号设备回 404，令牌只发给所有者账号。
- 每账号 256 台设备上限对配对同样生效（按所有者计，不按全站计）。
- 配对会话持久化（上游 #1094）：会话记录密封后存在 state 的 `pairings` 里，与授权同一次落盘，重启后可恢复领取结果。密封钥匙由环境变量的 bootstrap 密码派生（不进 state 文件，state 泄漏开不了记录）；轮换该密码会使旧记录不可解，启动时直接丢弃、设备重新配对即可，不影响已登记设备与令牌。删账号时该账号的配对记录一并清除。
- 上游单账号 state（v1，或带 `pairings` 的 v2）迁移到 fork v2 时，`ownerAccount` 归一为 `account`，membership 原样保留，token 归属跟随设备所有者；上游密封的配对记录钥匙不同，迁移后丢弃。
- 关闭配对：`DSH_SERVER_DEVICE_PAIRING_ENABLED=0`（默认开启，关闭时清掉已存的配对记录）。

## 跨账号 Agent Share（fork 服务端）

上游开源 `apps/server` 无 Agent Share 服务端（协议 §9.1 只给多账号 Server 定义），本 fork 按多账号隔离自接：

- `POST /api/v1/agent-shares/invites`（Host 设备 bearer）发一次性邀请码，有效 10 分钟，state 里只存其 SHA-256。
- `POST /api/v1/agent-shares/invites/accept`（另一账号 Client 设备 bearer）原子消耗邀请码并签发 Grant，有效 30 天；同账号接受被拒（走普通 membership）。按分享账号合计有效 Grant 上限 5 个，超限 `AGENT_SHARE_LIMIT`。
- `GET /api/v1/agent-shares/created|received` 分别供分享 Host / 接收 Client 查询有效 Grant。
- `DELETE /api/v1/agent-shares/{grantId}` 仅分享账号的 Web 会话可撤销，撤销立即断开在用分享链（`AGENT_SHARE_REVOKED`）。
- 网关：分享 Client 须在 hello 带 `share:{grantId,hostDeviceId}` 并声明 `agent-share-v1`，`connect.request` 必须带同一 `grantId`；`connect.incoming` 给 Host `authorization:"agent-share"`、scope `dsh-agent-share/sshDevice` 与最长 180 秒租约，网关约每 60 秒发 `agent-share.lease` 续租并持续重验 Grant。分享链不建 membership、不开普通设备详情，Host 侧仍只放行 `plugin.stream` 到该 scope。
- 单网关部署不实现 `/api/v1/routing/hosts/{id}?grantId=` 分线发现，客户端 404 后回落到配置的 Server origin，授权校验在 hello/connect 两步完成。
