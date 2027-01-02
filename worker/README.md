# SeewoAutoLogin 云端账号池 Worker

Cloudflare Workers + KV 实现的极简账号池，接口：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/pool` | 公开读取账号池 JSON |
| POST/PUT | `/api/pool` | 覆盖写入；配置了 `ADMIN_TOKEN` 时需 `X-Admin-Token` 请求头 |
| GET | `/health` | 健康检查，返回 `ok` |

## 一键部署（PowerShell）

已在 `worker` 目录提供 `deploy.ps1`，可自动完成 KV namespace 创建、配置回填、部署和 secret 写入。需要 Node.js 与全局 `wrangler`（`npm i -g wrangler`）。

1. 在 Cloudflare 控制台创建 API Token（**My Profile → API Tokens → Create Token → Create Custom Token**），权限至少包含：
   - **Account → Workers Scripts:Edit**
   - **Account → Workers KV Storage:Edit**
   - **Account → Account Settings:Read**（可选）
2. Account ID 在 Cloudflare 控制台右侧栏获取；也可以从浏览器地址 `https://dash.cloudflare.com/<Account ID>/...` 中读到。
3. 在 PowerShell 中设置环境变量（`ADMIN_TOKEN` 可选）并运行脚本：

```powershell
$env:CLOUDFLARE_API_TOKEN  = '...'   # 必填
$env:CLOUDFLARE_ACCOUNT_ID = '...'   # 必填
$env:ADMIN_TOKEN           = '...'   # 可选；设置后会写入 Worker secret
cd E:\项目\DeepSeek Harness\SeewoAutoLogin-rs\worker
.\deploy.ps1
```

脚本会自动：

- 检测 `wrangler` 是否可用；
- 若 `wrangler.toml` 中的 KV id 仍是 `REPLACE_WITH_KV_NAMESPACE_ID`，执行 `wrangler kv namespace create POOL`，把返回的 32 位 hex id 回填到 `wrangler.toml`（UTF-8 无 BOM）；
- 执行 `wrangler deploy`，提取并打印 `https://<worker>.<子域>.workers.dev` 部署地址；
- 若设置了 `ADMIN_TOKEN`，通过 stdin 非交互执行 `wrangler secret put ADMIN_TOKEN`。

失败时会打印失败步骤与 wrangler 退出码，并以非零退出码结束。若 PowerShell 执行策略阻止运行 `.ps1`，可改用：

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy.ps1
```

## 部署

```bash
npm i -g wrangler
wrangler login

# 创建 KV 命名空间，把输出的 id 填进 wrangler.toml
wrangler kv namespace create POOL

# 可选：设置管理口令（不设置则 POST 不校验）
wrangler secret put ADMIN_TOKEN

# 发布，得到 https://seewo-auto-login-pool.<子域>.workers.dev
wrangler deploy
```

## 上传账号池

```bash
curl -X POST "https://seewo-auto-login-pool.<子域>.workers.dev/api/pool" \
  -H "X-Admin-Token: <TOKEN>" \
  -H "Content-Type: application/json" \
  -d @pool.json
```

`pool.json` 格式：

```json
{
  "version": 1,
  "updated_at": "2026-01-02T00:00:00Z",
  "accounts": [
    { "name": "高一(3)班", "username": "13800000000", "password": "..." }
  ]
}
```

客户端默认地址已写死为 `https://seewo.510902.xyz/api/pool`（自定义域名，设置页仍可修改）；自建别的部署时，在设置里填 `https://<你的 Worker 域名>/api/pool` 即可拉取。

## 改用 S3 / R2 存储

接口不变，只需替换 Worker 里的读写两行：

- **R2 binding**：`wrangler.toml` 加 `[[r2_buckets]] binding = "BUCKET"`，把 `env.POOL.get/put` 换成 `env.BUCKET.get/put`，对象 key 仍为 `pool.json`。
- **S3 兼容 API**（AWS S3、R2 S3 API、Backblaze 等）：在 Worker 里用 `aws4fetch` 签名，`S3_ACCESS_KEY` / `S3_SECRET_KEY` 用 `wrangler secret put` 注入，对 `https://<endpoint>/<bucket>/pool.json` 做 GET / PUT。

数据就是一个小 JSON，KV 免费额度（10 万读/天、1000 写/天）足够校内使用，默认推荐 KV。
