// Cloudflare Worker: SeewoAutoLogin 云端账号池
// 路由:
//   GET  /api/pool   公开读取账号池
//   POST /api/pool   覆盖写入（配置了 ADMIN_TOKEN 时需 X-Admin-Token 请求头）
//   GET  /health     健康检查
// 存储: Workers KV，binding = POOL，key = "pool"

const POOL_KEY = "pool";
const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };

function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });
}

function sanitize(body) {
  if (!body || typeof body !== "object" || !Array.isArray(body.accounts)) {
    throw new Error("invalid pool: accounts must be an array");
  }
  const seen = new Set();
  const accounts = [];
  for (const item of body.accounts) {
    if (!item || typeof item.username !== "string" || !item.username.trim()) {
      throw new Error("invalid account: username");
    }
    if (typeof item.password !== "string" || !item.password) {
      throw new Error("invalid account: password");
    }
    const username = item.username.trim();
    if (seen.has(username)) continue;
    seen.add(username);
    accounts.push({
      name: typeof item.name === "string" ? item.name : "",
      remark: typeof item.remark === "string" ? item.remark : "",
      username,
      password: item.password,
    });
  }
  return { version: 1, updated_at: new Date().toISOString(), accounts };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/health") return new Response("ok");

    if (url.pathname === "/api/pool") {
      if (request.method === "GET") {
        const data = await env.POOL.get(POOL_KEY);
        return new Response(
          data ?? JSON.stringify({ version: 1, updated_at: null, accounts: [] }),
          { headers: JSON_HEADERS }
        );
      }
      if (request.method === "POST" || request.method === "PUT") {
        if (env.ADMIN_TOKEN && request.headers.get("x-admin-token") !== env.ADMIN_TOKEN) {
          return json({ error: "unauthorized" }, 401);
        }
        let body;
        try {
          body = await request.json();
        } catch {
          return json({ error: "invalid json" }, 400);
        }
        let pool;
        try {
          pool = sanitize(body);
        } catch (e) {
          return json({ error: String(e.message || e) }, 400);
        }
        await env.POOL.put(POOL_KEY, JSON.stringify(pool));
        return json({ ok: true, updated_at: pool.updated_at, count: pool.accounts.length });
      }
      return json({ error: "method not allowed" }, 405);
    }

    return new Response("not found", { status: 404 });
  },
};
