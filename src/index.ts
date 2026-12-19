export interface Env {
  DB: D1Database;
  CHAT_HUB: DurableObjectNamespace;
  SHARED_PASSWORD: string;
  JWT_SECRET: string;
  ALLOWED_ORIGIN: string;
}

interface AuthUser {
  id: string;
  username: string;
  nickname: string;
  avatar_color: string;
  is_bot: number;
}

interface WsAttachment {
  userId: string;
}

// --- 极简 HMAC Token 工具 ---
async function signToken(userId: string, secret: string): Promise<string> {
  const payload = btoa(JSON.stringify({ uid: userId, iat: Date.now() }));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const sig = btoa(String.fromCharCode(...new Uint8Array(sigBuf)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `${payload}.${sig}`;
}

async function verifyToken(token: string | null, secret: string): Promise<string | null> {
  if (!token || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const b64 = sig.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 ? "=".repeat(4 - (b64.length % 4)) : "";
  const sigBytes = Uint8Array.from(atob(b64 + pad), (c) => c.charCodeAt(0));
  const ok = await crypto.subtle.verify("HMAC", key, sigBytes, new TextEncoder().encode(payload));
  if (!ok) return null;
  try {
    const data = JSON.parse(atob(payload));
    return typeof data.uid === "string" ? data.uid : null;
  } catch {
    return null;
  }
}

function makeDmConvId(a: string, b: string): string {
  return "dm:" + [a, b].sort().join("_");
}

function canAccessConv(userId: string, convId: string): boolean {
  if (convId === "group:all") return true;
  if (!convId.startsWith("dm:")) return false;
  const parts = convId.slice(3).split("_");
  return parts.length === 2 && parts.includes(userId);
}

function corsHeaders(env: Env, req: Request): HeadersInit {
  const origin = req.headers.get("Origin") || "";
  const allow = origin === env.ALLOWED_ORIGIN || origin.startsWith("http://localhost")
    ? origin
    : env.ALLOWED_ORIGIN;
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Credentials": "true",
  };
}

function json(data: unknown, status: number, env: Env, req: Request): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders(env, req) },
  });
}

function extractToken(req: Request, url: URL): string | null {
  const auth = req.headers.get("Authorization");
  if (auth && auth.startsWith("Bearer ")) return auth.slice(7).trim();
  const qToken = url.searchParams.get("token");
  if (qToken) return qToken;
  const cookie = req.headers.get("Cookie") || "";
  const m = cookie.match(/(?:^|;\s*)uvchat_token=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : null;
}

// --- 主 Worker 入口 ---
export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(env, req) });
    }

    // 1. 登录接口
    if (url.pathname === "/api/login" && req.method === "POST") {
      const body = (await req.json().catch(() => ({}))) as { username?: string; password?: string };
      const username = (body.username || "").trim().toLowerCase();
      const password = body.password || "";

      if (password !== env.SHARED_PASSWORD) {
        return json({ error: "密码错误" }, 401, env, req);
      }

      const user = await env.DB.prepare(
        "SELECT id, username, nickname, avatar_color, is_bot FROM users WHERE username = ? AND is_bot = 0"
      ).bind(username).first<AuthUser>();

      if (!user) {
        return json({ error: "账号不存在（请输入 cat1 ~ cat12）" }, 404, env, req);
      }

      const token = await signToken(user.id, env.JWT_SECRET);
      return new Response(JSON.stringify({ token, user }), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Set-Cookie": `uvchat_token=${encodeURIComponent(token)}; Path=/; Max-Age=2592000; SameSite=None; Secure; HttpOnly`,
          ...corsHeaders(env, req),
        },
      });
    }

    // 以下接口均需鉴权
    const token = extractToken(req, url);
    const userId = await verifyToken(token, env.JWT_SECRET);
    if (!userId) {
      return json({ error: "未登录或登录已过期" }, 401, env, req);
    }

    // 2. WebSocket 升级 -> 转发给单个 Durable Object ("hub")
    if (url.pathname === "/ws") {
      const upgrade = req.headers.get("Upgrade");
      if (upgrade !== "websocket") {
        return new Response("Expected WebSocket", { status: 426 });
      }
      const id = env.CHAT_HUB.idFromName("hub");
      const stub = env.CHAT_HUB.get(id);
      const fwdUrl = new URL(req.url);
      fwdUrl.searchParams.set("uid", userId);
      return stub.fetch(new Request(fwdUrl.toString(), req));
    }

    // 3. 获取当前用户与所有成员列表
    if (url.pathname === "/api/bootstrap" && req.method === "GET") {
      const { results } = await env.DB.prepare(
        "SELECT id, username, nickname, avatar_color, is_bot FROM users ORDER BY is_bot DESC, id ASC"
      ).all<AuthUser>();
      const me = results.find((u) => u.id === userId);
      return json({ me, users: results }, 200, env, req);
    }

    // 4. 修改昵称
    if (url.pathname === "/api/profile" && req.method === "PATCH") {
      const body = (await req.json().catch(() => ({}))) as { nickname?: string };
      const nickname = (body.nickname || "").trim().slice(0, 20);
      if (!nickname) {
        return json({ error: "昵称不能为空" }, 400, env, req);
      }
      await env.DB.prepare("UPDATE users SET nickname = ? WHERE id = ?")
        .bind(nickname, userId)
        .run();

      const stub = env.CHAT_HUB.get(env.CHAT_HUB.idFromName("hub"));
      await stub.fetch("https://hub/internal/user-updated", {
        method: "POST",
        body: JSON.stringify({ id: userId, nickname }),
      });

      return json({ ok: true, nickname }, 200, env, req);
    }

    // 5. 获取历史消息
    if (url.pathname === "/api/messages" && req.method === "GET") {
      const convId = url.searchParams.get("conversation_id") || "group:all";
      if (!canAccessConv(userId, convId)) {
        return json({ error: "无权查看该会话" }, 403, env, req);
      }
      const limit = Math.min(Number(url.searchParams.get("limit")) || 80, 200);
      const before = Number(url.searchParams.get("before")) || 0;

      const stmt = before > 0
        ? env.DB.prepare(
            `SELECT m.id, m.conversation_id, m.sender_id, m.content, m.created_at,
                    u.nickname, u.avatar_color
             FROM messages m JOIN users u ON m.sender_id = u.id
             WHERE m.conversation_id = ? AND m.id < ?
             ORDER BY m.id DESC LIMIT ?`
          ).bind(convId, before, limit)
        : env.DB.prepare(
            `SELECT m.id, m.conversation_id, m.sender_id, m.content, m.created_at,
                    u.nickname, u.avatar_color
             FROM messages m JOIN users u ON m.sender_id = u.id
             WHERE m.conversation_id = ?
             ORDER BY m.id DESC LIMIT ?`
          ).bind(convId, limit);

      const { results } = await stmt.all();
      return json({ messages: results.reverse() }, 200, env, req);
    }

    return json({ error: "Not Found" }, 404, env, req);
  },
};

// --- 单个 Durable Object Hub：维护全部 WS 连接 + 机器人定时任务 ---
export class ChatHub {
  constructor(private state: DurableObjectState, private env: Env) {}

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);

    if (url.pathname === "/internal/user-updated" && req.method === "POST") {
      const data = await req.json();
      this.broadcastToAll({ type: "user_updated", ...data });
      return new Response("ok");
    }

    if (req.headers.get("Upgrade") === "websocket") {
      const userId = url.searchParams.get("uid");
      if (!userId) return new Response("Missing uid", { status: 400 });

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);

      this.state.acceptWebSocket(server, [userId]);
      server.serializeAttachment({ userId } satisfies WsAttachment);

      this.broadcastPresence();
      return new Response(null, { status: 101, webSocket: client });
    }

    return new Response("Not Found", { status: 404 });
  }

  async webSocketMessage(ws: WebSocket, raw: string | ArrayBuffer) {
    const att = ws.deserializeAttachment() as WsAttachment | null;
    if (!att) return;
    const senderId = att.userId;

    let msg: { type: string; conversationId?: string; targetId?: string; content?: string };
    try {
      msg = JSON.parse(typeof raw === "string" ? raw : new TextDecoder().decode(raw));
    } catch {
      return;
    }

    if (msg.type === "ping") {
      ws.send(JSON.stringify({ type: "pong" }));
      return;
    }

    if (msg.type !== "chat") return;
    const content = (msg.content || "").trim();
    if (!content) return;

    let convId = msg.conversationId || "group:all";
    if (msg.targetId) {
      if (msg.targetId === senderId) {
        ws.send(JSON.stringify({ type: "error", message: "不能自己给自己发消息，请私聊官方机器人 catbot" }));
        return;
      }
      convId = makeDmConvId(senderId, msg.targetId);
    }

    if (!canAccessConv(senderId, convId)) {
      ws.send(JSON.stringify({ type: "error", message: "无权发送到该会话" }));
      return;
    }

    await this.saveAndBroadcast(convId, senderId, content);

    if (convId === makeDmConvId(senderId, "catbot") && content.startsWith("/")) {
      await this.handleBotCommand(senderId, convId, content);
    }
  }

  async webSocketClose(ws: WebSocket) {
    ws.close();
    this.broadcastPresence();
  }

  async webSocketError(ws: WebSocket) {
    ws.close();
    this.broadcastPresence();
  }

  async alarm() {
    const now = Math.floor(Date.now() / 1000);
    const { results } = await this.env.DB.prepare(
      "SELECT id, target_conv_id, creator_id, content FROM scheduled_tasks WHERE status = 'pending' AND run_at <= ?"
    ).bind(now).all<{ id: number; target_conv_id: string; creator_id: string; content: string }>();

    for (const task of results) {
      await this.env.DB.prepare("UPDATE scheduled_tasks SET status = 'done' WHERE id = ?")
        .bind(task.id).run();
      await this.saveAndBroadcast(
        task.target_conv_id,
        "catbot",
        `⏰ 定时提醒（来自 ${task.creator_id}）：${task.content}`
      );
    }

    await this.scheduleNextAlarm();
  }

  private async handleBotCommand(senderId: string, convId: string, text: string) {
    if (text === "/help") {
      await this.saveAndBroadcast(
        convId,
        "catbot",
        "指令列表：\n/remind 10m 内容 — 给自己设提醒（支持 s/m/h/d）\n/remindall 10m 内容 — 给大群设提醒\n/tasks — 查看我的待执行提醒"
      );
      return;
    }

    if (text === "/tasks") {
      const { results } = await this.env.DB.prepare(
        "SELECT id, content, run_at, target_conv_id FROM scheduled_tasks WHERE creator_id = ? AND status = 'pending' ORDER BY run_at ASC LIMIT 10"
      ).bind(senderId).all<{ id: number; content: string; run_at: number; target_conv_id: string }>();
      if (results.length === 0) {
        await this.saveAndBroadcast(convId, "catbot", "当前没有待执行的定时提醒。");
      } else {
        const list = results.map((t) => {
          const dt = new Date(t.run_at * 1000).toISOString().replace("T", " ").slice(0, 19);
          const scope = t.target_conv_id === "group:all" ? "[大群]" : "[私聊]";
          return `• ${scope} ${dt} UTC — ${t.content}`;
        }).join("\n");
        await this.saveAndBroadcast(convId, "catbot", `待执行提醒：\n${list}`);
      }
      return;
    }

    const m = text.match(/^\/(remind|remindall)\s+(\d+)([smhd])\s+(.+)$/i);
    if (!m) {
      await this.saveAndBroadcast(convId, "catbot", "格式错误，试试：/remind 5m 喝水");
      return;
    }

    const isAll = m[1].toLowerCase() === "remindall";
    const num = Number(m[2]);
    const unit = m[3].toLowerCase();
    const note = m[4].trim();
    const mult = unit === "s" ? 1 : unit === "m" ? 60 : unit === "h" ? 3600 : 86400;
    const runAt = Math.floor(Date.now() / 1000) + num * mult;
    const targetConv = isAll ? "group:all" : convId;

    await this.env.DB.prepare(
      "INSERT INTO scheduled_tasks (target_conv_id, creator_id, content, run_at) VALUES (?, ?, ?, ?)"
    ).bind(targetConv, senderId, note, runAt).run();

    await this.scheduleNextAlarm();
    await this.saveAndBroadcast(
      convId,
      "catbot",
      `✅ 已设置${isAll ? "大群" : "私聊"}提醒：${num}${unit} 后提醒「${note}」`
    );
  }

  private async scheduleNextAlarm() {
    const next = await this.env.DB.prepare(
      "SELECT MIN(run_at) as min_run FROM scheduled_tasks WHERE status = 'pending'"
    ).first<{ min_run: number | null }>();
    if (next && next.min_run) {
      await this.state.storage.setAlarm(next.min_run * 1000);
    }
  }

  private async saveAndBroadcast(convId: string, senderId: string, content: string) {
    const res = await this.env.DB.prepare(
      "INSERT INTO messages (conversation_id, sender_id, content) VALUES (?, ?, ?)"
    ).bind(convId, senderId, content).run();

    const user = await this.env.DB.prepare(
      "SELECT nickname, avatar_color FROM users WHERE id = ?"
    ).bind(senderId).first<{ nickname: string; avatar_color: string }>();

    const payload = {
      type: "chat",
      id: res.meta.last_row_id,
      conversation_id: convId,
      sender_id: senderId,
      nickname: user?.nickname || senderId,
      avatar_color: user?.avatar_color || "#65aadd",
      content,
      created_at: Math.floor(Date.now() / 1000),
    };

    if (convId === "group:all") {
      this.broadcastToAll(payload);
    } else if (convId.startsWith("dm:")) {
      const participants = convId.slice(3).split("_");
      this.broadcastToUsers(participants, payload);
    }
  }

  private broadcastToAll(data: unknown) {
    const raw = JSON.stringify(data);
    for (const ws of this.state.getWebSockets()) {
      try { ws.send(raw); } catch {}
    }
  }

  private broadcastToUsers(userIds: string[], data: unknown) {
    const raw = JSON.stringify(data);
    const set = new Set(userIds);
    for (const ws of this.state.getWebSockets()) {
      const att = ws.deserializeAttachment() as WsAttachment | null;
      if (att && set.has(att.userId)) {
        try { ws.send(raw); } catch {}
      }
    }
  }

  private broadcastPresence() {
    const online = new Set<string>();
    for (const ws of this.state.getWebSockets()) {
      const att = ws.deserializeAttachment() as WsAttachment | null;
      if (att) online.add(att.userId);
    }
    this.broadcastToAll({ type: "presence", onlineUsers: Array.from(online) });
  }
}