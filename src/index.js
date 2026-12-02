const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store"
};

const PASSWORD_ITERATIONS = 210000;
const SESSION_SECONDS = 60 * 60 * 24 * 30;
const encoder = new TextEncoder();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...JSON_HEADERS, ...extraHeaders }
  });
}

function cors(request, response, env) {
  const origin = request.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map(v => v.trim()).filter(Boolean);
  const sameOrigin = origin && origin === new URL(request.url).origin;
  const headers = new Headers(response.headers);

  if (origin && (sameOrigin || allowed.includes(origin))) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Credentials", "true");
    headers.set("Vary", "Origin");
    headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function validId(value) {
  return typeof value === "string" && /^[a-zA-Z0-9_-]{1,80}$/.test(value);
}

function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function base64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

async function derivePassword(password, salt, iterations = PASSWORD_ITERATIONS) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    key,
    256
  );
  return new Uint8Array(bits);
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await derivePassword(password, salt);
  return `pbkdf2$${PASSWORD_ITERATIONS}$${bytesToBase64(salt)}$${bytesToBase64(hash)}`;
}

async function verifyPassword(password, stored) {
  const parts = String(stored || "").split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 500000) return false;

  try {
    const expected = base64ToBytes(parts[3]);
    const actual = await derivePassword(password, base64ToBytes(parts[2]), iterations);
    if (actual.length !== expected.length) return false;
    let difference = 0;
    for (let i = 0; i < actual.length; i++) difference |= actual[i] ^ expected[i];
    return difference === 0;
  } catch {
    return false;
  }
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const item = cookie.split(";").map(part => part.trim()).find(part => part.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : null;
}

function sessionCookie(token) {
  return `sq_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_SECONDS}`;
}

function clearSessionCookie() {
  return "sq_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";
}

async function readJson(request) {
  const length = Number(request.headers.get("Content-Length") || 0);
  if (length > 10000) return null;
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function trustedMutationOrigin(request, env) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map(v => v.trim()).filter(Boolean);
  return origin === new URL(request.url).origin || allowed.includes(origin);
}

async function createSession(env, userId) {
  const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
  const token = base64Url(tokenBytes);
  const tokenHash = await sha256Hex(token);
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, user_id, expires_at, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?)"
  ).bind(tokenHash, userId, now + SESSION_SECONDS, now, now).run();
  return token;
}

async function currentUser(request, env) {
  const token = getCookie(request, "sq_session");
  if (!token || !env.DB) return null;

  const tokenHash = await sha256Hex(token);
  const now = Math.floor(Date.now() / 1000);
  const result = await env.DB.prepare(
    "SELECT p.id, p.display_name, p.email, p.role FROM sessions s JOIN profiles p ON p.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? LIMIT 1"
  ).bind(tokenHash, now).first();

  return result || null;
}

async function rateLimitKey(purpose, identity, ip) {
  return sha256Hex(`${purpose}:${identity}:${ip || "unknown"}`);
}

async function rateLimited(env, key, now) {
  const row = await env.DB.prepare(
    "SELECT window_started_at, attempts, blocked_until FROM auth_rate_limits WHERE key_hash = ?"
  ).bind(key).first();

  if (!row || now - row.window_started_at >= 900) return false;
  return Boolean(row.blocked_until && row.blocked_until > now) || row.attempts >= 8;
}

async function recordAuthFailure(env, key, now) {
  await env.DB.prepare(`
    INSERT INTO auth_rate_limits (key_hash, window_started_at, attempts, blocked_until)
    VALUES (?, ?, 1, NULL)
    ON CONFLICT(key_hash) DO UPDATE SET
      attempts = CASE WHEN auth_rate_limits.window_started_at <= ? THEN 1 ELSE auth_rate_limits.attempts + 1 END,
      window_started_at = CASE WHEN auth_rate_limits.window_started_at <= ? THEN ? ELSE auth_rate_limits.window_started_at END,
      blocked_until = CASE
        WHEN auth_rate_limits.window_started_at <= ? THEN NULL
        WHEN auth_rate_limits.attempts + 1 >= 8 THEN ?
        ELSE auth_rate_limits.blocked_until
      END
  `).bind(key, now, now - 900, now - 900, now, now - 900, now + 900).run();
}

async function authRoute(request, env, url) {
  const method = request.method.toUpperCase();
  const path = url.pathname;
  const now = Math.floor(Date.now() / 1000);

  if (method === "GET" && path === "/api/auth/me") {
    try {
      const user = await currentUser(request, env);
      return json({ authenticated: Boolean(user), user });
    } catch {
      return json({ error: "Authentication storage is not ready. Apply migration 0002_auth.sql." }, 503);
    }
  }

  if (method === "POST" && path === "/api/auth/register") {
    if (!trustedMutationOrigin(request, env)) return json({ error: "Untrusted request origin." }, 403);
    const body = await readJson(request);
    const displayName = typeof body?.displayName === "string" ? body.displayName.trim() : "";
    const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body?.password === "string" ? body.password : "";

    if (displayName.length < 2 || displayName.length > 40) return json({ error: "Display name must be 2–40 characters." }, 400);
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: "Enter a valid email address." }, 400);
    if (password.length < 12 || password.length > 128) return json({ error: "Password must be 12–128 characters." }, 400);

    try {
      const ip = request.headers.get("CF-Connecting-IP") || "unknown";
      const key = await rateLimitKey("register", "ip", ip);
      if (await rateLimited(env, key, now)) return json({ error: "Too many attempts. Try again in 15 minutes." }, 429);

      const id = crypto.randomUUID();
      const passwordHash = await hashPassword(password);
      await env.DB.prepare(
        "INSERT INTO profiles (id, display_name, role, email, password_hash) VALUES (?, ?, 'member', ?, ?)"
      ).bind(id, displayName, email, passwordHash).run();

      const token = await createSession(env, id);
      await recordAuthFailure(env, key, now);
      return json({
        authenticated: true,
        user: { id, display_name: displayName, email, role: "member" }
      }, 201, { "Set-Cookie": sessionCookie(token) });
    } catch (error) {
      const message = String(error?.message || "");
      if (message.includes("UNIQUE constraint failed")) return json({ error: "An account with this email already exists." }, 409);
      if (message.includes("no such column") || message.includes("no such table")) {
        return json({ error: "Authentication database migration is missing. Apply migrations/0002_auth.sql first." }, 503);
      }
      return json({ error: "Could not create your account. Please try again." }, 500);
    }
  }

  if (method === "POST" && path === "/api/auth/login") {
    if (!trustedMutationOrigin(request, env)) return json({ error: "Untrusted request origin." }, 403);
    const body = await readJson(request);
    const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body?.password === "string" ? body.password : "";
    if (email.length > 254 || !email || password.length > 128) return json({ error: "Invalid email or password." }, 400);

    try {
      const ip = request.headers.get("CF-Connecting-IP") || "unknown";
      const key = await rateLimitKey("login", email, ip);
      if (await rateLimited(env, key, now)) return json({ error: "Too many attempts. Try again in 15 minutes." }, 429);

      const profile = await env.DB.prepare(
        "SELECT id, display_name, email, role, password_hash FROM profiles WHERE email = ? COLLATE NOCASE LIMIT 1"
      ).bind(email).first();

      const valid = profile && profile.password_hash
        ? await verifyPassword(password, profile.password_hash)
        : false;

      if (!valid) {
        await recordAuthFailure(env, key, now);
        return json({ error: "Invalid email or password." }, 401);
      }

      await env.DB.prepare("DELETE FROM auth_rate_limits WHERE key_hash = ?").bind(key).run();
      const token = await createSession(env, profile.id);
      return json({
        authenticated: true,
        user: { id: profile.id, display_name: profile.display_name, email: profile.email, role: profile.role }
      }, 200, { "Set-Cookie": sessionCookie(token) });
    } catch (error) {
      const message = String(error?.message || "");
      if (message.includes("no such column") || message.includes("no such table")) {
        return json({ error: "Authentication database migration is missing. Apply migrations/0002_auth.sql first." }, 503);
      }
      return json({ error: "Could not sign in. Please try again." }, 500);
    }
  }

  if (method === "POST" && path === "/api/auth/logout") {
    if (!trustedMutationOrigin(request, env)) return json({ error: "Untrusted request origin." }, 403);
    const token = getCookie(request, "sq_session");
    if (token) {
      try {
        const tokenHash = await sha256Hex(token);
        await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
      } catch {
        return json({ error: "Could not end this session. Please try again." }, 503);
      }
    }
    return json({ authenticated: false }, 200, { "Set-Cookie": clearSessionCookie() });
  }

  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();

    if (method === "OPTIONS") {
      return cors(request, new Response(null, { status: 204 }), env);
    }

    if (method === "GET" && url.pathname === "/api/health") {
      let authSchemaReady = false;
      if (env.DB) {
        try {
          await env.DB.prepare("SELECT email, password_hash FROM profiles LIMIT 0").all();
          await env.DB.prepare("SELECT token_hash FROM sessions LIMIT 0").all();
          await env.DB.prepare("SELECT key_hash FROM auth_rate_limits LIMIT 0").all();
          authSchemaReady = true;
        } catch {
          authSchemaReady = false;
        }
      }
      return cors(request, json({
        ok: true,
        service: "sidequest-api",
        databaseConfigured: Boolean(env.DB),
        authSchemaReady
      }), env);
    }

    if (url.pathname.startsWith("/api/auth/")) {
      const response = await authRoute(request, env, url);
      return cors(request, response || json({ error: "Not found." }, 404), env);
    }

    if (method === "GET" && url.pathname === "/api/quests") {
      if (!env.DB) return cors(request, json({ error: "Database is not configured." }, 503), env);

      const category = url.searchParams.get("category");
      const limit = Math.min(Math.max(Number(url.searchParams.get("limit") || 30), 1), 50);

      if (category && !["irl", "social", "creative", "community", "online"].includes(category)) {
        return cors(request, json({ error: "Invalid category." }, 400), env);
      }

      try {
        const query = category
          ? env.DB.prepare(
              "SELECT id, title, description, category, xp_reward, proof_type, created_at FROM quests WHERE status = 'published' AND category = ? ORDER BY created_at DESC LIMIT ?"
            ).bind(category, limit)
          : env.DB.prepare(
              "SELECT id, title, description, category, xp_reward, proof_type, created_at FROM quests WHERE status = 'published' ORDER BY created_at DESC LIMIT ?"
            ).bind(limit);

        const result = await query.all();
        return cors(request, json({ quests: result.results || [] }), env);
      } catch {
        return cors(request, json({ error: "Could not load quests." }, 500), env);
      }
    }

    if (url.pathname.startsWith("/api/")) {
      return cors(request, json({
        error: "This endpoint is not available until authentication and authorization are configured."
      }, 501), env);
    }

    if (env.ASSETS) return env.ASSETS.fetch(request);
    return cors(request, json({ error: "Not found." }, 404), env);
  }
};
