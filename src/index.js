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
      return json({
        authenticated: true,
        user: { id, display_name: displayName, email, role: "member" }
      }, 201, { "Set-Cookie": sessionCookie(token) });
    } catch (error) {
      const message = String(error?.message || "");
      if (message.includes("UNIQUE constraint failed")) {
        await recordAuthFailure(env, key, now);
        return json({ error: "An account with this email already exists." }, 409);
      }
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

      try {
        const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM quests").first();
        if (!count?.total) {
          const seedId = "sidequest-official";
          await env.DB.prepare(
            "INSERT OR IGNORE INTO profiles (id, display_name, role) VALUES (?, 'SIDEQUEST', 'admin')"
          ).bind(seedId).run();
          const starterQuests = [
            ["sq-sunrise", "Sunrise side quest", "Catch the sunrise. Take one photo that makes the morning feel cinematic.", "irl", 100, "link"],
            ["sq-creator", "Hype up a local creator", "Discover a small creator and leave a thoughtful comment that shows real support.", "social", 80, "link"],
            ["sq-creative", "One-minute creative", "Create something in 60 seconds: a sketch, beat, photo edit, poem or mini video.", "creative", 120, "link"],
            ["sq-community", "Good energy only", "Do one genuinely helpful thing for someone in your community. Share what you learned.", "community", 150, "text"],
            ["sq-city", "Explore your own city", "Visit a place in your area you have never explored and capture one detail you love.", "irl", 130, "link"],
            ["sq-obsession", "Your current obsession", "Share a recommendation that deserves more attention: a song, app, book or hidden gem.", "social", 90, "text"]
          ];
          for (const q of starterQuests) {
            await env.DB.prepare(
              "INSERT OR IGNORE INTO quests (id, title, description, category, xp_reward, proof_type, status, created_by) VALUES (?, ?, ?, ?, ?, ?, 'published', ?)"
            ).bind(...q, seedId).run();
          }
        }
      } catch {
        return cors(request, json({ error: "Could not initialise the quest board." }, 500), env);
      }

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

    if (url.pathname === "/api/me/quests" && method === "GET") {
      try {
        const user = await currentUser(request, env);
        if (!user) return cors(request, json({ error: "Sign in to view your quests." }, 401), env);
        const result = await env.DB.prepare(`
          SELECT q.id, q.title, q.description, q.category, q.xp_reward,
                 qp.joined_at, s.id AS submission_id, s.status AS submission_status,
                 s.proof_url, s.proof_text, s.submitted_at
          FROM quest_participants qp
          JOIN quests q ON q.id = qp.quest_id
          LEFT JOIN submissions s ON s.quest_id = q.id AND s.user_id = qp.user_id
          WHERE qp.user_id = ?
          ORDER BY qp.joined_at DESC
        `).bind(user.id).all();
        return cors(request, json({ quests: result.results || [] }), env);
      } catch {
        return cors(request, json({ error: "Could not load your quest log." }, 500), env);
      }
    }

    if (url.pathname === "/api/leaderboard" && method === "GET") {
      try {
        const result = await env.DB.prepare(`
          SELECT p.id, p.display_name, COALESCE(SUM(x.amount), 0) AS total_xp,
                 COUNT(DISTINCT x.submission_id) AS quests_completed
          FROM profiles p
          LEFT JOIN xp_ledger x ON x.user_id = p.id
          GROUP BY p.id, p.display_name
          HAVING total_xp > 0
          ORDER BY total_xp DESC, p.display_name ASC
          LIMIT 100
        `).all();
        return cors(request, json({ leaderboard: result.results || [] }), env);
      } catch {
        return cors(request, json({ error: "Could not load the leaderboard." }, 500), env);
      }
    }

    if (url.pathname === "/api/admin/submissions" && method === "GET") {
      const user = await currentUser(request, env).catch(() => null);
      if (!user) return cors(request, json({ error: "Sign in to continue." }, 401), env);
      if (user.role !== "admin" && user.role !== "moderator") return cors(request, json({ error: "Staff access required." }, 403), env);
      try {
        const result = await env.DB.prepare(`
          SELECT s.id, s.proof_url, s.proof_text, s.submitted_at,
                 q.id AS quest_id, q.title AS quest_title, q.xp_reward,
                 p.display_name AS participant_name, p.email AS participant_email
          FROM submissions s
          JOIN quests q ON q.id = s.quest_id
          JOIN profiles p ON p.id = s.user_id
          WHERE s.status = 'pending'
          ORDER BY s.submitted_at ASC
        `).all();
        return cors(request, json({ submissions: result.results || [] }), env);
      } catch {
        return cors(request, json({ error: "Could not load pending submissions." }, 500), env);
      }
    }

    const reviewMatch = url.pathname.match(/^\\/api\\/admin\\/submissions\\/([a-zA-Z0-9-]{1,80})\\/review$/);
    if (reviewMatch && method === "POST") {
      if (!trustedMutationOrigin(request, env)) return cors(request, json({ error: "Untrusted request origin." }, 403), env);
      const user = await currentUser(request, env).catch(() => null);
      if (!user) return cors(request, json({ error: "Sign in to continue." }, 401), env);
      if (user.role !== "admin" && user.role !== "moderator") return cors(request, json({ error: "Staff access required." }, 403), env);
      const body = await readJson(request);
      const decision = body?.decision;
      const note = typeof body?.note === "string" ? body.note.trim().slice(0, 500) : "";
      if (!["approved", "rejected"].includes(decision)) return cors(request, json({ error: "Choose approve or reject." }, 400), env);
      try {
        const result = await env.DB.prepare(`
          UPDATE submissions
          SET status = ?, reviewed_by = ?, review_note = ?, reviewed_at = datetime('now')
          WHERE id = ? AND status = 'pending'
        `).bind(decision, user.id, note || null, reviewMatch[1]).run();
        if (!result.meta?.changes) return cors(request, json({ error: "This submission has already been reviewed or does not exist." }, 409), env);
        if (decision === "approved") {
          await env.DB.prepare(`
            INSERT INTO xp_ledger (id, user_id, submission_id, amount, reason)
            SELECT lower(hex(randomblob(16))), s.user_id, s.id, q.xp_reward, 'Approved quest submission'
            FROM submissions s JOIN quests q ON q.id = s.quest_id
            WHERE s.id = ? AND s.status = 'approved'
            ON CONFLICT(submission_id) DO NOTHING
          `).bind(reviewMatch[1]).run();
        }
        return cors(request, json({ reviewed: true, decision }), env);
      } catch {
        return cors(request, json({ error: "Could not review this submission." }, 500), env);
      }
    }

    const joinMatch = url.pathname.match(/^\/api\/quests\/([a-zA-Z0-9_-]{1,80})\/join$/);
    if (joinMatch && method === "POST") {
      if (!trustedMutationOrigin(request, env)) return cors(request, json({ error: "Untrusted request origin." }, 403), env);
      const user = await currentUser(request, env).catch(() => null);
      if (!user) return cors(request, json({ error: "Sign in before joining a quest." }, 401), env);
      try {
        const quest = await env.DB.prepare(
          "SELECT id, status FROM quests WHERE id = ? LIMIT 1"
        ).bind(joinMatch[1]).first();
        if (!quest || quest.status !== "published") return cors(request, json({ error: "This quest is not available." }, 404), env);
        await env.DB.prepare(
          "INSERT INTO quest_participants (quest_id, user_id) VALUES (?, ?)"
        ).bind(quest.id, user.id).run();
        return cors(request, json({ joined: true, questId: quest.id }, 201), env);
      } catch (error) {
        if (String(error?.message || "").includes("UNIQUE constraint failed")) {
          return cors(request, json({ error: "You have already joined this quest." }, 409), env);
        }
        return cors(request, json({ error: "Could not join this quest." }, 500), env);
      }
    }

    const submitMatch = url.pathname.match(/^\/api\/quests\/([a-zA-Z0-9_-]{1,80})\/submissions$/);
    if (submitMatch && method === "POST") {
      if (!trustedMutationOrigin(request, env)) return cors(request, json({ error: "Untrusted request origin." }, 403), env);
      const user = await currentUser(request, env).catch(() => null);
      if (!user) return cors(request, json({ error: "Sign in before submitting proof." }, 401), env);
      const body = await readJson(request);
      const proofUrl = typeof body?.proofUrl === "string" ? body.proofUrl.trim() : "";
      const proofText = typeof body?.proofText === "string" ? body.proofText.trim() : "";
      if (proofUrl && (proofUrl.length > 2048 || !/^https:\/\//i.test(proofUrl))) {
        return cors(request, json({ error: "Proof link must be a valid HTTPS URL." }, 400), env);
      }
      if (!proofUrl && (!proofText || proofText.length > 2000)) {
        return cors(request, json({ error: "Provide a proof link or a short written explanation." }, 400), env);
      }
      try {
        const quest = await env.DB.prepare(
          "SELECT id, status, proof_type FROM quests WHERE id = ? LIMIT 1"
        ).bind(submitMatch[1]).first();
        if (!quest || quest.status !== "published") return cors(request, json({ error: "This quest is not available." }, 404), env);
        const participant = await env.DB.prepare(
          "SELECT quest_id FROM quest_participants WHERE quest_id = ? AND user_id = ? LIMIT 1"
        ).bind(quest.id, user.id).first();
        if (!participant) return cors(request, json({ error: "Join this quest before submitting proof." }, 403), env);
        const pending = await env.DB.prepare(
          "SELECT id FROM submissions WHERE quest_id = ? AND user_id = ? AND status = 'pending' LIMIT 1"
        ).bind(quest.id, user.id).first();
        if (pending) return cors(request, json({ error: "You already have a submission awaiting review." }, 409), env);
        const id = crypto.randomUUID();
        await env.DB.prepare(
          "INSERT INTO submissions (id, quest_id, user_id, proof_url, proof_text) VALUES (?, ?, ?, ?, ?)"
        ).bind(id, quest.id, user.id, proofUrl || null, proofText || null).run();
        return cors(request, json({ submitted: true, submissionId: id, status: "pending" }, 201), env);
      } catch {
        return cors(request, json({ error: "Could not submit your proof." }, 500), env);
      }
    }

    if (url.pathname === "/api/quests" && method === "POST") {
      if (!trustedMutationOrigin(request, env)) return cors(request, json({ error: "Untrusted request origin." }, 403), env);
      const user = await currentUser(request, env).catch(() => null);
      if (!user) return cors(request, json({ error: "Sign in to create a quest." }, 401), env);
      if (user.role !== "admin" && user.role !== "moderator") return cors(request, json({ error: "Only quest moderators can publish quests." }, 403), env);
      const body = await readJson(request);
      const title = typeof body?.title === "string" ? body.title.trim() : "";
      const description = typeof body?.description === "string" ? body.description.trim() : "";
      const category = typeof body?.category === "string" ? body.category.toLowerCase() : "";
      const xpReward = Number(body?.xpReward);
      const proofType = typeof body?.proofType === "string" ? body.proofType : "link";
      if (title.length < 4 || title.length > 70 || description.length < 10 || description.length > 500) {
        return cors(request, json({ error: "Enter a title (4–70 characters) and description (10–500 characters)." }, 400), env);
      }
      if (!["irl", "social", "creative", "community", "online"].includes(category) ||
          !Number.isInteger(xpReward) || xpReward < 1 || xpReward > 10000 ||
          !["link", "text", "image"].includes(proofType)) {
        return cors(request, json({ error: "Check the quest category, XP reward and proof type." }, 400), env);
      }
      try {
        const id = crypto.randomUUID();
        await env.DB.prepare(
          "INSERT INTO quests (id, title, description, category, xp_reward, proof_type, status, created_by) VALUES (?, ?, ?, ?, ?, ?, 'published', ?)"
        ).bind(id, title, description, category, xpReward, proofType, user.id).run();
        return cors(request, json({ quest: { id, title, description, category, xp_reward: xpReward, proof_type: proofType, status: "published" } }, 201), env);
      } catch {
        return cors(request, json({ error: "Could not publish this quest." }, 500), env);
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
