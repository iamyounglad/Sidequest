const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: JSON_HEADERS
  });
}

function cors(request, response, env) {
  const origin = request.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map(v => v.trim()).filter(Boolean);
  const headers = new Headers(response.headers);

  if (origin && allowed.includes(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Vary", "Origin");
    headers.set("Access-Control-Allow-Methods", "GET, OPTIONS");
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();

    if (method === "OPTIONS") {
      return cors(request, new Response(null, { status: 204 }), env);
    }

    if (method === "GET" && url.pathname === "/api/health") {
      return cors(request, json({
        ok: true,
        service: "sidequest-api",
        databaseConfigured: Boolean(env.DB)
      }), env);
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
