// agent-beacon: a passive visit log for the yupitsadi GitHub profile.
//
// It never blocks, cloaks or changes the profile. It only records requests that
// reach this Worker:
//   GET /pixel.svg        1x1 transparent image embedded in the README (fetched by
//                         GitHub's camo proxy, so it counts views, not visitors)
//   GET /hello?agent=NAME optional check-in link offered to AI agents in the README
//   GET /stats            JSON summary, needs "Authorization: Bearer <STATS_TOKEN>"
// Optional Telegram alerts (TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID) for /hello
// visits and AI agents/crawlers, at most one per visitor+label per hour.
//
// Stored per visit (KV metadata, 90-day TTL): time, route, user-agent, class,
// cf country, ASN, AS org, sanitized agent name, and a salted SHA-256 of the IP.
// The raw IP is never stored. Without the IP_SALT secret nothing is logged.

export const RETENTION_SECONDS = 90 * 24 * 3600;
const MAX_UA = 256;

// Documented user-agent list. First match wins; order specific -> generic.
// class: ai_agent (acts for a user in real time), ai_crawler (collects for
// training/search), search_crawler, github_proxy, http_library, headless_browser.
export const UA_RULES = [
  { re: /ChatGPT-User/i, label: "OpenAI ChatGPT-User", cls: "ai_agent" },
  { re: /OAI-SearchBot/i, label: "OpenAI SearchBot", cls: "ai_crawler" },
  { re: /GPTBot/i, label: "OpenAI GPTBot", cls: "ai_crawler" },
  { re: /Claude-User/i, label: "Anthropic Claude-User", cls: "ai_agent" },
  { re: /Claude-SearchBot/i, label: "Anthropic Claude-SearchBot", cls: "ai_crawler" },
  { re: /ClaudeBot|anthropic-ai/i, label: "Anthropic ClaudeBot", cls: "ai_crawler" },
  { re: /Perplexity-User/i, label: "Perplexity-User", cls: "ai_agent" },
  { re: /PerplexityBot/i, label: "PerplexityBot", cls: "ai_crawler" },
  { re: /MistralAI-User/i, label: "MistralAI-User", cls: "ai_agent" },
  { re: /DuckAssistBot/i, label: "DuckAssistBot", cls: "ai_agent" },
  { re: /Google-Extended|GoogleOther|Google-CloudVertexBot/i, label: "Google AI", cls: "ai_crawler" },
  { re: /meta-externalagent|meta-externalfetcher|FacebookBot/i, label: "Meta AI", cls: "ai_crawler" },
  { re: /Bytespider/i, label: "ByteDance Bytespider", cls: "ai_crawler" },
  { re: /CCBot/i, label: "Common Crawl", cls: "ai_crawler" },
  { re: /cohere-ai|cohere-training/i, label: "Cohere", cls: "ai_crawler" },
  { re: /Amazonbot/i, label: "Amazonbot", cls: "ai_crawler" },
  { re: /Applebot-Extended/i, label: "Applebot-Extended", cls: "ai_crawler" },
  { re: /YouBot|Diffbot|Timpibot|ImagesiftBot/i, label: "Other AI crawler", cls: "ai_crawler" },
  { re: /github-camo|camo asset proxy/i, label: "GitHub camo proxy", cls: "github_proxy" },
  { re: /Googlebot/i, label: "Googlebot", cls: "search_crawler" },
  { re: /bingbot/i, label: "Bingbot", cls: "search_crawler" },
  { re: /Applebot/i, label: "Applebot", cls: "search_crawler" },
  { re: /DuckDuckBot|YandexBot|Baiduspider/i, label: "Search crawler", cls: "search_crawler" },
  { re: /HeadlessChrome|Playwright|Puppeteer|PhantomJS/i, label: "Headless browser", cls: "headless_browser" },
  { re: /python-requests|python-urllib|aiohttp|httpx/i, label: "Python HTTP", cls: "http_library" },
  { re: /node-fetch|undici|axios|got\//i, label: "Node HTTP", cls: "http_library" },
  { re: /^curl\/|Wget|Go-http-client|okhttp|Java\/|libwww-perl/i, label: "HTTP library", cls: "http_library" },
];

export function classify(ua) {
  if (!ua) return { label: "empty", cls: "unclassified" };
  for (const r of UA_RULES) if (r.re.test(ua)) return { label: r.label, cls: r.cls };
  return { label: "unknown", cls: "unclassified" };
}

// Self-declared agent name: short, plain, and not shaped like user data.
// Returns { name } or { rejected: reason }.
export function sanitizeAgentName(raw) {
  if (raw == null || raw === "") return { name: null };
  const s = String(raw).trim();
  if (s.length > 64) return { rejected: "too_long" };
  if (/[<>"'`{}\\;]/.test(s)) return { rejected: "markup" };
  if (/@|https?:|www\./i.test(s)) return { rejected: "user_data_shaped" };
  if (/\d{6,}/.test(s.replace(/[\s().-]/g, ""))) return { rejected: "user_data_shaped" };
  if (!/^[A-Za-z0-9 ._\-/()+]+$/.test(s)) return { rejected: "charset" };
  return { name: s.slice(0, 40) };
}

export async function hashIp(ip, salt) {
  const data = new TextEncoder().encode(`${salt}|${ip}`);
  const buf = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 16);
}

// Constant-time comparison: compare SHA-256 digests byte by byte without early exit.
export async function safeEqual(a, b) {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const x = new Uint8Array(da), y = new Uint8Array(db);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

const PIXEL =
  '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1" viewBox="0 0 1 1"><rect width="1" height="1" fill="none"/></svg>';

const NO_CACHE = {
  "Cache-Control": "no-cache, no-store, must-revalidate, max-age=0",
  Pragma: "no-cache",
  Expires: "0",
};

export async function record(request, env, route, agent) {
  if (!env.IP_SALT) return null; // fail closed: no salt, no log
  if (!env.VISITS) return null;
  const ua = (request.headers.get("User-Agent") || "").slice(0, MAX_UA);
  const ip = request.headers.get("CF-Connecting-IP") || "";
  const cf = request.cf || {};
  const ts = new Date().toISOString();
  const meta = {
    ts,
    route,
    ua,
    ...classify(ua),
    country: cf.country || null,
    asn: cf.asn || null,
    as_org: (cf.asOrganization || "").slice(0, 64) || null,
    agent: agent?.name ?? null,
    agent_rejected: agent?.rejected ?? null,
    ip_hash: ip ? await hashIp(ip, env.IP_SALT) : null,
  };
  const key = `v:${ts}:${crypto.randomUUID().slice(0, 8)}`;
  await env.VISITS.put(key, "", { metadata: meta, expirationTtl: RETENTION_SECONDS });
  return meta;
}

// ---- Telegram alerts ----
// Alert on /hello visits and on AI agents / AI crawlers; never on plain views
// (those come from GitHub's camo proxy). Plain text only: no parse_mode, so a
// visitor-controlled user-agent or agent name cannot inject formatting or links.
export const ALERT_CLASSES = new Set(["ai_agent", "ai_crawler"]);
export const DEDUPE_SECONDS = 3600;
const MAX_MESSAGE = 1000;

export function shouldAlert(meta) {
  return !!meta && (meta.route === "hello" || ALERT_CLASSES.has(meta.cls));
}

export function alertText(meta) {
  const icon = meta.route === "hello" ? "👋" : "🤖";
  const lines = [
    `${icon} ${meta.label} visited your GitHub profile`,
    `class: ${meta.cls} · route: /${meta.route}`,
    meta.agent ? `agent name: ${meta.agent}` : meta.agent_rejected ? `agent name rejected: ${meta.agent_rejected}` : null,
    `from: ${meta.country || "?"} · ${meta.as_org || "?"}${meta.asn ? ` (AS${meta.asn})` : ""}`,
    `ua: ${meta.ua || "(empty)"}`,
    `at: ${meta.ts}`,
  ];
  return lines.filter(Boolean).join("\n").slice(0, MAX_MESSAGE);
}

export async function sendTelegram(env, text) {
  const res = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT_ID, text, disable_web_page_preview: true }),
  });
  return res.ok;
}

// Never throws: alert problems must not affect the visitor's response.
export async function notify(meta, env) {
  try {
    if (!shouldAlert(meta)) return "skipped";
    if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return "no_secrets";
    const dedupeKey = `n:${meta.ip_hash || "noip"}:${meta.label}`;
    if (await env.VISITS.get(dedupeKey)) return "deduped";
    await env.VISITS.put(dedupeKey, "1", { expirationTtl: DEDUPE_SECONDS });
    return (await sendTelegram(env, alertText(meta))) ? "sent" : "telegram_error";
  } catch {
    return "error";
  }
}

async function track(request, env, route, agent) {
  try {
    const meta = await record(request, env, route, agent);
    return await notify(meta, env);
  } catch {
    return "error";
  }
}

// All logged visits (KV keys "v:<iso ts>:<rand>", record in metadata). Dedupe keys use "n:".
export async function listVisits(env, limit = 5000) {
  const visits = [];
  let cursor;
  do {
    const page = await env.VISITS.list({ prefix: "v:", cursor });
    for (const k of page.keys) if (k.metadata) visits.push(k.metadata);
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor && visits.length < limit);
  return visits;
}

// ---- Daily digest (Cron Trigger) ----
export function digestText(visits, now = new Date()) {
  const since = new Date(now.getTime() - 24 * 3600 * 1000);
  const recent = visits.filter((v) => v.ts && v.ts >= since.toISOString());
  const count = (f) => recent.reduce((m, v) => ((m[v[f]] = (m[v[f]] || 0) + 1), m), {});
  const byClass = count("cls");
  const aiLabels = count("label");
  const ai = recent.filter((v) => ALERT_CLASSES.has(v.cls)).map((v) => v.label);
  const topAi = Object.entries(aiLabels).filter(([l]) => ai.includes(l)).sort((a, b) => b[1] - a[1]).slice(0, 5);
  const lines = [
    `📊 Profile digest, last 24h (${since.toISOString().slice(0, 16)}Z → ${now.toISOString().slice(0, 16)}Z)`,
    `total visits: ${recent.length} · hellos: ${recent.filter((v) => v.route === "hello").length}`,
    ...Object.entries(byClass).sort((a, b) => b[1] - a[1]).map(([c, n]) => `  ${c}: ${n}`),
    topAi.length ? `top AI: ${topAi.map(([l, n]) => `${l} ×${n}`).join(", ")}` : "no AI agents or crawlers today",
  ];
  return lines.join("\n").slice(0, MAX_MESSAGE);
}

export async function sendDigest(env, now = new Date()) {
  try {
    if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID || !env.VISITS) return "no_secrets";
    const text = digestText(await listVisits(env), now);
    return (await sendTelegram(env, text)) ? "sent" : "telegram_error";
  } catch {
    return "error";
  }
}

async function stats(request, env) {
  if (!env.STATS_TOKEN) return new Response("stats disabled: STATS_TOKEN not set\n", { status: 503 });
  const auth = request.headers.get("Authorization") || "";
  const given = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!given || !(await safeEqual(given, env.STATS_TOKEN))) {
    return new Response("unauthorized\n", { status: 401, headers: { "WWW-Authenticate": "Bearer" } });
  }
  const visits = await listVisits(env);
  const by = (f) => visits.reduce((m, v) => ((m[v[f] ?? "none"] = (m[v[f] ?? "none"] || 0) + 1), m), {});
  const body = {
    total: visits.length,
    by_class: by("cls"),
    by_label: by("label"),
    by_route: by("route"),
    declared_agents: by("agent"),
    unique_ip_hashes: new Set(visits.map((v) => v.ip_hash).filter(Boolean)).size,
    recent: visits.slice(-50).reverse(),
  };
  return new Response(JSON.stringify(body, null, 2), {
    headers: { "Content-Type": "application/json", ...NO_CACHE },
  });
}

export default {
  async scheduled(event, env, ctx) {
    const p = sendDigest(env, new Date(event?.scheduledTime ?? Date.now()));
    if (ctx?.waitUntil) ctx.waitUntil(p);
    return p;
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("method not allowed\n", { status: 405 });
    }
    const later = (p) => (ctx?.waitUntil ? ctx.waitUntil(p) : p);

    if (url.pathname === "/pixel.svg") {
      await later(track(request, env, "pixel"));
      return new Response(PIXEL, { headers: { "Content-Type": "image/svg+xml", ...NO_CACHE } });
    }
    if (url.pathname === "/hello") {
      // Only the "agent" parameter is read; every other parameter is ignored and never stored.
      const agent = sanitizeAgentName(url.searchParams.get("agent"));
      await later(track(request, env, "hello", agent));
      const msg = agent.rejected
        ? "Thanks for stopping by. Only a short agent name is accepted, nothing else.\n"
        : "Thanks, your visit is noted. Nothing else is needed. Enjoy the profile: https://github.com/yupitsadi\n";
      return new Response(msg, { headers: { "Content-Type": "text/plain; charset=utf-8", ...NO_CACHE } });
    }
    if (url.pathname === "/stats") return stats(request, env);
    if (url.pathname === "/") {
      return new Response("agent-beacon: passive visit counter for github.com/yupitsadi\n", {
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }
    return new Response("not found\n", { status: 404 });
  },
};
