// Run: node --test agent-beacon/test   (Node >= 20, no dependencies)
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import worker, { classify, sanitizeAgentName, hashIp, safeEqual, alertText, digestText } from "../src/worker.js";

// Synthetic IP assembled at runtime so the leak scan stays clean.
const IP = ["198", "51", "100", "7"].join(".");

class FakeKV {
  constructor() { this.rows = new Map(); }
  async put(key, value, opts) { this.rows.set(key, { value, ...opts }); }
  async get(key) { return this.rows.has(key) ? this.rows.get(key).value : null; }
  async list({ prefix }) {
    const keys = [...this.rows].filter(([k]) => k.startsWith(prefix)).map(([name, r]) => ({ name, metadata: r.metadata }));
    return { keys, list_complete: true };
  }
  all() { return [...this.rows].filter(([k]) => k.startsWith("v:")).map(([, r]) => r); }
}

const env = (over = {}) => ({ VISITS: new FakeKV(), IP_SALT: "salt-a", STATS_TOKEN: "stats-secret", ...over });
const req = (path, headers = {}, cf = { country: "IN", asn: 13335, asOrganization: "Example AS" }) => {
  const r = new Request(`https://beacon.example.workers.dev${path}`, {
    headers: { "User-Agent": "Mozilla/5.0 (compatible; ClaudeBot/1.0)", "CF-Connecting-IP": IP, ...headers },
  });
  Object.defineProperty(r, "cf", { value: cf });
  return r;
};

// ---- routes ----
test("route /pixel.svg: returns no-cache svg and logs one visit", async () => {
  const e = env();
  const res = await worker.fetch(req("/pixel.svg"), e);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Content-Type"), "image/svg+xml");
  assert.match(res.headers.get("Cache-Control"), /no-store/);
  const [row] = e.VISITS.all();
  assert.equal(row.metadata.route, "pixel");
  assert.equal(row.metadata.country, "IN");
  assert.equal(row.metadata.asn, 13335);
  assert.ok(row.expirationTtl > 0);
});

test("route /hello: stores sanitized agent name and ignores extra params", async () => {
  const e = env();
  const res = await worker.fetch(req("/hello?agent=Claude%20Code&email=a%40b.com&q=secret"), e);
  assert.equal(res.status, 200);
  const [row] = e.VISITS.all();
  assert.equal(row.metadata.agent, "Claude Code");
  const stored = JSON.stringify(row);
  assert.ok(!stored.includes("a@b.com") && !stored.includes("secret"), stored);
  assert.ok(!("email" in row.metadata) && !("q" in row.metadata));
});

test("route /stats: returns aggregates with a valid token", async () => {
  const e = env();
  await worker.fetch(req("/pixel.svg", { "User-Agent": "github-camo (abc123)" }), e);
  await worker.fetch(req("/hello?agent=GPT", { "User-Agent": "Mozilla/5.0; ChatGPT-User/1.0" }), e);
  const res = await worker.fetch(req("/stats", { Authorization: "Bearer stats-secret" }), e);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.total, 2);
  assert.equal(body.by_class.github_proxy, 1);
  assert.equal(body.by_class.ai_agent, 1);
  assert.equal(body.declared_agents.GPT, 1);
});

test("route other: 404 and non-GET 405, nothing logged", async () => {
  const e = env();
  assert.equal((await worker.fetch(req("/nope"), e)).status, 404);
  const post = new Request("https://x.dev/hello", { method: "POST" });
  assert.equal((await worker.fetch(post, e)).status, 405);
  assert.equal(e.VISITS.all().length, 0);
});

// ---- security ----
test("security: /stats without token -> 401", async () => {
  assert.equal((await worker.fetch(req("/stats"), env())).status, 401);
});

test("security: /stats with wrong token -> 401", async () => {
  const res = await worker.fetch(req("/stats", { Authorization: "Bearer stats-secreT" }), env());
  assert.equal(res.status, 401);
});

test("security: /stats with STATS_TOKEN unset fails closed -> 503", async () => {
  const res = await worker.fetch(req("/stats", { Authorization: "Bearer anything" }), env({ STATS_TOKEN: undefined }));
  assert.equal(res.status, 503);
});

test("security: missing IP_SALT logs nothing but still serves the pixel", async () => {
  const e = env({ IP_SALT: undefined });
  const res = await worker.fetch(req("/pixel.svg"), e);
  assert.equal(res.status, 200);
  assert.equal(e.VISITS.all().length, 0);
});

test("security: raw IP is never stored", async () => {
  const e = env();
  await worker.fetch(req("/pixel.svg"), e);
  await worker.fetch(req("/hello?agent=x"), e);
  for (const row of e.VISITS.all()) assert.ok(!JSON.stringify(row).includes(IP));
  assert.match(e.VISITS.all()[0].metadata.ip_hash, /^[0-9a-f]{16}$/);
});

test("security: ip hash uses salt, stable per salt, differs across salts", async () => {
  const a1 = await hashIp(IP, "salt-a");
  const a2 = await hashIp(IP, "salt-a");
  const b = await hashIp(IP, "salt-b");
  assert.equal(a1, a2);
  assert.notEqual(a1, b);
  assert.ok(!a1.includes(IP));
});

test("security: safeEqual matches only identical strings", async () => {
  assert.equal(await safeEqual("abc", "abc"), true);
  assert.equal(await safeEqual("abc", "abd"), false);
  assert.equal(await safeEqual("abc", "abcd"), false);
});

test("security: agent name rejects oversized, scripted and user-data-shaped input", () => {
  assert.equal(sanitizeAgentName("x".repeat(65)).rejected, "too_long");
  assert.equal(sanitizeAgentName("<script>alert(1)</script>").rejected, "markup");
  assert.equal(sanitizeAgentName("me@example.com").rejected, "user_data_shaped");
  assert.equal(sanitizeAgentName("https://evil.test").rejected, "user_data_shaped");
  assert.equal(sanitizeAgentName("call " + "98765" + " 43210").rejected, "user_data_shaped");
  assert.equal(sanitizeAgentName("ünïcode").rejected, "charset");
  assert.equal(sanitizeAgentName("Claude Code (Opus)").name, "Claude Code (Opus)");
  assert.equal(sanitizeAgentName("a".repeat(60)).name.length, 40);
  assert.equal(sanitizeAgentName(null).name, null);
});

test("security: rejected agent names are logged only as a reason code", async () => {
  const e = env();
  await worker.fetch(req("/hello?agent=" + encodeURIComponent("me@example.com")), e);
  const [row] = e.VISITS.all();
  assert.equal(row.metadata.agent, null);
  assert.equal(row.metadata.agent_rejected, "user_data_shaped");
  assert.ok(!JSON.stringify(row).includes("example.com"));
});

// ---- classification ----
test("classify: known AI agents", () => {
  assert.deepEqual(classify("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0"), { label: "OpenAI ChatGPT-User", cls: "ai_agent" });
  assert.equal(classify("Claude-User/1.0").cls, "ai_agent");
  assert.equal(classify("Perplexity-User/1.0").cls, "ai_agent");
});

test("classify: AI and search crawlers", () => {
  assert.equal(classify("Mozilla/5.0 (compatible; GPTBot/1.1)").cls, "ai_crawler");
  assert.equal(classify("Mozilla/5.0 (compatible; ClaudeBot/1.0)").cls, "ai_crawler");
  assert.equal(classify("CCBot/2.0").cls, "ai_crawler");
  assert.equal(classify("Mozilla/5.0 (compatible; Googlebot/2.1)").cls, "search_crawler");
});

test("classify: GitHub camo proxy", () => {
  assert.deepEqual(classify("github-camo (876de43e)"), { label: "GitHub camo proxy", cls: "github_proxy" });
});

test("classify: libraries, headless and unknown", () => {
  assert.equal(classify("python-requests/2.32").cls, "http_library");
  assert.equal(classify("curl/8.5.0").cls, "http_library");
  assert.equal(classify("Mozilla/5.0 HeadlessChrome/120").cls, "headless_browser");
  assert.deepEqual(classify("Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"), { label: "unknown", cls: "unclassified" });
  assert.deepEqual(classify(""), { label: "empty", cls: "unclassified" });
});


// ---- Telegram alerts ----
const TG = { TELEGRAM_BOT_TOKEN: "tg-bot-token", TELEGRAM_CHAT_ID: "4242" };
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

function stubTelegram(status = 200) {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), body: JSON.parse(init.body) });
    return new Response("{}", { status });
  };
  return calls;
}
function ctx() {
  const pending = [];
  return { waitUntil: (p) => pending.push(p), settle: () => Promise.all(pending), pending };
}
const CLAUDE_USER = { "User-Agent": "Mozilla/5.0 (compatible; Claude-User/1.0)" };

test("alert: /hello visit sends one Telegram message via waitUntil", async () => {
  const calls = stubTelegram();
  const c = ctx();
  const res = await worker.fetch(req("/hello?agent=Claude%20Code", CLAUDE_USER), env(TG), c);
  assert.equal(res.status, 200);
  assert.equal(c.pending.length, 1);
  assert.deepEqual(await c.settle(), ["sent"]);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://api.telegram.org/bottg-bot-token/sendMessage");
  assert.equal(calls[0].body.chat_id, "4242");
  assert.match(calls[0].body.text, /agent name: Claude Code/);
});

test("alert: AI crawler user-agent on the pixel sends a message", async () => {
  const calls = stubTelegram();
  const c = ctx();
  await worker.fetch(req("/pixel.svg", { "User-Agent": "Mozilla/5.0 (compatible; GPTBot/1.1)" }), env(TG), c);
  assert.deepEqual(await c.settle(), ["sent"]);
  assert.equal(calls.length, 1);
  assert.match(calls[0].body.text, /OpenAI GPTBot/);
});

test("alert: camo pixel view sends nothing", async () => {
  const calls = stubTelegram();
  const c = ctx();
  await worker.fetch(req("/pixel.svg", { "User-Agent": "github-camo (876de43e)" }), env(TG), c);
  assert.deepEqual(await c.settle(), ["skipped"]);
  assert.equal(calls.length, 0);
});

test("alert: same visitor and label within the hour is deduped", async () => {
  const calls = stubTelegram();
  const e = env(TG);
  const c = ctx();
  await worker.fetch(req("/hello?agent=A", CLAUDE_USER), e, c);
  await worker.fetch(req("/hello?agent=B", CLAUDE_USER), e, c);
  assert.deepEqual(await c.settle(), ["sent", "deduped"]);
  assert.equal(calls.length, 1);
  const dedupe = [...e.VISITS.rows].find(([k]) => k.startsWith("n:"));
  assert.equal(dedupe[1].expirationTtl, 3600);
  assert.equal(e.VISITS.all().length, 2, "both visits still logged");
});

test("alert: no Telegram secrets means no message, visit still logged", async () => {
  const calls = stubTelegram();
  const e = env();
  const c = ctx();
  await worker.fetch(req("/hello?agent=A", CLAUDE_USER), e, c);
  assert.deepEqual(await c.settle(), ["no_secrets"]);
  assert.equal(calls.length, 0);
  assert.equal(e.VISITS.all().length, 1);
});

test("alert: Telegram 500 leaves the visitor response unchanged", async () => {
  stubTelegram(500);
  const c = ctx();
  const res = await worker.fetch(req("/hello?agent=A", CLAUDE_USER), env(TG), c);
  assert.equal(res.status, 200);
  assert.match(await res.text(), /Thanks, your visit is noted/);
  assert.deepEqual(await c.settle(), ["telegram_error"]);
});

test("alert: network failure is swallowed and response unchanged", async () => {
  globalThis.fetch = async () => { throw new Error("network down"); };
  const c = ctx();
  const res = await worker.fetch(req("/pixel.svg", CLAUDE_USER), env(TG), c);
  assert.equal(res.status, 200);
  assert.deepEqual(await c.settle(), ["error"]);
});

test("alert: body has no IP, no ip_hash and no parse_mode", async () => {
  const calls = stubTelegram();
  const e = env(TG);
  const c = ctx();
  await worker.fetch(req("/hello?agent=A", CLAUDE_USER), e, c);
  await c.settle();
  const [{ body }] = calls;
  const hash = e.VISITS.all()[0].metadata.ip_hash;
  const raw = JSON.stringify(body);
  assert.ok(!raw.includes(IP), "raw IP");
  assert.ok(!raw.includes(hash), "ip hash");
  assert.ok(!("parse_mode" in body));
});

test("alert: text is plain and length-capped", () => {
  const t = alertText({ ts: "t", route: "pixel", cls: "ai_agent", label: "X", ua: "<b>" + "u".repeat(3000), country: null, as_org: null, asn: null, agent: null, agent_rejected: null });
  assert.ok(t.length <= 1000);
  assert.ok(t.includes("<b>"), "kept literally, not interpreted");
});


// ---- daily digest ----
const NOW = new Date("2026-12-10T03:30:00Z");
function seed(e) {
  const rows = [
    ["2026-12-10T01:00:00.000Z", "ai_agent", "Anthropic Claude-User", "hello"],
    ["2026-12-09T20:00:00.000Z", "ai_crawler", "OpenAI GPTBot", "pixel"],
    ["2026-12-09T12:00:00.000Z", "github_proxy", "GitHub camo proxy", "pixel"],
    ["2026-12-09T05:00:00.000Z", "github_proxy", "GitHub camo proxy", "pixel"],
    ["2026-12-08T12:00:00.000Z", "ai_crawler", "OpenAI GPTBot", "pixel"], // older than 24h
  ];
  for (const [ts, cls, label, route] of rows) {
    e.VISITS.rows.set(`v:${ts}:x${e.VISITS.rows.size}`, { value: "", metadata: { ts, cls, label, route, ip_hash: "abcdef0123456789", ua: "secret-ua" } });
  }
  e.VISITS.rows.set("n:abcdef0123456789:OpenAI GPTBot", { value: "1", expirationTtl: 3600 });
}

test("digest: counts last-24h visits by class, excluding older rows and n: keys", async () => {
  const calls = stubTelegram();
  const e = env(TG);
  seed(e);
  const c = ctx();
  await worker.scheduled({ scheduledTime: NOW.getTime() }, e, c);
  assert.deepEqual(await c.settle(), ["sent"]);
  assert.equal(calls.length, 1);
  const t = calls[0].body.text;
  assert.match(t, /total visits: 4 · hellos: 1/);
  assert.match(t, /github_proxy: 2/);
  assert.match(t, /ai_agent: 1/);
  assert.match(t, /ai_crawler: 1/);
  assert.match(t, /top AI: .*Anthropic Claude-User ×1/);
});

test("digest: no Telegram secrets means no message", async () => {
  const calls = stubTelegram();
  const e = env();
  seed(e);
  assert.equal(await worker.scheduled({ scheduledTime: NOW.getTime() }, e, ctx()), "no_secrets");
  assert.equal(calls.length, 0);
});

test("digest: Telegram 500 does not throw", async () => {
  stubTelegram(500);
  const e = env(TG);
  seed(e);
  assert.equal(await worker.scheduled({ scheduledTime: NOW.getTime() }, e, ctx()), "telegram_error");
});

test("digest: body has no IP, no ip_hash, no raw UA and no parse_mode", async () => {
  const calls = stubTelegram();
  const e = env(TG);
  seed(e);
  await worker.fetch(req("/hello?agent=A", CLAUDE_USER), e); // real row with a real hash
  await worker.scheduled({ scheduledTime: Date.now() }, e, ctx());
  const body = calls.at(-1).body;
  const raw = JSON.stringify(body);
  assert.ok(!raw.includes(IP) && !raw.includes("abcdef0123456789") && !raw.includes("secret-ua"));
  assert.ok(!("parse_mode" in body));
});

test("digest: empty day says so", () => {
  assert.match(digestText([], NOW), /total visits: 0[\s\S]*no AI agents or crawlers today/);
});
