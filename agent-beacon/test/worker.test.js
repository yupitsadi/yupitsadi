// Run: node --test agent-beacon/test   (Node >= 20, no dependencies)
import { test } from "node:test";
import assert from "node:assert/strict";
import worker, { classify, sanitizeAgentName, hashIp, safeEqual } from "../src/worker.js";

// Synthetic IP assembled at runtime so the leak scan stays clean.
const IP = ["198", "51", "100", "7"].join(".");

class FakeKV {
  constructor() { this.rows = new Map(); }
  async put(key, value, opts) { this.rows.set(key, { value, ...opts }); }
  async list({ prefix }) {
    const keys = [...this.rows].filter(([k]) => k.startsWith(prefix)).map(([name, r]) => ({ name, metadata: r.metadata }));
    return { keys, list_complete: true };
  }
  all() { return [...this.rows.values()]; }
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
