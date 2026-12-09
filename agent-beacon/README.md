# agent-beacon

Passive visit log for the github.com/yupitsadi profile. It never blocks or changes what
agents or people can read on the profile; it only records requests that reach it.

| Route | Who calls it | What is stored |
|---|---|---|
| `GET /pixel.svg` | GitHub's camo proxy, when the profile is viewed | time, UA class (`github_proxy`), country/ASN of camo |
| `GET /hello?agent=NAME` | an AI agent that chooses to follow the README note | time, UA + class, country, ASN, sanitized agent name, salted IP hash |
| `GET /stats` | you, with `Authorization: Bearer <STATS_TOKEN>` | nothing; returns JSON totals and the last 50 visits |

Raw IPs are never stored; KV rows expire after 90 days. Without `IP_SALT` nothing is logged.

## Deploy (one time)

```bash
cd agent-beacon
npx wrangler login
npx wrangler kv namespace create VISITS     # paste the id into wrangler.toml
npx wrangler secret put IP_SALT             # any long random string
npx wrangler secret put STATS_TOKEN         # your /stats password
npx wrangler deploy                         # prints https://agent-beacon.<you>.workers.dev
```

Then replace `BEACON_URL` in the profile README with that URL.

## Telegram alerts (optional)

Your phone gets a message when:

- anyone opens the `/hello` link, or
- a visitor is classed as `ai_agent` (ChatGPT-User, Claude-User, Perplexity-User…) or `ai_crawler` (GPTBot, ClaudeBot, CCBot…).

Plain page views (GitHub's camo proxy fetching the pixel) never alert. Each alert is plain
text: who (label, class), route, declared agent name, country, network (AS org / ASN),
user-agent and time. It never contains the IP or its hash. The same visitor + label alerts
at most once per hour (KV key `n:<ip_hash>:<label>`, TTL 3600 s).

Every day at **03:30 UTC (09:00 IST)**, cron `30 3 * * *` in `wrangler.toml`, you also get a digest: visits in the last 24 hours,
hellos, counts per class and the top AI visitors.

Setup:

1. In Telegram, open **@BotFather**, send `/newbot`, pick a name. It replies with a token
   like `123456789:ABC...` (keep it private).
2. Open a chat with your new bot and send it any message (e.g. `hi`).
3. Find your chat id:
   ```bash
   curl -s "https://api.telegram.org/bot<YOUR_BOT_TOKEN>/getUpdates" | jq '.result[0].message.chat.id'
   ```
4. Store both as secrets and redeploy:
   ```bash
   npx wrangler secret put TELEGRAM_BOT_TOKEN   # paste the BotFather token
   npx wrangler secret put TELEGRAM_CHAT_ID     # paste the number from step 3
   npx wrangler deploy
   ```
5. Test it: open `https://agent-beacon.<you>.workers.dev/hello?agent=test` in a browser.
   You should get a 👋 message within seconds.

If either secret is missing, or Telegram is down, visits are still logged and visitors see
no difference; you just don't get the message.

## Read the log

```bash
curl -s -H "Authorization: Bearer $STATS_TOKEN" https://agent-beacon.<you>.workers.dev/stats | jq
```

## Test

```bash
npm test     # node --test, no dependencies
```
