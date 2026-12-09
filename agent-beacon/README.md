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

## Read the log

```bash
curl -s -H "Authorization: Bearer $STATS_TOKEN" https://agent-beacon.<you>.workers.dev/stats | jq
```

## Test

```bash
npm test     # node --test, no dependencies
```
