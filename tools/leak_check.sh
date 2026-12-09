#!/usr/bin/env bash
# Fail-closed leak scan. Exit 0 only when the token is non-empty AND nothing matches.
# Usage: GITHUB_TOKEN=... tools/leak_check.sh FILE...
set -u
[ -n "${GITHUB_TOKEN:-}" ] || { echo "leak_check: GITHUB_TOKEN empty, refusing to run"; exit 2; }
[ "$#" -gt 0 ] || { echo "leak_check: no files"; exit 2; }

IPV4='\b((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\b'
IPV6='\b([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b([0-9a-fA-F]{1,4}:){1,7}:([0-9a-fA-F]{1,4})?\b'

tok=$(grep -F -c -- "$GITHUB_TOKEN" "$@" | awk -F: '{s+=$NF} END{print s+0}')
# phone: drop URLs and long hex (camo paths), join digits split by space/dash/dot/parens,
# then count runs of 10-13 digits (any international mobile/landline format)
ph=$(cat -- "$@" \
  | sed -E 's#https?://[^ )"]*##g; s/[0-9a-fA-F]{20,}//g' \
  | sed -E ':a; s/([0-9])[ ().-]+([0-9])/\1\2/g; ta' \
  | grep -E -o '\+?[0-9]{10,13}' | wc -l)
ip=$(cat -- "$@" | grep -E -o -- "$IPV4|$IPV6" | grep -v -E '^::?$' | wc -l)

echo "files=$# token_matches=$tok phone_matches=$ph ip_matches=$ip"
[ "$tok" -eq 0 ] && [ "$ph" -eq 0 ] && [ "$ip" -eq 0 ]
