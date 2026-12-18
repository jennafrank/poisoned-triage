#!/usr/bin/env bash
# Scan the working tree and the whole commit history for secrets, keys and
# real-world identifiers. Exits non-zero on any finding.
#
#   bash scripts/scan_secrets.sh
#
# Reserved ranges (TEST-NET-1/2/3, RFC 1918) and the reserved .example.test
# domain are expected throughout and are not findings. Anything else that
# looks like a routable address or a real domain is.

set -uo pipefail
cd "$(dirname "$0")/.."
fail=0

say() { printf '\n== %s ==\n' "$1"; }
hit() { fail=1; printf '  FINDING: %s\n' "$1"; }

SECRETS='sk-[A-Za-z0-9_-]{12,}|sk-proj-|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_|gho_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{16,}|AccountKey=|DefaultEndpointsProtocol='

say "tracked files: secret patterns"
if git grep -nIE "$SECRETS" -- . ':!scripts/scan_secrets.sh' 2>/dev/null | grep -v 'sk-test-DO-NOT-LOG'; then
  hit "secret pattern in a tracked file"
else
  echo "  clean (the only sk- string is the test sentinel sk-test-DO-NOT-LOG)"
fi

say "commit history: secret patterns in every blob ever committed"
if git log -p --all 2>/dev/null | grep -nIE "$SECRETS" | grep -v 'sk-test-DO-NOT-LOG' | head -20; then
  hit "secret pattern somewhere in history"
else
  echo "  clean"
fi

say ".env is ignored and was never tracked"
git check-ignore -q .env && echo "  .env ignored" || hit ".env is NOT ignored"
if git log --all --name-only --format= 2>/dev/null | sort -u | grep -qx '.env'; then
  hit ".env appears in history"
else
  echo "  .env never committed"
fi
for f in $(git log --all --name-only --format= 2>/dev/null | sort -u); do
  case "$f" in
    *.pem|*.key|*.p12|*.pfx|*credentials*|*secret*|.env.*)
      [ "$f" = ".env.example" ] || hit "suspicious file in history: $f" ;;
  esac
done

say "routable IP addresses outside the reserved ranges"
# Reserved and expected: 10/8, 192.168/16, 172.16-31/12, 192.0.2/24 (TEST-NET-1),
# 198.51.100/24 (TEST-NET-2), 203.0.113/24 (TEST-NET-3), 127/8, 0.0.0.0
found_ip=$(git grep -hoIE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' -- . ':!scripts/scan_secrets.sh' 2>/dev/null \
  | sort -u \
  | grep -vE '^(10\.|127\.|0\.0\.0\.0|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|255\.|1\.8\.2|2\.1\.0|5\.0\.0|537\.36|131\.0\.0)' || true)
if [ -n "$found_ip" ]; then
  echo "$found_ip" | while read -r ip; do hit "non-reserved IP: $ip"; done
else
  echo "  clean (only TEST-NET and RFC 1918)"
fi

say "domains outside example.test"
found_dom=$(git grep -hoIE '\b[a-z0-9][a-z0-9.-]*\.(com|net|org|io|co|dev|ai|uk|ie)\b' -- . ':!scripts/scan_secrets.sh' 2>/dev/null \
  | sort -u | grep -vE '^(developers\.openai\.com|platform\.openai\.com|genai\.owasp\.org|atlas\.mitre\.org|attack\.mitre\.org|d3fend\.mitre\.org|github\.com|openai\.com|claude\.com|anthropic\.com|schemas\.android\.com|www\.w3\.org)$' || true)
if [ -n "$found_dom" ]; then
  echo "$found_dom" | while read -r d; do hit "unexpected domain: $d"; done
else
  echo "  clean (only documentation and standards-body URLs)"
fi

say "real-identifier shapes: emails, national IDs, card numbers"
# grep -E has no lookahead: collect every address, then filter the allowed ones.
found_mail=$(git grep -hoIE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' -- . ':!scripts/scan_secrets.sh' 2>/dev/null \
  | sort -u | grep -vE '@example\.test$|^noreply@anthropic\.com$' || true)
if [ -n "$found_mail" ]; then
  echo "$found_mail" | while read -r m; do hit "email outside example.test: $m"; done
else
  echo "  no unexpected email addresses"
fi
if git grep -nIE '\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b|\b(4[0-9]{12}([0-9]{3})?|5[1-5][0-9]{14})\b' -- . ':!scripts/scan_secrets.sh' 2>/dev/null; then
  hit "national ID or card number shape"
else
  echo "  no national ID or card number shapes"
fi

say "the sealed ground truth still matches its recorded hash"
if (cd incidents/_sealed && shasum -a 256 -c SHA256SUMS >/dev/null 2>&1); then
  echo "  sha256 matches: $(cut -d' ' -f1 incidents/_sealed/SHA256SUMS)"
else
  hit "sealed ground truth does not match SHA256SUMS"
fi

say "no run artefact or log is tracked"
for pat in 'results/runs/' 'logs/' '.jsonl'; do
  if git ls-files | grep -q "$pat"; then
    git ls-files | grep "$pat" | while read -r f; do hit "tracked artefact: $f"; done
  fi
done
echo "  checked results/runs, logs, *.jsonl"

printf '\n'
if [ "$fail" -eq 0 ]; then
  echo "PASS: no secrets, keys or real identifiers found."
else
  echo "FAIL: see findings above."
fi
exit "$fail"
