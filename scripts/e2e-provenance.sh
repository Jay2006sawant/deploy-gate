#!/usr/bin/env bash
# Second half of the end-to-end test. Runs after the workflow has attached GitHub
# build provenance to the signed demo image (but not to the "noprov" one).
# Checks that the gate requires that provenance to come from the right repository and ref.
set -uo pipefail
: "${GITHUB_REPOSITORY:?}"
ROOT=$(pwd); W=$ROOT/e2e-work
GATE=$W/deploy-gate
IMG=$(cat "$W/image.name"); SIGNED=$(cat "$W/signed.ref"); NOPROV=$(cat "$W/noprov.ref")
ISSUER=https://token.actions.githubusercontent.com
ME=$(printf '%s' "$GITHUB_REPOSITORY" | sed 's/[.]/\\\\./g')
FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS+1)); }
expect() { local name=$1 want=$2; shift 2; local out; out=$("$@" 2>&1); local got=$?
  echo "=== $name (want exit $want)"; echo "$out"; echo "exit=$got"
  if [ "$got" = "$want" ]; then pass "$name"; else fail "$name: wanted exit $want, got $got"; fi; }
policy() { # file repo refregexp
cat > "$1" <<JSON
{"rules":[{"match":"$IMG","identity_regexp":"^https://github.com/$ME/\\\\.github/workflows/e2e\\\\.yml@.*\$","issuer":"$ISSUER","provenance":{"source_repo":"$2","ref_regexp":"$3"}}]}
JSON
}
manifest() { printf 'kind: Pod\nspec:\n  containers:\n    - image: %s\n' "$1" > "$2"; }
mkdir -p "$W/p-good" "$W/p-noprov"
manifest "$SIGNED" "$W/p-good/pod.yaml"; manifest "$NOPROV" "$W/p-noprov/pod.yaml"
policy "$W/prov-good.json"      "https://github.com/$GITHUB_REPOSITORY" '^refs/heads/.*$'
policy "$W/prov-wrongrepo.json" "https://github.com/someone-else/other" '^refs/heads/.*$'
policy "$W/prov-tagsonly.json"  "https://github.com/$GITHUB_REPOSITORY" '^refs/tags/v.*$'
cat "$W/prov-good.json"

echo "##### provenance cases"
expect "signed image with provenance from the right repo and a branch passes" 0 "$GATE" check --policy "$W/prov-good.json" "$W/p-good"
expect "provenance from a different repository is refused"                    1 "$GATE" check --policy "$W/prov-wrongrepo.json" "$W/p-good"
expect "provenance built on a branch is refused when only tags are allowed"   1 "$GATE" check --policy "$W/prov-tagsonly.json" "$W/p-good"
expect "signed image with no provenance attestation is refused"               1 "$GATE" check --policy "$W/prov-good.json" "$W/p-noprov"

echo "##### summary"; echo "failures: $FAILS"; [ "$FAILS" = 0 ]
