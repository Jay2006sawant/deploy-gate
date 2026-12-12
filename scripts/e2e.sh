#!/usr/bin/env bash
# End-to-end test on a GitHub Actions runner.
# Builds two images (one signed keyless, one not), then checks that deploy-gate
# passes the good manifest and refuses each bad one, and that on a kind cluster
# only the manifest the gate passed is ever applied.
# Needs: docker logged in to ghcr.io, cosign, kind, kubectl, go, id-token permission.
set -uo pipefail
: "${GITHUB_REPOSITORY:?}" "${GITHUB_TOKEN:?}" "${GITHUB_ACTOR:?}"
OWNER=$(echo "${GITHUB_REPOSITORY%%/*}" | tr 'A-Z' 'a-z')
IMG=ghcr.io/$OWNER/deploy-gate-demo
ROOT=$(pwd)
W=$ROOT/e2e-work; rm -rf "$W"; mkdir -p "$W"
FAILS=0

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS+1)); }
expect() { # name expected_exit cmd...
  local name=$1 want=$2; shift 2
  local out; out=$("$@" 2>&1); local got=$?
  echo "=== $name (want exit $want)"; echo "$out"; echo "exit=$got"
  if [ "$got" = "$want" ]; then pass "$name"; else fail "$name: wanted exit $want, got $got"; fi
}
digest_of() { docker inspect --format '{{index .RepoDigests 0}}' "$1" | sed 's/.*@//'; }

echo "##### tools"
go version; cosign version 2>&1 | grep -iE "GitVersion" ; kind version; kubectl version --client 2>&1 | head -1

echo "##### 0. unit tests and build"
go test ./... || fail "unit tests"
go build -o "$W/deploy-gate" . || { echo "build failed"; exit 1; }
GATE=$W/deploy-gate

echo "##### 1. build and push two demo images"
docker build -q --build-arg VARIANT=signed   --build-arg SOURCE="https://github.com/$GITHUB_REPOSITORY" -t "$IMG:signed"   testdata/demo >/dev/null && docker push -q "$IMG:signed"   >/dev/null
docker build -q --build-arg VARIANT=unsigned --build-arg SOURCE="https://github.com/$GITHUB_REPOSITORY" -t "$IMG:unsigned" testdata/demo >/dev/null && docker push -q "$IMG:unsigned" >/dev/null
docker build -q --build-arg VARIANT=noprov --build-arg SOURCE="https://github.com/$GITHUB_REPOSITORY" -t "$IMG:noprov" testdata/demo >/dev/null && docker push -q "$IMG:noprov" >/dev/null
SIGNED=$IMG@$(digest_of "$IMG:signed"); UNSIGNED=$IMG@$(digest_of "$IMG:unsigned"); NOPROV=$IMG@$(digest_of "$IMG:noprov")
echo "$IMG" > "$W/image.name"; digest_of "$IMG:signed" > "$W/signed.digest"; echo "$SIGNED" > "$W/signed.ref"; echo "$NOPROV" > "$W/noprov.ref"
echo "$UNSIGNED" > "$W/unsigned.ref"
echo "signed image:   $SIGNED"; echo "unsigned image: $UNSIGNED"
[ "$SIGNED" != "$UNSIGNED" ] || { echo "the two images have the same digest"; exit 1; }

echo "##### 2. sign two of them, keyless"
cosign sign --yes "$SIGNED" 2>&1 | tail -3
cosign sign --yes "$NOPROV" 2>&1 | tail -3

echo "##### 3. policies and manifests"
ISSUER=https://token.actions.githubusercontent.com
ME=$(printf '%s' "$GITHUB_REPOSITORY" | sed 's/[.]/\\\\./g')
cat > "$W/policy-good.json" <<JSON
{"rules":[{"match":"$IMG","identity_regexp":"^https://github.com/$ME/\\\\.github/workflows/e2e\\\\.yml@.*\$","issuer":"$ISSUER"}]}
JSON
cat > "$W/policy-wrong-identity.json" <<JSON
{"rules":[{"match":"$IMG","identity_regexp":"^https://github.com/someone-else/other/.*\$","issuer":"$ISSUER"}]}
JSON
manifest() { # image outfile
cat > "$2" <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: demo, namespace: gate-demo}
spec:
  replicas: 1
  selector: {matchLabels: {app: demo}}
  template:
    metadata: {labels: {app: demo}}
    spec:
      imagePullSecrets: [{name: ghcr}]
      containers:
        - name: demo
          image: $1
          ports: [{containerPort: 8080}]
          readinessProbe: {httpGet: {path: /healthz, port: 8080}}
YAML
}
mkdir -p "$W/good" "$W/tag" "$W/unsigned" "$W/unmanaged" "$W/empty"
printf 'apiVersion: v1\nkind: Namespace\nmetadata: {name: gate-demo}\n' > "$W/empty/ns.yaml"
manifest "$SIGNED"                         "$W/good/deploy.yaml"
manifest "$IMG:signed"                     "$W/tag/deploy.yaml"
manifest "$UNSIGNED"                       "$W/unsigned/deploy.yaml"
manifest "quay.io/other/app@sha256:$(printf 'c%.0s' $(seq 64))" "$W/unmanaged/deploy.yaml"
cat "$W/policy-good.json"

echo "##### 4. the gate, case by case"
expect "signed + pinned + right identity passes"      0 "$GATE" check --policy "$W/policy-good.json" "$W/good"
expect "tag-only reference is refused"                1 "$GATE" check --policy "$W/policy-good.json" "$W/tag"
expect "pinned but unsigned image is refused"         1 "$GATE" check --policy "$W/policy-good.json" "$W/unsigned"
expect "signed image, wrong identity in policy"       1 "$GATE" check --policy "$W/policy-wrong-identity.json" "$W/good"
expect "image with no policy rule is refused"         1 "$GATE" check --policy "$W/policy-good.json" "$W/unmanaged"
expect "input with no images is not a pass"           2 "$GATE" check --policy "$W/policy-good.json" "$W/empty"
echo "--- json report for the signed image"; "$GATE" check --policy "$W/policy-good.json" --format json "$W/good" | head -30

echo "##### 5. kind: apply only what the gate passes"
kind create cluster --name gate >/dev/null 2>&1 || { fail "kind create"; exit 1; }
kubectl create namespace gate-demo
kubectl -n gate-demo create secret docker-registry ghcr --docker-server=ghcr.io --docker-username="$GITHUB_ACTOR" --docker-password="$GITHUB_TOKEN" >/dev/null
for c in tag unsigned unmanaged; do
  if "$GATE" check --policy "$W/policy-good.json" "$W/$c" >/dev/null 2>&1; then kubectl apply -f "$W/$c"; fi
done
N=$(kubectl -n gate-demo get deploy --no-headers 2>/dev/null | wc -l)
echo "deployments after the three refused manifests: $N"
[ "$N" = 0 ] && pass "nothing from a refused manifest reached the cluster" || fail "a refused manifest was applied"
if "$GATE" check --policy "$W/policy-good.json" "$W/good" >/dev/null 2>&1; then kubectl apply -f "$W/good"; fi
if kubectl -n gate-demo rollout status deploy/demo --timeout=120s; then pass "the passed manifest rolled out"; else fail "the passed manifest did not roll out"; kubectl -n gate-demo describe pods | tail -25; fi
kubectl -n gate-demo get pods -o wide

echo "##### summary"
echo "failures: $FAILS"
[ "$FAILS" = 0 ]
