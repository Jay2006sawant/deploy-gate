#!/usr/bin/env bash
# Admission webhook test on the kind cluster that scripts/e2e.sh leaves running.
# Builds the webhook image, installs it with TLS, then checks what the API server
# admits and refuses in a namespace labelled deploy-gate=enforce.
set -uo pipefail
: "${GITHUB_ACTOR:?}"
W=$(pwd)/e2e-work
for f in policy-good.json signed.ref unsigned.ref image.name; do [ -s "$W/$f" ] || { echo "missing $W/$f"; exit 1; }; done
SIGNED=$(cat "$W/signed.ref"); UNSIGNED=$(cat "$W/unsigned.ref"); IMG=$(cat "$W/image.name")
FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS+1)); }

echo "##### 1. build the webhook image and load it into kind"
B=$W/image-ctx; mkdir -p "$B"
CGO_ENABLED=0 go build -o "$B/deploy-gate" . || { echo "build failed"; exit 1; }
cp "$(command -v cosign)" "$B/cosign"
docker build -q -f deploy/Dockerfile -t deploy-gate:e2e "$B" >/dev/null || { echo "image build failed"; exit 1; }
kind load docker-image deploy-gate:e2e --name gate >/dev/null 2>&1 || { echo "kind load failed"; exit 1; }
grep -q '"auth"' "$HOME/.docker/config.json" || { echo "docker config has no inline auth"; exit 1; }

echo "##### 2. TLS, policy and registry credentials"
T=$W/tls; mkdir -p "$T"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=deploy-gate-ca" -keyout "$T/ca.key" -out "$T/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=deploy-gate.deploy-gate.svc" -keyout "$T/tls.key" -out "$T/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:deploy-gate.deploy-gate.svc,DNS:deploy-gate.deploy-gate.svc.cluster.local\n' > "$T/san.cnf"
openssl x509 -req -in "$T/tls.csr" -CA "$T/ca.crt" -CAkey "$T/ca.key" -CAcreateserial -days 1 -extfile "$T/san.cnf" -out "$T/tls.crt" 2>/dev/null
kubectl create namespace deploy-gate
kubectl -n deploy-gate create secret tls deploy-gate-tls --cert="$T/tls.crt" --key="$T/tls.key"
kubectl -n deploy-gate create configmap deploy-gate-policy --from-file=policy.json="$W/policy-good.json"
kubectl -n deploy-gate create secret generic registry-config --from-file=config.json="$HOME/.docker/config.json"

echo "##### 3. install the webhook"
sed -e "s|IMAGE|deploy-gate:e2e|" -e "s|CA_BUNDLE|$(base64 -w0 "$T/ca.crt")|" deploy/webhook.yaml | kubectl apply -f - || exit 1
if kubectl -n deploy-gate rollout status deploy/deploy-gate --timeout=120s; then pass "webhook is running"; else fail "webhook did not start"; kubectl -n deploy-gate describe pods | tail -30; kubectl -n deploy-gate logs deploy/deploy-gate | tail -30; exit 1; fi

echo "##### 4. an enforced namespace and one that is not"
kubectl create namespace enforced
kubectl label namespace enforced deploy-gate=enforce
kubectl -n enforced create secret docker-registry ghcr --docker-server=ghcr.io --docker-username="$GITHUB_ACTOR" --docker-password="$GITHUB_TOKEN" >/dev/null
podyaml() { # name image
cat <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $1}
spec:
  imagePullSecrets: [{name: ghcr}]
  containers:
    - name: c
      image: $2
      readinessProbe: {httpGet: {path: /healthz, port: 8080}}
YAML
}
depyaml() { # name image
cat <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: $1}
spec:
  replicas: 1
  selector: {matchLabels: {app: $1}}
  template:
    metadata: {labels: {app: $1}}
    spec:
      imagePullSecrets: [{name: ghcr}]
      containers:
        - name: c
          image: $2
          readinessProbe: {httpGet: {path: /healthz, port: 8080}}
YAML
}
# admit NAME NAMESPACE WANT(0|1) GREP YAML
try() {
  local name=$1 ns=$2 want=$3 pat=$4 yaml=$5 out got
  out=$(printf '%s\n' "$yaml" | kubectl -n "$ns" apply -f - 2>&1); got=$?
  echo "=== $name"; echo "$out"
  if [ "$want" = 0 ] && [ "$got" = 0 ]; then pass "$name"
  elif [ "$want" = 1 ] && [ "$got" != 0 ] && echo "$out" | grep -q -- "$pat"; then pass "$name"
  else fail "$name (exit $got, wanted $want, looking for '$pat')"; fi
}

# The Service can take a few seconds to route after the pod reports Ready, and the
# webhook fails closed in that time. Wait until the API server can reach it.
echo "waiting for the API server to reach the webhook"
for i in $(seq 1 30); do
  out=$(printf '%s\n' "$(podyaml probe "quay.io/probe/x@sha256:$(printf 'd%.0s' $(seq 64))")" | kubectl -n enforced apply --dry-run=server -f - 2>&1)
  echo "$out" | grep -q "denied the request" && { echo "reachable after $i tries"; break; }
  sleep 2
done

echo "##### 5. cases"
try "signed pinned pod is admitted"          enforced 0 ""                          "$(podyaml good "$SIGNED")"
try "pinned but unsigned pod is refused"     enforced 1 "deploy-gate refused"       "$(podyaml unsigned "$UNSIGNED")"
try "tag-only pod is refused"                enforced 1 "pin the image by digest"   "$(podyaml tag "$IMG:signed")"
try "pod from an image with no rule is refused" enforced 1 "no policy rule"         "$(podyaml other "quay.io/other/app@sha256:$(printf 'c%.0s' $(seq 64))")"
try "unsigned Deployment is refused at apply" enforced 1 "deploy-gate refused"      "$(depyaml bad "$UNSIGNED")"
try "signed Deployment is admitted"          enforced 0 ""                          "$(depyaml ok "$SIGNED")"
try "unsigned pod in an unlabelled namespace is not checked" gate-demo 0 ""         "$(podyaml unchecked "$UNSIGNED")"

echo "##### 6. what actually runs"
if kubectl -n enforced wait --for=condition=Ready pod/good --timeout=120s; then pass "the admitted pod became Ready"; else fail "the admitted pod never became Ready"; fi
if kubectl -n enforced rollout status deploy/ok --timeout=120s; then pass "the admitted Deployment rolled out"; else fail "the admitted Deployment did not roll out"; fi
N=$(kubectl -n enforced get pods --no-headers -o custom-columns=N:.metadata.name | grep -cE '^(unsigned|tag|other)$' || true)
[ "$N" = 0 ] && pass "no refused pod exists" || fail "$N refused pods exist"
D=$(kubectl -n enforced get deploy bad --no-headers 2>/dev/null | wc -l)
[ "$D" = 0 ] && pass "the refused Deployment does not exist" || fail "the refused Deployment exists"

echo "##### 7. failure mode: webhook down, failurePolicy Fail"
kubectl -n deploy-gate scale deploy/deploy-gate --replicas=0 >/dev/null
sleep 5
try "pod creation fails closed while the webhook is down" enforced 1 "deploy-gate\|failed calling webhook" "$(podyaml whiledown "$SIGNED")"
kubectl -n deploy-gate scale deploy/deploy-gate --replicas=1 >/dev/null
kubectl -n deploy-gate rollout status deploy/deploy-gate --timeout=120s >/dev/null && pass "webhook came back" || fail "webhook did not come back"

echo "##### 8. webhook log"
kubectl -n deploy-gate logs deploy/deploy-gate | tail -40

echo "##### summary"
echo "failures: $FAILS"
[ "$FAILS" = 0 ]
