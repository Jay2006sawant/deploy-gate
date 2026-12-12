# deploy-gate

Check that every container image in your Kubernetes manifests is **pinned by digest**, **signed by an identity you trust** (Sigstore keyless) and, if you ask for it, **built from the repository and ref you expect** (SLSA provenance), before it reaches a cluster.

It runs in two places, with the same policy file and the same checks:

- **`deploy-gate check`** in CI, before `kubectl apply`. It exits non-zero and says why.
- **`deploy-gate serve`** as a Kubernetes validating admission webhook, as a backstop at the API server.

## Where it fits, honestly

Kyverno (`verifyImages`) and Sigstore policy-controller already enforce image signatures inside a cluster, and they are more mature and more complete than this. If you run a cluster and want a full admission controller, use one of them.

deploy-gate is a small tool for a narrower job: **one JSON file** that says which registry paths must be signed by which workflow identity, a gate you can drop into a CI job in a few lines, and error messages that say what was wrong with which image. It only shells out to the `cosign` binary for verification, so it trusts whatever your cosign trusts. I wrote it to learn and show how signing, provenance, admission and Actions fit together, not because the problem was unsolved.

## What it checks

For every `image:` in the input, in order:

1. **Digest.** `repo@sha256:<64 hex>`. A tag is refused, because a tag can be moved. (Turn off with `"require_digest": false`.)
2. **Signature.** The longest matching `rules[].match` prefix decides which identity regexp and OIDC issuer the signature must have (`cosign verify`). No matching rule means refused, unless the image is in `allow_unsigned`.
3. **Provenance (optional, per rule).** `cosign verify-attestation` for the predicate type (default SLSA v1), then the in-toto statement must name this image's digest as its subject, and its `workflow.repository` must equal `source_repo` and `workflow.ref` must match `ref_regexp`.

```json
{
  "require_digest": true,
  "rules": [{
    "match": "ghcr.io/my-org/",
    "identity_regexp": "^https://github.com/my-org/my-repo/\\.github/workflows/release\\.yml@refs/tags/.*$",
    "issuer": "https://token.actions.githubusercontent.com",
    "provenance": {"source_repo": "my-org/my-repo", "ref_regexp": "^refs/tags/v.*$"}
  }],
  "allow_unsigned": []
}
```

Exit codes: `0` all passed, `1` the gate failed, `2` bad usage, unreadable input, or **no images found** (an empty input is never a pass).

## Use it in CI

```yaml
- uses: Jay2006sawant/deploy-gate@main   # pin a commit SHA in real use
  with:
    policy: deploy/policy.json
    paths: k8s/
```

or locally: `deploy-gate check --policy policy.json k8s/ [--format text|markdown|json]`. In Actions it also writes a table to the job summary.

## Use it as an admission webhook

```sh
deploy-gate serve --policy policy.json --cert tls.crt --key tls.key   # POST /validate, GET /healthz
```

[`deploy/webhook.yaml`](deploy/webhook.yaml) is a Deployment, Service and `ValidatingWebhookConfiguration`; [`deploy/Dockerfile`](deploy/Dockerfile) builds an image from the two static binaries (`deploy-gate`, `cosign`). [`scripts/e2e-webhook.sh`](scripts/e2e-webhook.sh) shows the whole install: TLS with openssl, the policy as a ConfigMap, a docker config Secret so cosign can read your registry.

Behaviour you should know about:

- **Opt-in per namespace**: only namespaces labelled `deploy-gate=enforce` are checked, so the webhook's own namespace and kube-system are not.
- **Fails closed** (`failurePolicy: Fail`): if the webhook is unreachable, creating pods in enforced namespaces is refused. That is the safe default and also an outage risk; run more than one replica if you use it for real.
- It checks pods and the pod templates in Deployments, StatefulSets, DaemonSets, Jobs and CronJobs. Init and ephemeral containers are included.
- Results for **passed, digest-pinned** images are cached in memory; failures are always checked again.

## Evidence

Everything below ran on GitHub Actions (Go 1.22.12, cosign v3.1.5, kind v0.33.0, Kubernetes client v1.37.3). The full logs are committed under [`logs/e2e/`](logs/e2e/); run `48964497687` is the last full pass.

| Case | Result |
|---|---|
| Signed, pinned image, identity matches | passes |
| Tag-only reference | refused |
| Pinned but unsigned | refused: `no signatures found` |
| Signed, but policy expects a different identity | refused |
| Image with no policy rule | refused: `no policy rule covers this image` |
| Input with no images | exit 2 |
| Provenance from the right repo and ref | passes |
| Provenance from a different repo | refused |
| Provenance from a branch when only tags are allowed | refused |
| Signed image with no provenance | refused |
| kind: manifests the gate refused | nothing reached the cluster (0 Deployments) |
| kind webhook: signed pinned Pod and Deployment | admitted, Pod Ready, Deployment rolled out |
| kind webhook: unsigned Pod / unsigned Deployment / tag-only / unknown image | refused by the API server with the reason in the error |
| kind webhook: unsigned Pod in an unlabelled namespace | not checked (by design) |
| kind webhook: webhook scaled to zero | Pod creation refused (fail closed) |

The first run of the webhook test failed three cases: the API server could not reach the Service for a few seconds after the Pod reported Ready, and because the webhook fails closed those pods were refused. The test now waits until the API server can reach it. That window is real for anyone installing it.

## Limits

- **YAML is read line by line** for `image:` keys, not parsed. It can miss images set by Helm templates or Kustomize overlays (render first, then check), and it refuses template markers (`{{`) rather than guess. The webhook reads real JSON from the API server and does not have this limit.
- **Needs the `cosign` binary** and network access to the registry and to Sigstore's public infrastructure (TUF root, Rekor). There is no offline mode and it does not use a pinned trusted root yet.
- Tested only against **GitHub Actions keyless identities** and **ghcr.io**, with one demo image on one runner. Other registries and other OIDC issuers should work through cosign but are untested.
- The webhook is a single-purpose demo of the pattern: no metrics, no audit mode, no policy reload without a restart, no per-namespace policies.
- Not a replacement for Kyverno or policy-controller (see above).

## Layout

```
main.go, serve.go     CLI: check, serve
internal/extract      find image references in YAML
internal/policy       policy file, longest-prefix rule matching
internal/gate         the checks, the cosign verifier, provenance check
internal/report       text, markdown, JSON
internal/webhook      AdmissionReview handler
deploy/               webhook image and manifests
scripts/              end-to-end tests that run on Actions
testdata/demo         the small Go service used as the signed demo image
```

Develop: `go test ./...` (standard library only). Commits are signed off (`git commit -s`).
