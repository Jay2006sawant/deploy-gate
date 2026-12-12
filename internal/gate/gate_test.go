package gate

import (
	"context"
	"strings"
	"testing"

	"github.com/Jay2006sawant/deploy-gate/internal/extract"
	"github.com/Jay2006sawant/deploy-gate/internal/policy"
)

type fake struct {
	ok     map[string]bool
	called []string
	atts   map[string][][]byte
}

func (f *fake) VerifyAttestation(_ context.Context, image, _, _, _ string) ([][]byte, string) {
	if a := f.atts[image]; len(a) > 0 {
		return a, ""
	}
	return nil, "no matching attestations"
}

func (f *fake) Verify(_ context.Context, image, _, _ string) (bool, string) {
	f.called = append(f.called, image)
	if f.ok[image] {
		return true, ""
	}
	return false, "no matching signatures"
}

var d = "@sha256:" + strings.Repeat("a", 64)

func pol(t *testing.T, s string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const base = `{"rules":[{"match":"ghcr.io/me/","identity_regexp":"^x$","issuer":"https://i"}],"allow_unsigned":["docker.io/library/busybox"]}`

func refs(imgs ...string) []extract.Ref {
	var r []extract.Ref
	for i, im := range imgs {
		r = append(r, extract.Ref{Image: im, File: "m.yaml", Line: i + 1})
	}
	return r
}

func status(rs []ImageResult, img string) string {
	for _, r := range rs {
		if r.Image == img {
			return r.Status
		}
	}
	return "missing"
}

func TestPassSignedAndPinned(t *testing.T) {
	img := "ghcr.io/me/app" + d
	f := &fake{ok: map[string]bool{img: true}}
	rs := Run(context.Background(), refs(img), pol(t, base), f)
	if status(rs, img) != Pass || Failed(rs) {
		t.Fatalf("%+v", rs)
	}
}

func TestFailUnsigned(t *testing.T) {
	img := "ghcr.io/me/app" + d
	rs := Run(context.Background(), refs(img), pol(t, base), &fake{})
	if status(rs, img) != Fail || !Failed(rs) {
		t.Fatalf("%+v", rs)
	}
	if !strings.Contains(rs[0].Checks[1].Detail, "no matching signatures") {
		t.Fatalf("detail lost: %+v", rs[0].Checks)
	}
}

func TestFailTagOnlyAndSkipsVerify(t *testing.T) {
	img := "ghcr.io/me/app:1"
	f := &fake{ok: map[string]bool{img: true}}
	rs := Run(context.Background(), refs(img), pol(t, base), f)
	if status(rs, img) != Fail {
		t.Fatalf("%+v", rs)
	}
	if len(f.called) != 0 {
		t.Fatalf("verifier should not be called for an unpinned image: %v", f.called)
	}
	if rs[0].Checks[1].Status != Skipped {
		t.Fatalf("signature check should be skipped: %+v", rs[0].Checks)
	}
}

func TestTagAllowedWhenPolicySaysSo(t *testing.T) {
	img := "ghcr.io/me/app:1"
	f := &fake{ok: map[string]bool{img: true}}
	p := pol(t, `{"require_digest":false,"rules":[{"match":"ghcr.io/me/","identity_regexp":"^x$","issuer":"https://i"}]}`)
	rs := Run(context.Background(), refs(img), p, f)
	if status(rs, img) != Pass {
		t.Fatalf("%+v", rs)
	}
}

func TestNoRuleFails(t *testing.T) {
	img := "quay.io/other/app" + d
	rs := Run(context.Background(), refs(img), pol(t, base), &fake{})
	if status(rs, img) != Fail {
		t.Fatalf("%+v", rs)
	}
}

func TestAllowListNeedsPinToo(t *testing.T) {
	tag := "docker.io/library/busybox:1.36"
	pin := "docker.io/library/busybox" + d
	rs := Run(context.Background(), refs(tag, pin), pol(t, base), &fake{})
	if status(rs, tag) != Fail {
		t.Fatalf("tag-only allowed image should still fail on digest: %+v", rs)
	}
	if status(rs, pin) != Allowed {
		t.Fatalf("pinned allowed image should be allowed: %+v", rs)
	}
	if Failed(rs) != true {
		t.Fatal("run should fail because of the tag-only image")
	}
}

func TestDedupeAndLocations(t *testing.T) {
	img := "ghcr.io/me/app" + d
	f := &fake{ok: map[string]bool{img: true}}
	rs := Run(context.Background(), refs(img, img), pol(t, base), f)
	if len(rs) != 1 || len(rs[0].Locations) != 2 || len(f.called) != 1 {
		t.Fatalf("%+v calls=%v", rs, f.called)
	}
}

func TestTemplateFails(t *testing.T) {
	img := "ghcr.io/me/app:{{ .Values.tag }}"
	rs := Run(context.Background(), refs(img), pol(t, base), &fake{})
	if status(rs, img) != Fail {
		t.Fatalf("%+v", rs)
	}
}

func TestIsPinned(t *testing.T) {
	if !IsPinned("a/b"+d) || IsPinned("a/b@sha256:abc") || IsPinned("a/b:latest") {
		t.Fatal("IsPinned is wrong")
	}
}

const withProv = `{"rules":[{"match":"ghcr.io/me/","identity_regexp":"^x$","issuer":"https://i","provenance":{"source_repo":"https://github.com/me/app","ref_regexp":"^refs/tags/v.*$"}}]}`

func TestProvenancePass(t *testing.T) {
	img := "ghcr.io/me/app@sha256:" + strings.Repeat("a", 64)
	f := &fake{ok: map[string]bool{img: true}, atts: map[string][][]byte{
		img: {stmt(policy.SLSAv1, strings.Repeat("a", 64), "https://github.com/me/app", "refs/tags/v1.2.3")}}}
	rs := Run(context.Background(), refs(img), pol(t, withProv), f)
	if status(rs, img) != Pass || rs[0].Checks[2].Name != "provenance" {
		t.Fatalf("%+v", rs)
	}
}

func TestProvenanceMissingFails(t *testing.T) {
	img := "ghcr.io/me/app@sha256:" + strings.Repeat("a", 64)
	f := &fake{ok: map[string]bool{img: true}}
	rs := Run(context.Background(), refs(img), pol(t, withProv), f)
	if status(rs, img) != Fail || !strings.Contains(rs[0].Checks[2].Detail, "no matching attestations") {
		t.Fatalf("%+v", rs)
	}
}

func TestProvenanceWrongRepoFails(t *testing.T) {
	img := "ghcr.io/me/app@sha256:" + strings.Repeat("a", 64)
	f := &fake{ok: map[string]bool{img: true}, atts: map[string][][]byte{
		img: {stmt(policy.SLSAv1, strings.Repeat("a", 64), "https://github.com/evil/app", "refs/tags/v1")}}}
	rs := Run(context.Background(), refs(img), pol(t, withProv), f)
	if status(rs, img) != Fail {
		t.Fatalf("%+v", rs)
	}
}

func TestProvenanceSkippedWhenSignatureFails(t *testing.T) {
	img := "ghcr.io/me/app@sha256:" + strings.Repeat("a", 64)
	rs := Run(context.Background(), refs(img), pol(t, withProv), &fake{})
	if rs[0].Checks[2].Status != Skipped {
		t.Fatalf("%+v", rs[0].Checks)
	}
}
