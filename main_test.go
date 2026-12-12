package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type allow struct{ ok bool }

func (a allow) VerifyAttestation(context.Context, string, string, string, string) ([][]byte, string) {
	return nil, "no matching attestations"
}

func (a allow) Verify(context.Context, string, string, string) (bool, string) {
	if a.ok {
		return true, ""
	}
	return false, "no matching signatures"
}

var digest = "@sha256:" + strings.Repeat("b", 64)

func setup(t *testing.T, manifest string) (policyPath, dir string) {
	t.Helper()
	dir = t.TempDir()
	policyPath = filepath.Join(dir, "policy.json")
	os.WriteFile(policyPath, []byte(`{"rules":[{"match":"ghcr.io/me/","identity_regexp":"^x$","issuer":"https://i"}]}`), 0o644)
	os.WriteFile(filepath.Join(dir, "m.yaml"), []byte(manifest), 0o644)
	return
}

func do(args []string, in string, v allow) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(in), &out, &errb, v)
	return code, out.String(), errb.String()
}

func TestExitZeroWhenAllPass(t *testing.T) {
	pol, dir := setup(t, "image: ghcr.io/me/app"+digest+"\n")
	code, out, _ := do([]string{"check", "--policy", pol, dir}, "", allow{true})
	if code != 0 || !strings.Contains(out, "1 passed") {
		t.Fatal(code, out)
	}
}

func TestExitOneWhenSignatureFails(t *testing.T) {
	pol, dir := setup(t, "image: ghcr.io/me/app"+digest+"\n")
	code, out, _ := do([]string{"check", "--policy", pol, dir}, "", allow{false})
	if code != 1 || !strings.Contains(out, "no matching signatures") {
		t.Fatal(code, out)
	}
}

func TestStdin(t *testing.T) {
	pol, _ := setup(t, "")
	code, _, _ := do([]string{"check", "--policy", pol, "-"}, "image: ghcr.io/me/app:1\n", allow{true})
	if code != 1 {
		t.Fatalf("tag-only image from stdin should fail, got %d", code)
	}
}

func TestEmptyInputIsNotAPass(t *testing.T) {
	pol, _ := setup(t, "")
	code, _, errb := do([]string{"check", "--policy", pol, "-"}, "kind: Namespace\n", allow{true})
	if code != 2 || !strings.Contains(errb, "no image references") {
		t.Fatal(code, errb)
	}
}

func TestUsageErrors(t *testing.T) {
	if code, _, _ := do(nil, "", allow{}); code != 2 {
		t.Fatal("no args")
	}
	if code, _, _ := do([]string{"check"}, "", allow{}); code != 2 {
		t.Fatal("no policy")
	}
	pol, dir := setup(t, "image: a\n")
	if code, _, _ := do([]string{"check", "--policy", pol, "--format", "xml", dir}, "", allow{}); code != 2 {
		t.Fatal("bad format")
	}
	if code, _, _ := do([]string{"check", "--policy", "/nope.json", dir}, "", allow{}); code != 2 {
		t.Fatal("missing policy")
	}
}

func TestJSONFormat(t *testing.T) {
	pol, dir := setup(t, "image: ghcr.io/me/app"+digest+"\n")
	code, out, _ := do([]string{"check", "--policy", pol, "--format", "json", dir}, "", allow{true})
	if code != 0 || !strings.Contains(out, `"failed": false`) {
		t.Fatal(code, out)
	}
}

func TestServeNeedsPolicyAndTLS(t *testing.T) {
	var out, errb bytes.Buffer
	if got := run([]string{"serve"}, strings.NewReader(""), &out, &errb, allow{}); got != 2 {
		t.Fatalf("exit %d, want 2", got)
	}
	if !strings.Contains(errb.String(), "usage") {
		t.Fatalf("no usage in %q", errb.String())
	}
	errb.Reset()
	if got := run([]string{"serve", "--policy", "/nonexistent", "--cert", "c", "--key", "k"}, strings.NewReader(""), &out, &errb, allow{}); got != 2 {
		t.Fatalf("exit %d, want 2 for an unreadable policy", got)
	}
}

func TestHealthz(t *testing.T) {
	srv := newServer(":0", http.NotFoundHandler())
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != 200 || rec.Body.String() != "ok\n" {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
}
