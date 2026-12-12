package policy

import "testing"

const good = `{"rules":[
 {"match":"ghcr.io/a/","identity_regexp":"^https://github.com/a/.*$","issuer":"https://token.actions.githubusercontent.com"},
 {"match":"ghcr.io/a/special","identity_regexp":"^https://github.com/special/.*$","issuer":"https://token.actions.githubusercontent.com"}],
 "allow_unsigned":["docker.io/library/busybox"]}`

func TestLongestPrefixWins(t *testing.T) {
	p, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	r, ok := p.RuleFor("ghcr.io/a/special@sha256:x")
	if !ok || r.Match != "ghcr.io/a/special" {
		t.Fatalf("got %+v %v", r, ok)
	}
	r, ok = p.RuleFor("ghcr.io/a/other:1")
	if !ok || r.Match != "ghcr.io/a/" {
		t.Fatalf("got %+v %v", r, ok)
	}
	if _, ok = p.RuleFor("quay.io/x"); ok {
		t.Fatal("unexpected rule")
	}
}

func TestDigestRequiredDefault(t *testing.T) {
	p, _ := Parse([]byte(good))
	if !p.DigestRequired() {
		t.Fatal("digest should be required by default")
	}
	p2, _ := Parse([]byte(`{"require_digest":false,"allow_unsigned":["x"]}`))
	if p2.DigestRequired() {
		t.Fatal("digest should be optional when set to false")
	}
}

func TestAllowed(t *testing.T) {
	p, _ := Parse([]byte(good))
	if !p.Allowed("docker.io/library/busybox:1.36") {
		t.Fatal("busybox should be allowed")
	}
	if p.Allowed("docker.io/library/nginx") {
		t.Fatal("nginx should not be allowed")
	}
}

func TestParseErrors(t *testing.T) {
	for name, in := range map[string]string{
		"empty":         `{}`,
		"unknown field": `{"rules":[],"allow_unsigned":["x"],"bogus":1}`,
		"missing field": `{"rules":[{"match":"a"}]}`,
		"bad regexp":    `{"rules":[{"match":"a","identity_regexp":"(","issuer":"i"}]}`,
		"not json":      `rules: []`,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestProvenanceRule(t *testing.T) {
	ok := `{"rules":[{"match":"a","identity_regexp":"x","issuer":"i","provenance":{"source_repo":"https://github.com/o/r"}}]}`
	p, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Rules[0].Provenance.Type(); got != SLSAv1 {
		t.Fatalf("default type = %q", got)
	}
	for name, in := range map[string]string{
		"empty provenance": `{"rules":[{"match":"a","identity_regexp":"x","issuer":"i","provenance":{}}]}`,
		"bad ref regexp":   `{"rules":[{"match":"a","identity_regexp":"x","issuer":"i","provenance":{"ref_regexp":"("}}]}`,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
