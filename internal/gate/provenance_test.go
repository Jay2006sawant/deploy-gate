package gate

import (
	"strings"
	"testing"

	"github.com/Jay2006sawant/deploy-gate/internal/policy"
)

func stmt(typ, digest, repo, ref string) []byte {
	return []byte(`{"predicateType":"` + typ + `","subject":[{"digest":{"sha256":"` + digest + `"}}],` +
		`"predicate":{"buildDefinition":{"externalParameters":{"workflow":{"repository":"` + repo + `","ref":"` + ref + `"}}}}}`)
}

var hexd = strings.Repeat("a", 64)
var img = "ghcr.io/o/app@sha256:" + hexd

func TestCheckProvenance(t *testing.T) {
	pv := policy.Provenance{SourceRepo: "https://github.com/o/r", RefRegexp: "^refs/tags/v.*$"}
	good := stmt(policy.SLSAv1, hexd, "https://github.com/o/r", "refs/tags/v1.0.0")
	cases := []struct {
		name  string
		stmts [][]byte
		ok    bool
		want  string
	}{
		{"matches", [][]byte{good}, true, ""},
		{"none", nil, false, "no attestation found"},
		{"wrong repo", [][]byte{stmt(policy.SLSAv1, hexd, "https://github.com/evil/r", "refs/tags/v1")}, false, "policy wants"},
		{"wrong ref", [][]byte{stmt(policy.SLSAv1, hexd, "https://github.com/o/r", "refs/heads/main")}, false, "does not allow"},
		{"wrong digest", [][]byte{stmt(policy.SLSAv1, strings.Repeat("b", 64), "https://github.com/o/r", "refs/tags/v1")}, false, "different digest"},
		{"wrong type", [][]byte{stmt("https://example.com/other", hexd, "https://github.com/o/r", "refs/tags/v1")}, false, "predicate type"},
		{"unreadable", [][]byte{[]byte("not json")}, false, "could not be read"},
		{"one good among bad", [][]byte{stmt(policy.SLSAv1, hexd, "https://github.com/evil/r", "x"), good}, true, ""},
	}
	for _, c := range cases {
		ok, why := CheckProvenance(c.stmts, img, pv)
		if ok != c.ok || (c.want != "" && !strings.Contains(why, c.want)) {
			t.Errorf("%s: ok=%v why=%q", c.name, ok, why)
		}
	}
}

func TestCheckProvenanceNeedsPinnedImage(t *testing.T) {
	ok, why := CheckProvenance([][]byte{[]byte("{}")}, "ghcr.io/o/app:1", policy.Provenance{SourceRepo: "x"})
	if ok || !strings.Contains(why, "not pinned") {
		t.Fatal(ok, why)
	}
}
