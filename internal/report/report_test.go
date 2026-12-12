package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Jay2006sawant/deploy-gate/internal/gate"
)

var sample = []gate.ImageResult{
	{Image: "a@sha256:1", Locations: []string{"m.yaml:3"}, Status: gate.Pass,
		Checks: []gate.Check{{Name: "digest", Status: gate.Pass}, {Name: "signature", Status: gate.Pass, Detail: "ok"}}},
	{Image: "b:1", Locations: []string{"m.yaml:9"}, Status: gate.Fail,
		Checks: []gate.Check{{Name: "digest", Status: gate.Fail, Detail: "tag-only | bad"}, {Name: "signature", Status: gate.Skipped}}},
}

func TestCounts(t *testing.T) {
	p, a, f := Counts(sample)
	if p != 1 || a != 0 || f != 1 {
		t.Fatal(p, a, f)
	}
}

func TestText(t *testing.T) {
	var b bytes.Buffer
	Text(&b, sample)
	out := b.String()
	for _, want := range []string{"2 images, 1 passed, 0 allowed, 1 failed", "FAIL    b:1", "m.yaml:9", "tag-only"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestMarkdownEscapesPipes(t *testing.T) {
	var b bytes.Buffer
	Markdown(&b, sample)
	if strings.Contains(b.String(), "tag-only | bad") {
		t.Fatal("pipe inside a cell would break the table")
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := JSON(&b, sample); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Failed bool
		Images []gate.ImageResult
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Failed || len(got.Images) != 2 {
		t.Fatalf("%+v", got)
	}
}
