package extract

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	in := `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      initContainers:
        - image: busybox:1.36 # init
      containers:
        - name: a
          image: "ghcr.io/x/y@sha256:` + strings.Repeat("a", 64) + `"
          imagePullPolicy: Always
        - name: b
          image: 'nginx:1.25'
        - name: c
          image:
`
	refs, err := Parse(strings.NewReader(in), "f.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"busybox:1.36", "ghcr.io/x/y@sha256:" + strings.Repeat("a", 64), "nginx:1.25"}
	if len(refs) != len(want) {
		t.Fatalf("got %d refs, want %d: %+v", len(refs), len(want), refs)
	}
	for i, w := range want {
		if refs[i].Image != w {
			t.Errorf("ref %d = %q, want %q", i, refs[i].Image, w)
		}
	}
	if refs[0].Line != 7 {
		t.Errorf("line = %d, want 7", refs[0].Line)
	}
}

func TestParseIgnoresImagePullPolicy(t *testing.T) {
	refs, _ := Parse(strings.NewReader("imagePullPolicy: Always\n"), "f")
	if len(refs) != 0 {
		t.Fatalf("got %+v", refs)
	}
}
