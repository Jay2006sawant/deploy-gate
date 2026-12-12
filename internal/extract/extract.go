// Package extract finds container image references in Kubernetes YAML.
//
// It reads text line by line and looks for `image:` keys. It does not parse
// YAML, so it will also see an `image:` key inside a ConfigMap string block.
// That is a known limit and is listed in the README.
package extract

import (
	"bufio"
	"io"
	"regexp"
	"strings"
)

// Ref is one image reference and where it was found.
type Ref struct {
	Image string
	File  string
	Line  int
}

var imageLine = regexp.MustCompile(`^\s*(?:-\s+)?image:\s*(.*)$`)

// Parse reads YAML text and returns every image reference in it.
func Parse(r io.Reader, file string) ([]Ref, error) {
	var refs []Ref
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	n := 0
	for sc.Scan() {
		n++
		m := imageLine.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		v := cleanValue(m[1])
		if v == "" {
			continue
		}
		refs = append(refs, Ref{Image: v, File: file, Line: n})
	}
	return refs, sc.Err()
}

func cleanValue(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		if end := strings.IndexByte(s[1:], q); end >= 0 {
			return s[1 : 1+end]
		}
		return strings.Trim(s, string(q))
	}
	if i := strings.Index(s, " #"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}
