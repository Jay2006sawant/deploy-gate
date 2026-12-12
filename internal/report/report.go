// Package report writes gate results as text, markdown or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Jay2006sawant/deploy-gate/internal/gate"
)

// Counts summarises results.
func Counts(rs []gate.ImageResult) (pass, allowed, fail int) {
	for _, r := range rs {
		switch r.Status {
		case gate.Pass:
			pass++
		case gate.Allowed:
			allowed++
		default:
			fail++
		}
	}
	return
}

// Text writes a plain terminal report.
func Text(w io.Writer, rs []gate.ImageResult) {
	pass, allowed, fail := Counts(rs)
	fmt.Fprintf(w, "deploy-gate: %d images, %d passed, %d allowed, %d failed\n", len(rs), pass, allowed, fail)
	for _, r := range rs {
		fmt.Fprintf(w, "\n%-7s %s\n", strings.ToUpper(r.Status), r.Image)
		fmt.Fprintf(w, "        found at %s\n", strings.Join(r.Locations, ", "))
		for _, c := range r.Checks {
			fmt.Fprintf(w, "        %-9s %s", c.Name, c.Status)
			if c.Detail != "" {
				fmt.Fprintf(w, ": %s", c.Detail)
			}
			fmt.Fprintln(w)
		}
	}
}

// Markdown writes a table suitable for a GitHub job summary.
func Markdown(w io.Writer, rs []gate.ImageResult) {
	pass, allowed, fail := Counts(rs)
	fmt.Fprintf(w, "### deploy-gate\n\n%d images: %d passed, %d allowed, %d failed\n\n", len(rs), pass, allowed, fail)
	fmt.Fprintln(w, "| Result | Image | Digest | Signature |")
	fmt.Fprintln(w, "|---|---|---|---|")
	for _, r := range rs {
		d, s := cell(r, "digest"), cell(r, "signature")
		fmt.Fprintf(w, "| %s | `%s` | %s | %s |\n", strings.ToUpper(r.Status), r.Image, d, s)
	}
}

func cell(r gate.ImageResult, name string) string {
	for _, c := range r.Checks {
		if c.Name == name {
			if c.Detail == "" {
				return c.Status
			}
			return c.Status + ": " + strings.ReplaceAll(c.Detail, "|", "/")
		}
	}
	return "-"
}

// JSON writes the results as indented JSON.
func JSON(w io.Writer, rs []gate.ImageResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Images []gate.ImageResult `json:"images"`
		Failed bool               `json:"failed"`
	}{rs, gate.Failed(rs)})
}
