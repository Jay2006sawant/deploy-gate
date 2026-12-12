// deploy-gate checks that every container image in a set of Kubernetes
// manifests is pinned by digest and signed by an identity you trust, and exits
// non-zero if any image is not. Run it before `kubectl apply`.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Jay2006sawant/deploy-gate/internal/extract"
	"github.com/Jay2006sawant/deploy-gate/internal/gate"
	"github.com/Jay2006sawant/deploy-gate/internal/policy"
	"github.com/Jay2006sawant/deploy-gate/internal/report"
)

const usage = `usage: deploy-gate check --policy policy.json [flags] <file|dir|-> ...

Reads Kubernetes YAML (files, directories, or - for stdin), finds every
image reference, and checks each one against the policy.

flags:
  --policy FILE    policy file (JSON), required
  --format FORMAT  text (default), markdown or json
  --cosign PATH    cosign binary (default: cosign from PATH)
  --timeout DUR    time allowed for each signature check (default 90s)

deploy-gate serve --policy policy.json --cert tls.crt --key tls.key [--addr :8443]
  runs the same checks as a Kubernetes validating admission webhook (POST /validate)

exit status: 0 all checks passed, 1 the gate failed, 2 bad usage or unreadable input
`

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, gate.Cosign{})) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, v gate.Verifier) int {
	if len(args) > 0 && args[0] == "serve" {
		return serve(args[1:], stderr, v)
	}
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fl := flag.NewFlagSet("check", flag.ContinueOnError)
	fl.SetOutput(stderr)
	policyPath := fl.String("policy", "", "policy file")
	format := fl.String("format", "text", "text, markdown or json")
	cosignPath := fl.String("cosign", "", "cosign binary")
	timeout := fl.Duration("timeout", 90*time.Second, "time allowed for each signature check")
	if err := fl.Parse(args[1:]); err != nil {
		return 2
	}
	if *policyPath == "" || fl.NArg() == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch *format {
	case "text", "markdown", "json":
	default:
		fmt.Fprintf(stderr, "deploy-gate: unknown format %q\n", *format)
		return 2
	}
	p, err := policy.Load(*policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "deploy-gate: %v\n", err)
		return 2
	}
	if c, ok := v.(gate.Cosign); ok {
		c.Path, c.Timeout = *cosignPath, *timeout
		v = c
	}
	refs, err := collect(fl.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "deploy-gate: %v\n", err)
		return 2
	}
	if len(refs) == 0 {
		fmt.Fprintln(stderr, "deploy-gate: no image references found; refusing to pass an empty input")
		return 2
	}
	results := gate.Run(context.Background(), refs, p, v)

	switch *format {
	case "markdown":
		report.Markdown(stdout, results)
	case "json":
		if err := report.JSON(stdout, results); err != nil {
			fmt.Fprintf(stderr, "deploy-gate: %v\n", err)
			return 2
		}
	default:
		report.Text(stdout, results)
	}
	if path := os.Getenv("GITHUB_STEP_SUMMARY"); path != "" {
		if f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
			report.Markdown(f, results)
			f.Close()
		}
	}
	if gate.Failed(results) {
		return 1
	}
	return 0
}

func collect(paths []string, stdin io.Reader) ([]extract.Ref, error) {
	var refs []extract.Ref
	for _, p := range paths {
		if p == "-" {
			r, err := extract.Parse(stdin, "stdin")
			if err != nil {
				return nil, err
			}
			refs = append(refs, r...)
			continue
		}
		err := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			if ext != ".yaml" && ext != ".yml" {
				return nil
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			r, err := extract.Parse(f, path)
			refs = append(refs, r...)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return refs, nil
}
