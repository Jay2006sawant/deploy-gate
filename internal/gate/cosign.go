package gate

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"time"
)

// Cosign verifies signatures by running the cosign binary.
type Cosign struct {
	Path    string
	Timeout time.Duration
}

// Verify runs `cosign verify` with the identity and issuer from the policy.
func (c Cosign) Verify(ctx context.Context, image, identityRegexp, issuer string) (bool, string) {
	path := c.Path
	if path == "" {
		path = "cosign"
	}
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "verify",
		"--certificate-identity-regexp", identityRegexp,
		"--certificate-oidc-issuer", issuer,
		image)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdout = nil
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return false, "cosign timed out"
		}
		return false, firstLines(stderr.String(), 3)
	}
	return true, ""
}

func firstLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	out := strings.Join(lines, " | ")
	if out == "" {
		return "cosign failed with no output"
	}
	return out
}
