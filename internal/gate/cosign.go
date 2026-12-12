package gate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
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

// VerifyAttestation runs `cosign verify-attestation` and returns the statements
// from the envelopes it prints.
func (c Cosign) VerifyAttestation(ctx context.Context, image, predicateType, identityRegexp, issuer string) ([][]byte, string) {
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
	cmd := exec.CommandContext(ctx, path, "verify-attestation",
		"--type", predicateType,
		"--certificate-identity-regexp", identityRegexp,
		"--certificate-oidc-issuer", issuer,
		image)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, "cosign timed out"
		}
		return nil, firstLines(stderr.String(), 3)
	}
	sts := ParseEnvelopes(stdout.Bytes())
	if len(sts) == 0 {
		return nil, "cosign verified but printed no statement"
	}
	return sts, ""
}

// ParseEnvelopes reads cosign's output, one DSSE envelope per line, and returns
// each decoded in-toto statement.
func ParseEnvelopes(out []byte) [][]byte {
	var sts [][]byte
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var env struct {
			Payload string `json:"payload"`
		}
		if json.Unmarshal([]byte(line), &env) != nil || env.Payload == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(env.Payload)
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(env.Payload)
		}
		if err == nil {
			sts = append(sts, b)
		}
	}
	return sts
}
