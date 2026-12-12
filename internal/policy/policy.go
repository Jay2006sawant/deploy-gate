// Package policy loads the gate's policy file and finds the rule for an image.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Rule says who must have signed images that start with Match.
type Rule struct {
	Match          string `json:"match"`
	IdentityRegexp string `json:"identity_regexp"`
	Issuer         string `json:"issuer"`
}

// Policy is the whole policy file.
type Policy struct {
	// RequireDigest defaults to true when the field is absent.
	RequireDigest *bool    `json:"require_digest"`
	Rules         []Rule   `json:"rules"`
	AllowUnsigned []string `json:"allow_unsigned"`
}

// DigestRequired reports whether tag-only references fail the gate.
func (p *Policy) DigestRequired() bool {
	return p.RequireDigest == nil || *p.RequireDigest
}

// Load reads and checks a policy file.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse reads and checks a policy from JSON bytes.
func Parse(b []byte) (*Policy, error) {
	var p Policy
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if len(p.Rules) == 0 && len(p.AllowUnsigned) == 0 {
		return nil, errors.New("policy: no rules and no allow_unsigned entries")
	}
	for i, r := range p.Rules {
		if r.Match == "" || r.IdentityRegexp == "" || r.Issuer == "" {
			return nil, fmt.Errorf("policy: rule %d needs match, identity_regexp and issuer", i)
		}
		if _, err := regexp.Compile(r.IdentityRegexp); err != nil {
			return nil, fmt.Errorf("policy: rule %d identity_regexp: %w", i, err)
		}
	}
	return &p, nil
}

// RuleFor returns the rule with the longest Match prefix of image.
func (p *Policy) RuleFor(image string) (Rule, bool) {
	var best Rule
	found := false
	for _, r := range p.Rules {
		if strings.HasPrefix(image, r.Match) && (!found || len(r.Match) > len(best.Match)) {
			best, found = r, true
		}
	}
	return best, found
}

// Allowed reports whether image is on the unsigned allow list.
func (p *Policy) Allowed(image string) bool {
	for _, a := range p.AllowUnsigned {
		if strings.HasPrefix(image, a) {
			return true
		}
	}
	return false
}
