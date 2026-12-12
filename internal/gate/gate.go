// Package gate runs the checks on each image and collects the results.
package gate

import (
	"context"
	"regexp"
	"sort"

	"github.com/Jay2006sawant/deploy-gate/internal/extract"
	"github.com/Jay2006sawant/deploy-gate/internal/policy"
)

// Status values for a check and for an image.
const (
	Pass    = "pass"
	Fail    = "fail"
	Skipped = "skipped"
	Allowed = "allowed"
)

// Check is one named check on one image.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// ImageResult is everything we found out about one image.
type ImageResult struct {
	Image     string   `json:"image"`
	Locations []string `json:"locations"`
	Checks    []Check  `json:"checks"`
	Status    string   `json:"status"`
}

// Verifier checks signatures and attestations on an image.
type Verifier interface {
	// Verify checks that image was signed by the given identity.
	Verify(ctx context.Context, image, identityRegexp, issuer string) (ok bool, detail string)
	// VerifyAttestation returns the in-toto statements of the given predicate type
	// that were signed by the given identity. It returns no statements, and a
	// reason, when none could be verified.
	VerifyAttestation(ctx context.Context, image, predicateType, identityRegexp, issuer string) (statements [][]byte, detail string)
}

var pinned = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// IsPinned reports whether image ends in a full sha256 digest.
func IsPinned(image string) bool { return pinned.MatchString(image) }

// Run checks every distinct image in refs against the policy.
func Run(ctx context.Context, refs []extract.Ref, p *policy.Policy, v Verifier) []ImageResult {
	byImage := map[string]*ImageResult{}
	var order []string
	for _, r := range refs {
		res, ok := byImage[r.Image]
		if !ok {
			res = &ImageResult{Image: r.Image}
			byImage[r.Image] = res
			order = append(order, r.Image)
		}
		res.Locations = append(res.Locations, locationString(r))
	}
	sort.Strings(order)
	out := make([]ImageResult, 0, len(order))
	for _, img := range order {
		res := byImage[img]
		checkImage(ctx, res, p, v)
		out = append(out, *res)
	}
	return out
}

func locationString(r extract.Ref) string {
	return r.File + ":" + itoa(r.Line)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func checkImage(ctx context.Context, res *ImageResult, p *policy.Policy, v Verifier) {
	img := res.Image
	pinnedOK := IsPinned(img)

	switch {
	case containsTemplate(img):
		res.Checks = append(res.Checks, Check{"reference", Fail, "unresolved template; render the manifests first (for example `helm template`)"})
		res.Status = Fail
		return
	case pinnedOK:
		res.Checks = append(res.Checks, Check{"digest", Pass, "pinned by sha256 digest"})
	case p.DigestRequired():
		res.Checks = append(res.Checks, Check{"digest", Fail, "tag-only reference; pin the image by digest"})
	default:
		res.Checks = append(res.Checks, Check{"digest", Skipped, "not pinned; policy does not require it"})
	}

	rule, hasRule := p.RuleFor(img)
	switch {
	case !hasRule && p.Allowed(img):
		res.Checks = append(res.Checks, Check{"signature", Allowed, "on the unsigned allow list"})
	case !hasRule:
		res.Checks = append(res.Checks, Check{"signature", Fail, "no policy rule covers this image"})
	case !pinnedOK && p.DigestRequired():
		res.Checks = append(res.Checks, Check{"signature", Skipped, "not checked because the reference is not pinned"})
	default:
		ok, detail := v.Verify(ctx, img, rule.IdentityRegexp, rule.Issuer)
		if ok {
			res.Checks = append(res.Checks, Check{"signature", Pass, "signed by an identity matching " + rule.IdentityRegexp})
		} else {
			res.Checks = append(res.Checks, Check{"signature", Fail, detail})
		}
		if rule.Provenance != nil {
			res.Checks = append(res.Checks, provenanceCheck(ctx, img, rule, ok, v))
		}
	}
	res.Status = overall(res.Checks)
}

func provenanceCheck(ctx context.Context, img string, rule policy.Rule, signatureOK bool, v Verifier) Check {
	if !IsPinned(img) {
		return Check{"provenance", Skipped, "not checked because the reference is not pinned"}
	}
	if !signatureOK {
		return Check{"provenance", Skipped, "not checked because the signature failed"}
	}
	sts, detail := v.VerifyAttestation(ctx, img, rule.Provenance.Type(), rule.IdentityRegexp, rule.Issuer)
	if len(sts) == 0 {
		return Check{"provenance", Fail, detail}
	}
	if ok, why := CheckProvenance(sts, img, *rule.Provenance); !ok {
		return Check{"provenance", Fail, why}
	}
	return Check{"provenance", Pass, "built from the repository and ref the policy requires"}
}

func containsTemplate(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '{' && s[i+1] == '{' {
			return true
		}
	}
	return false
}

func overall(cs []Check) string {
	status := Pass
	for _, c := range cs {
		if c.Status == Fail {
			return Fail
		}
		if c.Status == Allowed {
			status = Allowed
		}
	}
	return status
}

// Failed reports whether any image failed.
func Failed(rs []ImageResult) bool {
	for _, r := range rs {
		if r.Status == Fail {
			return true
		}
	}
	return false
}
