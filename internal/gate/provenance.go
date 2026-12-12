package gate

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Jay2006sawant/deploy-gate/internal/policy"
)

// statement is the part of an in-toto statement that the gate reads.
type statement struct {
	PredicateType string `json:"predicateType"`
	Subject       []struct {
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	Predicate struct {
		BuildDefinition struct {
			ExternalParameters struct {
				Workflow struct {
					Repository string `json:"repository"`
					Ref        string `json:"ref"`
				} `json:"workflow"`
			} `json:"externalParameters"`
		} `json:"buildDefinition"`
	} `json:"predicate"`
}

// digestOf returns the hex sha256 in an image reference, or "".
func digestOf(image string) string {
	i := strings.LastIndex(image, "@sha256:")
	if i < 0 {
		return ""
	}
	return image[i+len("@sha256:"):]
}

// CheckProvenance looks through already-verified in-toto statements for one that
// is about this image and was built from the repository and ref the policy asks for.
// It returns a short reason when none qualifies.
func CheckProvenance(statements [][]byte, image string, pv policy.Provenance) (bool, string) {
	want := digestOf(image)
	if want == "" {
		return false, "image is not pinned by digest"
	}
	var refRe *regexp.Regexp
	if pv.RefRegexp != "" {
		refRe = regexp.MustCompile(pv.RefRegexp)
	}
	reasons := map[string]bool{}
	for _, raw := range statements {
		var st statement
		if err := json.Unmarshal(raw, &st); err != nil {
			reasons["a statement could not be read"] = true
			continue
		}
		if st.PredicateType != pv.Type() {
			reasons[fmt.Sprintf("predicate type is %q", st.PredicateType)] = true
			continue
		}
		about := false
		for _, s := range st.Subject {
			if s.Digest["sha256"] == want {
				about = true
			}
		}
		if !about {
			reasons["the attestation is about a different digest"] = true
			continue
		}
		wf := st.Predicate.BuildDefinition.ExternalParameters.Workflow
		if pv.SourceRepo != "" && wf.Repository != pv.SourceRepo {
			reasons[fmt.Sprintf("built from %q, policy wants %q", wf.Repository, pv.SourceRepo)] = true
			continue
		}
		if refRe != nil && !refRe.MatchString(wf.Ref) {
			reasons[fmt.Sprintf("built on ref %q, which the policy does not allow", wf.Ref)] = true
			continue
		}
		return true, ""
	}
	if len(statements) == 0 {
		return false, "no attestation found"
	}
	var rs []string
	for r := range reasons {
		rs = append(rs, r)
	}
	return false, strings.Join(rs, "; ")
}
