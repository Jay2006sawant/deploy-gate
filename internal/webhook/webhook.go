// Package webhook serves a Kubernetes validating admission webhook that applies
// the same policy as the command-line check to pods as they are created.
package webhook

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/Jay2006sawant/deploy-gate/internal/extract"
	"github.com/Jay2006sawant/deploy-gate/internal/gate"
	"github.com/Jay2006sawant/deploy-gate/internal/policy"
)

type review struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Request    *request  `json:"request,omitempty"`
	Response   *response `json:"response,omitempty"`
}

type request struct {
	UID       string          `json:"uid"`
	Namespace string          `json:"namespace"`
	Name      string          `json:"name"`
	Operation string          `json:"operation"`
	Object    json.RawMessage `json:"object"`
}

type response struct {
	UID     string  `json:"uid"`
	Allowed bool    `json:"allowed"`
	Status  *status `json:"status,omitempty"`
}

type status struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Handler validates pods against a policy.
type Handler struct {
	Policy   *policy.Policy
	Verifier gate.Verifier
	// Log, if set, receives one line per admission decision.
	Log *log.Logger

	mu     sync.Mutex
	passed map[string]gate.ImageResult
}

// ServeHTTP implements http.Handler for POST /validate.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, "cannot read body", http.StatusBadRequest)
		return
	}
	var in review
	if err := json.Unmarshal(body, &in); err != nil || in.Request == nil {
		http.Error(w, "not an AdmissionReview", http.StatusBadRequest)
		return
	}
	resp := h.validate(r.Context(), in.Request)
	h.logf(in.Request, resp)
	out := review{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview", Response: resp}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (h *Handler) validate(ctx context.Context, req *request) *response {
	resp := &response{UID: req.UID, Allowed: true}
	imgs, err := Images(req.Object)
	if err != nil {
		return deny(req.UID, "deploy-gate could not read the object: "+err.Error())
	}
	if len(imgs) == 0 {
		return resp
	}
	where := req.Namespace + "/" + req.Name
	var refs []extract.Ref
	var cached []gate.ImageResult
	for _, img := range imgs {
		if r, ok := h.cached(img); ok {
			cached = append(cached, r)
			continue
		}
		refs = append(refs, extract.Ref{Image: img, File: where})
	}
	results := cached
	if len(refs) > 0 {
		fresh := gate.Run(ctx, refs, h.Policy, h.Verifier)
		h.remember(fresh)
		results = append(results, fresh...)
	}
	if !gate.Failed(results) {
		return resp
	}
	return deny(req.UID, message(results))
}

func (h *Handler) logf(req *request, resp *response) {
	if h.Log == nil {
		return
	}
	if resp.Allowed {
		h.Log.Printf("allowed %s %s/%s", req.Operation, req.Namespace, req.Name)
		return
	}
	h.Log.Printf("denied %s %s/%s: %s", req.Operation, req.Namespace, req.Name, resp.Status.Message)
}

func (h *Handler) cached(img string) (gate.ImageResult, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.passed[img]
	return r, ok
}

// remember keeps results for images that passed and are pinned by digest, since
// a digest never changes what it points to. Failures are always checked again.
func (h *Handler) remember(rs []gate.ImageResult) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.passed == nil {
		h.passed = map[string]gate.ImageResult{}
	}
	for _, r := range rs {
		if r.Status != gate.Fail && gate.IsPinned(r.Image) {
			h.passed[r.Image] = r
		}
	}
}

func deny(uid, msg string) *response {
	return &response{UID: uid, Allowed: false, Status: &status{Code: 403, Message: msg}}
}

func message(rs []gate.ImageResult) string {
	var parts []string
	for _, r := range rs {
		if r.Status != gate.Fail {
			continue
		}
		var why []string
		for _, c := range r.Checks {
			if c.Status == gate.Fail {
				why = append(why, c.Name+": "+c.Detail)
			}
		}
		parts = append(parts, fmt.Sprintf("%s (%s)", r.Image, strings.Join(why, "; ")))
	}
	return "deploy-gate refused: " + strings.Join(parts, " | ")
}

// Images returns every container image in a pod or a workload object that
// embeds a pod template. It looks for containers, initContainers and
// ephemeralContainers anywhere in the object.
func Images(raw json.RawMessage) ([]string, error) {
	var v interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	if _, ok := v.(map[string]interface{}); !ok {
		return nil, fmt.Errorf("object is not a JSON object")
	}
	seen := map[string]bool{}
	walk(v, seen)
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

var containerKeys = map[string]bool{"containers": true, "initContainers": true, "ephemeralContainers": true}

func walk(v interface{}, seen map[string]bool) {
	switch t := v.(type) {
	case map[string]interface{}:
		for k, child := range t {
			if containerKeys[k] {
				if list, ok := child.([]interface{}); ok {
					for _, c := range list {
						if m, ok := c.(map[string]interface{}); ok {
							if img, ok := m["image"].(string); ok && img != "" {
								seen[img] = true
							}
						}
					}
				}
			}
			walk(child, seen)
		}
	case []interface{}:
		for _, child := range t {
			walk(child, seen)
		}
	}
}
