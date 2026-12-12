package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Jay2006sawant/deploy-gate/internal/policy"
)

type fake struct {
	signed map[string]bool
	calls  int
}

func (f *fake) Verify(_ context.Context, image, _, _ string) (bool, string) {
	f.calls++
	if f.signed[image] {
		return true, ""
	}
	return false, "no matching signatures"
}

func (f *fake) VerifyAttestation(context.Context, string, string, string, string) ([][]byte, string) {
	return nil, "none"
}

var d = "@sha256:" + strings.Repeat("a", 64)

func handler(t *testing.T, f *fake) *Handler {
	t.Helper()
	p, err := policy.Parse([]byte(`{"rules":[{"match":"ghcr.io/me/","identity_regexp":"^x$","issuer":"https://i"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return &Handler{Policy: p, Verifier: f}
}

func call(t *testing.T, h *Handler, object string) response {
	t.Helper()
	body := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u1","namespace":"ns","name":"p","operation":"CREATE","object":` + object + `}}`
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewBufferString(body)))
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var out review
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Response == nil || out.Response.UID != "u1" || out.APIVersion != "admission.k8s.io/v1" {
		t.Fatalf("bad response: %+v", out)
	}
	return *out.Response
}

func pod(image string) string {
	return `{"kind":"Pod","spec":{"containers":[{"name":"a","image":"` + image + `"}]}}`
}

func TestAllowsSignedPinned(t *testing.T) {
	img := "ghcr.io/me/app" + d
	r := call(t, handler(t, &fake{signed: map[string]bool{img: true}}), pod(img))
	if !r.Allowed {
		t.Fatalf("%+v", r)
	}
}

func TestDeniesUnsignedWithReason(t *testing.T) {
	img := "ghcr.io/me/app" + d
	r := call(t, handler(t, &fake{}), pod(img))
	if r.Allowed || r.Status == nil || !strings.Contains(r.Status.Message, "no matching signatures") {
		t.Fatalf("%+v", r)
	}
}

func TestDeniesTagOnly(t *testing.T) {
	r := call(t, handler(t, &fake{}), pod("ghcr.io/me/app:1"))
	if r.Allowed || !strings.Contains(r.Status.Message, "pin the image by digest") {
		t.Fatalf("%+v", r)
	}
}

func TestChecksInitContainersAndTemplates(t *testing.T) {
	img := "ghcr.io/me/app" + d
	obj := `{"kind":"Deployment","spec":{"template":{"spec":{"initContainers":[{"image":"quay.io/x/y:1"}],"containers":[{"image":"` + img + `"}]}}}}`
	r := call(t, handler(t, &fake{signed: map[string]bool{img: true}}), obj)
	if r.Allowed {
		t.Fatalf("an unmanaged init container should be refused: %+v", r)
	}
}

func TestObjectWithoutImagesIsAllowed(t *testing.T) {
	if r := call(t, handler(t, &fake{}), `{"kind":"ConfigMap","data":{"image":"x"}}`); !r.Allowed {
		t.Fatalf("%+v", r)
	}
}

func TestPassedDigestsAreCachedFailuresAreNot(t *testing.T) {
	img := "ghcr.io/me/app" + d
	f := &fake{signed: map[string]bool{img: true}}
	h := handler(t, f)
	call(t, h, pod(img))
	call(t, h, pod(img))
	if f.calls != 1 {
		t.Fatalf("verifier called %d times, want 1", f.calls)
	}
	bad := "ghcr.io/me/other" + d
	call(t, h, pod(bad))
	call(t, h, pod(bad))
	if f.calls != 3 {
		t.Fatalf("a failure should be checked again; calls = %d", f.calls)
	}
}

func TestRejectsBadRequests(t *testing.T) {
	h := handler(t, &fake{})
	for name, c := range map[string]struct {
		method string
		body   string
		want   int
	}{
		"get":      {http.MethodGet, "", 405},
		"not json": {http.MethodPost, "nope", 400},
		"no req":   {http.MethodPost, `{"kind":"AdmissionReview"}`, 400},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, "/validate", bytes.NewBufferString(c.body)))
		if rec.Code != c.want {
			t.Errorf("%s: status %d, want %d", name, rec.Code, c.want)
		}
	}
}

func TestUnreadableObjectIsDenied(t *testing.T) {
	h := handler(t, &fake{})
	body := `{"request":{"uid":"u2","object":"not an object"}}`
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewBufferString(body)))
	var out review
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Response == nil || out.Response.Allowed || out.Response.UID != "u2" {
		t.Fatalf("an unreadable object must be denied: %+v", out.Response)
	}
}
