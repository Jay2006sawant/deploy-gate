package gate

import (
	"encoding/base64"
	"testing"
)

func TestParseEnvelopes(t *testing.T) {
	payload := `{"predicateType":"x"}`
	enc := base64.StdEncoding.EncodeToString([]byte(payload))
	out := "Verification for ghcr.io/x --\nThe following checks were performed:\n" +
		`{"payloadType":"application/vnd.in-toto+json","payload":"` + enc + `","signatures":[]}` + "\n" +
		`{"payload":"!!not base64!!"}` + "\n"
	got := ParseEnvelopes([]byte(out))
	if len(got) != 1 || string(got[0]) != payload {
		t.Fatalf("%q", got)
	}
}
