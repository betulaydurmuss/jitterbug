package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/jitterbug/internal/capture"
	"github.com/betulaydurmuss/jitterbug/internal/demo"
	"github.com/betulaydurmuss/jitterbug/internal/policy"
	"github.com/betulaydurmuss/jitterbug/internal/voip"
)

var (
	demoView capture.View
	demoCap  *capture.Capture
)

func view(t *testing.T) capture.View {
	t.Helper()
	if demoCap == nil {
		p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		o := voip.DefaultOptions()
		o.Policy = p
		c := capture.New("1", "demo.pcap", "demo.pcap", o)
		var buf bytes.Buffer
		if _, err := demo.WritePcap(&buf); err != nil {
			t.Fatal(err)
		}
		if err := c.ReadFrom(context.Background(), &buf); err != nil {
			t.Fatal(err)
		}
		demoCap, demoView = c, c.View()
	}
	return demoView
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func contains(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
}

func TestOptions(t *testing.T) {
	for _, o := range []Options{{Format: "xml"}, {Format: Table, Level: "loud"}, {Format: Table, Code: "nope"}, {Format: Table, Limit: -1}} {
		if o.Check() == nil {
			t.Errorf("%+v accepted", o)
		}
	}
	fs := view(t).Findings
	if got := Pick(fs, Options{Level: voip.Bad}); len(got) != 5 || got[len(got)-1].Level != voip.Bad {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Level: voip.Warn}); len(got) != 20 {
		t.Fatal(len(got))
	}
	if got := Pick(fs, Options{Code: "srtp-required"}); len(got) != 4 {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Limit: 2}); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestAudit(t *testing.T) {
	v := view(t)
	var b bytes.Buffer
	if err := Audit(&b, v, "demo.policy", Options{Format: Table}); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(),
		"demo.pcap  ethernet  29812 frames over 4m30s, policy demo.policy: calls suffer or the phones are under attack",
		"8 calls (6 answered, 1 failed), 13 streams, 16 endpoints; 299 SIP, 29250 RTP, 203 RTCP",
		"MOS 4.02 median, 1.43 worst; 4 unreadable",
		"network 192.0.2.0/24",
		"findings: 5 bad, 15 warn, 5 info",
		"LEVEL  FINDING",
		"204 → 198.51.100.21 s7",
		"friendly-scanner 203.0.113.99",
		"SIP over UDP  ")
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: JSON, Level: voip.Bad}); err != nil {
		t.Fatal(err)
	}
	var j struct {
		Summary  voip.Summary   `json:"summary"`
		Findings []voip.Finding `json:"findings"`
	}
	if err := json.Unmarshal(b.Bytes(), &j); err != nil || len(j.Findings) != 5 || j.Summary.Calls != 8 {
		t.Fatal(err, j.Summary)
	}
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "one-way-audio"}); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# Voice audit: demo.pcap", "no policy", "## Calls", "| Call | From |", "failed (503 Service Unavailable)",
		"## Streams", "| s7 | 204 192.0.2.24:16384 |", "### bad: Audio flows one way only", "*What to do:*")
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "missing-rtcp", Level: voip.Bad}); err != nil || !strings.Contains(b.String(), "None.") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Audit(&b, capture.View{}, "", Options{Format: Table}); err != nil || !strings.Contains(b.String(), "No findings.") || !strings.Contains(b.String(), ": clean") {
		t.Fatal(err, b.String())
	}
	if Audit(&b, v, "", Options{Format: "xml"}) == nil {
		t.Fatal("bad format accepted")
	}
}

func TestVerdict(t *testing.T) {
	for _, c := range []struct {
		s    voip.Summary
		want string
	}{
		{voip.Summary{Bad: 1, Warn: 2}, "calls suffer or the phones are under attack"},
		{voip.Summary{Warn: 1}, "needs attention"},
		{voip.Summary{Info: 3}, "clean"},
		{voip.Summary{}, "clean"},
	} {
		if got := Verdict(c.s); got != c.want {
			t.Errorf("%+v: %s", c.s, got)
		}
	}
	if Worst(voip.Summary{Info: 1}) != voip.Info || Worst(voip.Summary{}) != "" {
		t.Fatal("worst")
	}
}

func TestListings(t *testing.T) {
	v := view(t)
	for name, fn := range map[string]func(string) (string, error){
		"calls": func(f string) (string, error) {
			var b bytes.Buffer
			err := Calls(&b, v.Calls, f)
			return b.String(), err
		},
		"streams": func(f string) (string, error) {
			var b bytes.Buffer
			err := Streams(&b, v.Streams, f)
			return b.String(), err
		},
		"endpoints": func(f string) (string, error) {
			var b bytes.Buffer
			err := Endpoints(&b, v.Endpoints, f)
			return b.String(), err
		},
		"checks": func(f string) (string, error) {
			var b bytes.Buffer
			err := Checks(&b, f)
			return b.String(), err
		},
	} {
		want := map[string][]string{
			"calls":     {"CALL", "7f3a91c2@192.0.2.21", "busy (486 Busy Here)", "1m10s", "G722", "yes"},
			"streams":   {"STREAM", "192.0.2.66:31000", "15.0%", "21.1ms", "5.8"},
			"endpoints": {"ENDPOINT", "OfficePBX", "trunk", "203.0.113.99 (outside)", "friendly-scanner", "media"},
			"checks":    {"LEVEL", "rtp-injection", "policy"},
		}[name]
		out, err := fn(Table)
		if err != nil {
			t.Fatal(err)
		}
		contains(t, out, want...)
		if out, err := fn(Markdown); err != nil || !strings.HasPrefix(out, "| ") && !strings.HasPrefix(out, "## ") {
			t.Errorf("%s markdown: %v\n%s", name, err, out)
		}
		out, err = fn(JSON)
		if err != nil || !json.Valid([]byte(out)) {
			t.Errorf("%s json: %v", name, err)
		}
		if _, err := fn("xml"); err == nil {
			t.Errorf("%s: bad format accepted", name)
		}
	}
	var b bytes.Buffer
	if err := Checks(&b, Markdown); err != nil || !strings.Contains(b.String(), "## srtp-required (warn, needs a policy)") {
		t.Fatal(err, b.String())
	}
}

func TestDetailPages(t *testing.T) {
	view(t)
	c, ok := demoCap.Call("c4e02d19@192.0.2.24")
	if !ok {
		t.Fatal("no call")
	}
	var b bytes.Buffer
	if err := CallDetail(&b, c, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "call c4e02d19@192.0.2.24", "answered (200 OK)", "192.0.2.24:16384 RTP/AVP PCMU/8000 PCMA/8000", "LADDER",
		"+0.900s   198.51.100.20  192.0.2.5      180 Ringing", "INVITE (SDP)", "MEDIA", "FINDINGS", "bad   poor-mos")
	b.Reset()
	if err := CallDetail(&b, c, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# Call c4e02d19@192.0.2.24", "## Ladder", "| +4.500s |", "- **bad** Call quality is poor")
	failed, _ := demoCap.Call("0a6f1b82@192.0.2.28")
	b.Reset()
	if err := CallDetail(&b, failed, Table); err != nil || !strings.Contains(b.String(), "failed (503 Service Unavailable)") || strings.Contains(b.String(), "MEDIA") {
		t.Fatal(err, b.String())
	}

	s, _ := demoCap.Stream("s7")
	b.Reset()
	if err := StreamDetail(&b, s, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "stream s7 0x6b240001", "PCMU (payload type 0, 8000 Hz, 20ms packets)", "2479 of 2600, 121 lost",
		"46 (EF)", "10 reports: 4.7% lost", "OVER TIME (1S STEPS)", "burst-loss")
	quiet, _ := demoCap.Stream("s10")
	b.Reset()
	if err := StreamDetail(&b, quiet, Markdown); err != nil || !strings.Contains(b.String(), "| receiver reports | - |") || !strings.Contains(b.String(), "| DSCP | 0 |") {
		t.Fatal(err, b.String())
	}

	e, _ := demoCap.Endpoint(netip.MustParseAddr("203.0.113.99"))
	b.Reset()
	if err := EndpointDetail(&b, e, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "endpoint friendly-scanner 203.0.113.99", "outside the network", "40 OPTIONS, 24 REGISTER", "bad   sip-scanner")
	phone, _ := demoCap.Endpoint(netip.MustParseAddr("192.0.2.22"))
	b.Reset()
	if err := EndpointDetail(&b, phone, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# Endpoint 202 192.0.2.22", "## Calls", "## Streams", "inside the network", "Someone else sends media into a call")
	idle, _ := demoCap.Endpoint(netip.MustParseAddr("192.0.2.27"))
	b.Reset()
	if err := EndpointDetail(&b, idle, Table); err != nil || !strings.Contains(b.String(), "FINDINGS\nNone.") {
		t.Fatal(err, b.String())
	}
	for _, f := range []func() error{
		func() error { return CallDetail(&b, c, JSON) },
		func() error { return StreamDetail(&b, s, JSON) },
		func() error { return EndpointDetail(&b, e, JSON) },
	} {
		b.Reset()
		if err := f(); err != nil || !json.Valid(b.Bytes()) {
			t.Fatal(err)
		}
	}
	if CallDetail(&b, c, "xml") == nil || StreamDetail(&b, s, "xml") == nil || EndpointDetail(&b, e, "xml") == nil {
		t.Fatal("bad format accepted")
	}
}

func TestHelpers(t *testing.T) {
	if mdEscape("a|b*c_d`e<f\ng\\") != `a\|b\*c\_d\`+"`"+`e&lt;f g\\` {
		t.Fatal(mdEscape("a|b*c_d`e<f\ng\\"))
	}
	if plural(1, "reply") != "1 reply" || plural(2, "reply") != "2 replies" || plural(3, "call") != "3 calls" {
		t.Fatal("plural")
	}
	if clockTime(time.Time{}) != "-" || Dur(1500*time.Microsecond) != "2ms" || Dur(1234*time.Millisecond) != "1.2s" || Dur(90*time.Second) != "1m30s" {
		t.Fatal(Dur(1500 * time.Microsecond))
	}
	if list([]string{"a", "b", "c"}, 2) != "a, b +1" || orDash("") != "-" || mos(0) != "-" || secs(0) != "-" {
		t.Fatal("list")
	}
	if party("", "192.0.2.1:5060") != "192.0.2.1:5060" || party("201", "192.0.2.1:5060") != "201 192.0.2.1:5060" {
		t.Fatal("party")
	}
	if media(nil) != "-" || media(&voip.Media{Endpoint: "x", Proto: "RTP/AVP", Codecs: []string{"PCMU/8000"}, Direction: "recvonly"}) != "x RTP/AVP PCMU/8000 recvonly" {
		t.Fatal("media")
	}
	if subject(voip.Finding{Kind: voip.KindNet, Subject: "network", Label: "SIP over UDP"}) != "SIP over UDP" || subject(voip.Finding{Subject: "x"}) != "x" {
		t.Fatal("subject")
	}
	if Audit(failWriter{}, view(t), "", Options{Format: Table}) == nil {
		t.Fatal("write error lost")
	}
}
