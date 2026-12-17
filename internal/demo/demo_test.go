package demo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/jitterbug/internal/packet"
	"github.com/betulaydurmuss/jitterbug/internal/pcap"
	"github.com/betulaydurmuss/jitterbug/internal/policy"
	"github.com/betulaydurmuss/jitterbug/internal/voip"
)

func run(t *testing.T, withPolicy bool) *voip.Auditor {
	t.Helper()
	o := voip.DefaultOptions()
	if withPolicy {
		p, err := policy.Load(strings.NewReader(Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		o.Policy = p
	}
	a := voip.New(o)
	skipped := 0
	for _, f := range Frames() {
		p, err := packet.Decode(pcap.LinkEthernet, f.Data)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := voip.Protocol(p); !ok {
			skipped++
		}
		a.Add(p, Start.Add(f.At))
	}
	if skipped != 60 {
		t.Fatal("other traffic", skipped)
	}
	return a
}

func found(a *voip.Auditor) map[string][]string {
	m := map[string][]string{}
	for _, f := range a.Findings() {
		m[f.Code] = append(m[f.Code], f.Subject)
	}
	for _, s := range m {
		slices.Sort(s)
	}
	return m
}

const (
	call1 = "7f3a91c2@192.0.2.21"
	call2 = "b81c0e44@192.0.2.23"
	call3 = "c4e02d19@192.0.2.24"
	call4 = "9d00a1f7@198.51.100.20"
	call5 = "e5b77c30@192.0.2.26"
	call6 = "0a6f1b82@192.0.2.28"
	call8 = "4b5d2e61@192.0.2.26"
)

// streamOf is the latest stream from src to dst, and fails if there is
// none.
func streamOf(t *testing.T, a *voip.Auditor, src, dst string) voip.Stream {
	t.Helper()
	for _, s := range slices.Backward(a.Streams()) {
		if s.Src == src && s.Dst == dst {
			return s
		}
	}
	t.Fatalf("no stream %s → %s", src, dst)
	return voip.Stream{}
}

func TestEveryProblemIsFound(t *testing.T) {
	a := run(t, true)
	got := found(a)
	id := func(src, dst string) string { return streamOf(t, a, src, dst).ID }
	congested := id("192.0.2.24:16384", "198.51.100.21:20010")
	jittery := id("198.51.100.21:20002", "192.0.2.23:16384")
	soft := id("192.0.2.30:50000", "192.0.2.26:16384")
	want := map[string][]string{
		"poor-mos":            {congested},
		"one-way-audio":       {call4},
		"rtp-injection":       {id("192.0.2.66:31000", "192.0.2.22:16384")},
		"sip-scanner":         {"203.0.113.99"},
		"register-bruteforce": {"203.0.113.99"},
		"low-mos":             {jittery},
		"packet-loss":         {congested},
		"burst-loss":          {congested},
		"high-jitter":         {jittery},
		"late-packets":        slices.Sorted(slices.Values([]string{congested, jittery})),
		"codec-mismatch":      {soft},
		"srtp-required":       {call4, call2, call3, call5},
		"no-dscp":             {soft},
		"failed-call":         {call6},
		"slow-setup":          {call6},
		"unknown-server":      {"198.51.100.66"},
		"plain-sip":           {"network"},
		"missing-rtcp":        {soft},
		"ssrc-change":         {id("192.0.2.26:16392", "192.0.2.22:16392")},
		"timestamp-jump":      {id("192.0.2.22:16392", "192.0.2.26:16392")},
		"malformed":           {"192.0.2.40"},
	}
	slices.Sort(want["srtp-required"])
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	for _, c := range voip.Checks {
		if _, ok := got[c.Code]; !ok {
			t.Errorf("%s is not in the demo", c.Code)
		}
	}
	s := a.Summary()
	if s.Calls != 8 || s.Answered != 6 || s.Failed != 1 || s.Streams != 13 || s.Endpoints != 16 || s.Malformed != 4 || s.Bad != 5 || s.Warn != 15 || s.Info != 5 {
		t.Fatalf("%+v", s)
	}
	for _, f := range a.Findings() {
		switch f.Code {
		case "poor-mos":
			if !strings.Contains(f.Detail, "with PCMU") || !strings.Contains(f.Detail, "burst ratio 5.8") {
				t.Error(f.Detail)
			}
		case "sip-scanner":
			if !strings.Contains(f.Detail, `"friendly-scanner"`) || f.Label != "friendly-scanner" {
				t.Error(f.Detail, f.Label)
			}
		case "one-way-audio":
			if !strings.Contains(f.Detail, "nothing reached 192.0.2.25:16384 (205)") {
				t.Error(f.Detail)
			}
		}
	}
}

func TestPicture(t *testing.T) {
	a := run(t, true)
	kinds := map[string]string{}
	for _, e := range a.Endpoints() {
		kinds[e.Addr] = e.Kind
	}
	for addr, want := range map[string]string{
		"192.0.2.5": "pbx", "192.0.2.21": "phone", "192.0.2.30": "phone", "192.0.2.40": "host",
		"198.51.100.20": "trunk", "198.51.100.21": "media", "192.0.2.66": "media", "198.51.100.66": "server", "203.0.113.99": "scanner",
	} {
		if kinds[addr] != want {
			t.Errorf("%s: %s", addr, kinds[addr])
		}
	}
	states := map[string]string{}
	for _, c := range a.Calls() {
		states[c.ID] = c.State
	}
	if states[call1] != "answered" || states[call6] != "failed" || states["11ce93a0@192.0.2.22"] != "busy" {
		t.Fatal(states)
	}
	d, ok := a.Call(call8)
	if !ok || !d.SRTP || d.Codec != "G722" || len(d.Media) != 3 || d.Level != voip.Info {
		t.Fatalf("%+v", d.Call)
	}
	good := streamOf(t, a, "192.0.2.21:16384", "192.0.2.22:16384")
	if good.MOS < 4.3 || good.Lost != 0 || !good.RTCP || good.RTT != 30 || good.Reports == 0 {
		t.Fatalf("%+v", good)
	}
	act := a.Activity()
	if len(act.RTP) > 120 || act.Step != 3 {
		t.Fatalf("%d %v", len(act.RTP), act.Step)
	}
	if s := a.Summary(); !slices.Equal(s.Networks, []string{"192.0.2.0/24"}) || s.WorstMOS > 2 {
		t.Fatal(s.Networks, s.WorstMOS)
	}
}

func TestWithoutPolicy(t *testing.T) {
	a := run(t, false)
	got := found(a)
	for _, code := range []string{"srtp-required", "unknown-server"} {
		if len(got[code]) != 0 {
			t.Errorf("%s without a policy: %v", code, got[code])
		}
	}
	d := a.Learn()
	p := d.Policy
	if len(p.SIPServers) != 2 || p.SIPServers[0].String() != "192.0.2.5" || p.SIPServers[1].String() != "198.51.100.20" || p.RequireSRTP || p.DSCP != 0 {
		t.Fatalf("%+v", p)
	}
	skipped := map[string]bool{}
	for _, s := range d.Skipped {
		skipped[s.Subject] = true
	}
	if !skipped["198.51.100.66"] || !skipped["require srtp"] || !skipped["dscp"] {
		t.Fatalf("%+v", d.Skipped)
	}
}

func TestFramesAreStable(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != len(b) || len(a) < 20000 {
		t.Fatal(len(a), len(b))
	}
	for i := range a {
		if a[i].At != b[i].At || !bytes.Equal(a[i].Data, b[i].Data) {
			t.Fatalf("frame %d differs", i)
		}
		if i > 0 && a[i].At < a[i-1].At {
			t.Fatal("not sorted")
		}
		if a[i].At < 0 || a[i].At >= Length {
			t.Fatal("outside the capture", a[i].At)
		}
	}
}

func TestWritePcap(t *testing.T) {
	var buf bytes.Buffer
	n, err := WritePcap(&buf)
	if err != nil {
		t.Fatal(err)
	}
	r, err := pcap.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if p.Link != pcap.LinkEthernet || count == 0 && !p.Time.Equal(Start.Add(Frames()[0].At)) {
			t.Fatalf("%+v", p)
		}
		count++
	}
	if count != n {
		t.Fatal(count, n)
	}
	if _, err := WritePcap(failWriter{}); err == nil {
		t.Fatal("write error lost")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestReplayStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	done := make(chan struct{})
	go func() {
		Replay(ctx, 1000, func(pcap.Packet) {
			n++
			if n == 50 {
				cancel()
			}
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("replay did not stop")
	}
	if n < 50 || n > 20000 {
		t.Fatal(n)
	}
	m := 0
	Replay(context.Background(), 1e9, func(pcap.Packet) { m++ })
	if m != len(Frames()) {
		t.Fatal(m)
	}
	// Speed 0 means real time; a cancelled replay returns at once.
	Replay(ctx, 0, func(pcap.Packet) { t.Fatal("frame after cancel") })
}
