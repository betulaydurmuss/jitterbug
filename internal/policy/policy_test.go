package policy

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

const sample = `
# The office.
network 192.0.2.0/24 2001:db8:1::/64
sip-server 192.0.2.5 198.51.100.20 ::ffff:192.0.2.5   # mapped is the same server
min-mos 3.8
max-jitter 25ms
max-loss 0.5%
jitter-buffer 80ms
max-setup 3s
dscp ef
require srtp
`

var errBoom = errors.New("boom")

func TestLoad(t *testing.T) {
	p, err := Load(strings.NewReader(sample), "site.policy")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Networks) != 2 || len(p.SIPServers) != 2 || p.MinMOS != 3.8 || p.MaxJitter != 25*time.Millisecond || p.MaxLoss != 0.5 ||
		p.JitterBuffer != 80*time.Millisecond || p.MaxSetup != 3*time.Second || p.DSCP != 46 || !p.RequireSRTP {
		t.Fatalf("%+v", p)
	}
	if !p.Local(netip.MustParseAddr("::ffff:192.0.2.40")) || p.Local(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("local")
	}
	if !p.Server(netip.MustParseAddr("198.51.100.20")) || p.Server(netip.MustParseAddr("192.0.2.6")) {
		t.Fatal("server")
	}
	l := p.Limits()
	if l.MinMOS != 3.8 || l.MaxLoss != 0.5 || l.DSCP != 46 || !l.RequireSRTP || l.MaxSetup != 3*time.Second || l.JitterBuffer != 80*time.Millisecond || l.MaxJitter != 25*time.Millisecond {
		t.Fatalf("%+v", l)
	}
}

func TestLimitsDefault(t *testing.T) {
	var none *Policy
	want := Limits{DefaultMinMOS, DefaultMaxJitter, DefaultMaxLoss, DefaultJitterBuffer, DefaultMaxSetup, DefaultDSCP, false}
	if none.Limits() != want || (&Policy{}).Limits() != want {
		t.Fatal(none.Limits())
	}
	p, err := Load(strings.NewReader("dscp off\ndscp 34\n"), "p")
	if err != nil || p.Limits().DSCP != 34 {
		t.Fatal(err)
	}
	p, _ = Load(strings.NewReader("dscp off"), "p")
	if p.Limits().DSCP != -1 {
		t.Fatal(p.DSCP)
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errBoom }

func TestLoadErrors(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"nonsense", `p:1: unknown statement "nonsense"`},
		{"network", "network needs at least one prefix"},
		{"network 192.0.2.1/24", "host bits set; did you mean 192.0.2.0/24?"},
		{"network nowhere", "is not a prefix"},
		{"network 192.0.2.0/24 192.0.2.0/24", "listed twice"},
		{"sip-server", "at least one address"},
		{"sip-server 224.0.0.1", "not a unicast IP address"},
		{"sip-server pbx", "not a unicast IP address"},
		{"min-mos 5", "from 1 to 4.5"},
		{"min-mos", "takes one value"},
		{"max-jitter fast", "duration such as 30ms"},
		{"max-jitter 2m", "duration such as 30ms"},
		{"jitter-buffer 1 2", "takes one value"},
		{"max-setup", "takes one value"},
		{"max-loss 0", "percentage"},
		{"max-loss", "takes one value"},
		{"dscp 64", "from 1 to 63"},
		{"dscp", "takes one value"},
		{"require tls", "require takes srtp"},
		{"\n\n" + strings.Repeat("x", maxLine+1), "p:3: line longer than"},
	} {
		_, err := Load(strings.NewReader(c.text), "p")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%.30q: %v", c.text, err)
		}
	}
	if _, err := Load(failReader{}, "p"); !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
}

func TestFormatRoundTrip(t *testing.T) {
	for _, text := range []string{sample, "dscp off\n", "network 192.0.2.0/24\n", ""} {
		p, err := Load(strings.NewReader(text), "p")
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		if err := Format(&b, p, "Learned.\n\nCheck it."); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(b.String(), "# Learned.\n# Check it.\n") {
			t.Fatal(b.String())
		}
		back, err := Load(strings.NewReader(b.String()), "p")
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(back, p) {
			t.Fatalf("%s\n%+v\n%+v", b.String(), back, p)
		}
	}
}
