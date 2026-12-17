package policy

import (
	"errors"
	"net/netip"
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
