package rtp

import (
	"errors"
	"math"
	"reflect"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, p := range []Packet{
		{PayloadType: 0, Seq: 65535, Timestamp: 160, SSRC: 0x1234abcd, Payload: make([]byte, 160)},
		{Marker: true, PayloadType: 101, Seq: 7, Timestamp: 1 << 31, SSRC: 1, CSRC: []uint32{9, 10}, Extension: true, Profile: 0xbede, Payload: []byte{1, 2, 3}, Padding: 3},
	} {
		got, err := Parse(p.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, p) {
			t.Fatalf("%+v\n%+v", got, p)
		}
		if IsRTCP(p.Marshal()) {
			t.Fatal("rtp taken for rtcp")
		}
	}
}

func TestParseErrors(t *testing.T) {
	good := Packet{PayloadType: 8, CSRC: []uint32{1}, Extension: true, Payload: []byte{1}}.Marshal()
	for _, c := range []struct {
		b    []byte
		want error
	}{
		{good[:11], ErrShort},
		{append([]byte{0x40}, good[1:]...), ErrVersion},
		{good[:14], ErrShort},
		{good[:17], ErrShort},
		{func() []byte { b := append([]byte{}, good...); b[0] |= 0x20; b[len(b)-1] = 40; return b }(), ErrLength},
		{func() []byte { b := append([]byte{}, good...); b[0] |= 0x20; b[len(b)-1] = 0; return b }(), ErrLength},
		{func() []byte { b := append([]byte{}, good[:20]...); b[18], b[19] = 0, 9; return b }(), ErrShort},
	} {
		if _, err := Parse(c.b); !errors.Is(err, c.want) {
			t.Errorf("%x: %v", c.b, err)
		}
	}
}

func TestRTCP(t *testing.T) {
	sr := Report{Type: TypeSR, SSRC: 5, NTP: 0x0102030405060708, RTPTime: 99, Packets: 1000, Octets: 160000,
		Blocks: []Block{{SSRC: 6, FractionLost: 12, Lost: -3, Highest: 70000, Jitter: 80, LSR: 0x03040506, DLSR: 65536}}}
	sdes := Report{Type: TypeSDES, SSRC: 5, CNAME: "desk-21@192.0.2.21"}
	bye := Report{Type: TypeBYE, SSRC: 5, Sources: []uint32{5}}
	rr := Report{Type: TypeRR, SSRC: 6}
	app := Report{Type: TypeAPP, SSRC: 7}
	b := Compound(sr, sdes, rr, bye, app)
	if !IsRTCP(b) {
		t.Fatal("not rtcp")
	}
	got, err := ParseRTCP(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []Report{sr, sdes, rr, bye, app}) {
		t.Fatalf("%+v", got)
	}
	if sr.NTPMiddle() != 0x03040506 {
		t.Fatalf("%x", sr.NTPMiddle())
	}
	long := Report{Type: TypeSDES, SSRC: 1, CNAME: string(make([]byte, 300))}
	if r, err := ParseRTCP(long.Marshal()); err != nil || len(r[0].CNAME) != 255 {
		t.Fatal(err)
	}
}

func TestRTCPErrors(t *testing.T) {
	sr := Report{Type: TypeSR, SSRC: 5, Blocks: []Block{{SSRC: 6}}}.Marshal()
	many := []byte{}
	for range maxReports + 1 {
		many = append(many, Report{Type: TypeRR, SSRC: 1}.Marshal()...)
	}
	for _, c := range []struct {
		b    []byte
		want error
	}{
		{nil, ErrShort},
		{sr[:3], ErrShort},
		{append([]byte{0x40}, sr[1:]...), ErrVersion},
		{sr[:len(sr)-4], ErrLength},
		{func() []byte { b := append([]byte{}, sr...); b[0]++; b[3] = 6; return b[:28] }(), ErrShort},
		{func() []byte { b := append([]byte{}, sr...); b[0] |= 0x20; b[len(b)-1] = 200; return b }(), ErrLength},
		{[]byte{0x81, TypeBYE, 0, 0}, ErrShort},
		{[]byte{0x81, TypeSDES, 0, 2, 0, 0, 0, 1, 1, 9, 0, 0}, ErrShort},
		{many, ErrLength},
	} {
		if _, err := ParseRTCP(c.b); !errors.Is(err, c.want) {
			t.Errorf("%x: %v", c.b, err)
		}
	}
	// Padding inside a report is allowed.
	b := Report{Type: TypeAPP, SSRC: 1}.Marshal()
	b = append(b, 0, 0, 0, 4)
	b[0] |= 0x20
	b[3] = 2
	if r, err := ParseRTCP(b); err != nil || r[0].SSRC != 1 {
		t.Fatal(err)
	}
}

func TestSeq(t *testing.T) {
	for _, c := range []struct {
		a, b uint16
		want int
	}{{1, 2, 1}, {65535, 0, 1}, {0, 65535, -1}, {10, 10, 0}, {100, 50, -50}} {
		if got := Seq(c.a, c.b); got != c.want {
			t.Errorf("%d %d: %d", c.a, c.b, got)
		}
	}
}

func TestCodecs(t *testing.T) {
	if c, ok := Static(0); !ok || c.Name != "PCMU" || c.Rate != 8000 || !c.Voice() {
		t.Fatal(c)
	}
	if _, ok := Static(96); ok {
		t.Fatal("dynamic type is not static")
	}
	if c, ok := Named("opus", 48000); !ok || c.Rate != 48000 || c.Name != "opus" {
		t.Fatal(c)
	}
	if c, ok := Named("telephone-event", 16000); !ok || c.Rate != 8000 || c.Voice() {
		t.Fatal(c)
	}
	if c, ok := Named("weird", 22050); ok || c.Rate != 22050 || c.Name != "weird" {
		t.Fatal(c)
	}
}

func TestRate(t *testing.T) {
	pcmu, _ := Static(0)
	g729, _ := Static(18)
	clean := Rate(pcmu, 0, 0, 1)
	if math.Abs(clean.R-93.2) > 1e-9 || clean.MOS < 4.4 || clean.MOS > 4.42 {
		t.Fatal(clean)
	}
	if q := Rate(g729, 0, 0, 1); math.Abs(q.R-82.2) > 1e-9 {
		t.Fatal(q)
	}
	// Loss hurts, more so when it comes in bursts; delay past 177ms hurts
	// faster.
	random := Rate(pcmu, 40, 5, 1)
	bursty := Rate(pcmu, 40, 5, 3)
	if !(random.MOS < clean.MOS && bursty.MOS < random.MOS) {
		t.Fatal(random, bursty)
	}
	near, far := Rate(pcmu, 170, 0, 1), Rate(pcmu, 300, 0, 1)
	if (near.R - far.R) < 0.024*130 {
		t.Fatal(near, far)
	}
	if q := Rate(pcmu, 0, 150, 0.5); q.Loss != 100 || q.MOS < 1 {
		t.Fatal(q)
	}
	if q := Rate(pcmu, 2000, 50, 1); q.R != 0 || q.MOS != 1 {
		t.Fatal(q)
	}
	if MOS(120) != 4.5 || MOS(-3) != 1 {
		t.Fatal("bounds")
	}
}
