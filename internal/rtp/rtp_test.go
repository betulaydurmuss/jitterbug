package rtp

import (
	"errors"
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
