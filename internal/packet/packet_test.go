package packet

import (
	"net/netip"
	"testing"

	"github.com/betulaydurmuss/jitterbug/internal/pcap"
)

var (
	v4a = netip.MustParseAddrPort("192.0.2.10:16384")
	v4b = netip.MustParseAddrPort("224.0.1.75:5004")
	v6a = netip.MustParseAddrPort("[2001:db8::10]:16386")
	v6b = netip.MustParseAddrPort("[ff02::101]:5004")
)

func TestRoundTrip(t *testing.T) {
	for _, s := range []Spec{
		{Src: v4a, Dst: v4b, DSCP: 46, Payload: []byte("hello, voice")},
		{Src: v6a, Dst: v6b, TTL: 255, DSCP: 34, Payload: make([]byte, 48)},
	} {
		p, err := Decode(pcap.LinkEthernet, Ethernet(s))
		if err != nil {
			t.Fatal(err)
		}
		if p.Source() != s.Src || p.Destination() != s.Dst || string(p.Payload) != string(s.Payload) || p.Len != len(s.Payload) || p.Cut() || p.Fragmented {
			t.Fatalf("%+v", p)
		}
		want := s.TTL
		if want == 0 {
			want = 64
		}
		if p.TTL != want || p.DSCP != s.DSCP {
			t.Fatal(p.TTL, p.DSCP)
		}
		if !p.HasMAC || p.MAC != MACOf(s.Src.Addr()) {
			t.Fatal(p.MAC)
		}
	}
}

func TestChecksums(t *testing.T) {
	ip := IP(Spec{Src: v4a, Dst: v4b, Payload: []byte{1, 2, 3}})
	if checksum(0, ip[:20]) != 0 {
		t.Fatal("IPv4 header checksum")
	}
	udp := ip[20:]
	if checksum(pseudo(ip[12:16], ip[16:20], len(udp)), udp) != 0 {
		t.Fatal("UDP checksum")
	}
	ip6 := IP(Spec{Src: v6a, Dst: v6b, Payload: []byte{1, 2, 3, 4}})
	if checksum(pseudo(ip6[8:24], ip6[24:40], len(ip6)-40), ip6[40:]) != 0 {
		t.Fatal("UDP over IPv6 checksum")
	}
}

func TestMACOf(t *testing.T) {
	if m := MACOf(netip.MustParseAddr("192.0.2.77")); m != [6]byte{0, 0, 0x5e, 0, 0x53, 77} {
		t.Fatal(m)
	}
	for addr, want := range map[string][6]byte{
		"224.0.0.251":     {0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb},
		"239.255.255.250": {0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa},
		"ff02::1:3":       {0x33, 0x33, 0x00, 0x01, 0x00, 0x03},
		"192.0.2.5":       {0, 0, 0x5e, 0, 0x53, 5},
	} {
		if m := linkDst(netip.MustParseAddr(addr)); m != want {
			t.Errorf("%s: %x", addr, m)
		}
	}
	spoof := [6]byte{0, 0, 0x5e, 0, 0x53, 0x42}
	p, err := Decode(pcap.LinkEthernet, Ethernet(Spec{Src: v4a, Dst: v4b, MAC: spoof}))
	if err != nil || p.MAC != spoof {
		t.Fatal(p.MAC, err)
	}
}
