package sip

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	media := Media{Kind: "audio", Addr: netip.MustParseAddr("192.0.2.21"), Port: 16384, Proto: "RTP/AVP",
		Types: map[uint8]string{0: "PCMU/8000", 101: "telephone-event/8000"}, Order: []uint8{0, 101}, Direction: "sendrecv", Ptime: 20}
	invite := Message{Method: "INVITE", URI: "sip:202@192.0.2.5", Headers: []Header{
		{"Via", "SIP/2.0/UDP 192.0.2.21:5060;branch=z9hG4bK-1"},
		{"From", `"Desk 21" <sip:201@192.0.2.5>;tag=a1`},
		{"To", "<sip:202@192.0.2.5>"},
		{"Call-ID", "c1@192.0.2.21"},
		{"CSeq", "1 INVITE"},
		{"Content-Type", "application/sdp"},
	}, Body: media.Marshal("desk21 1 1 IN IP4 192.0.2.21")}
	got, err := Parse(invite.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "INVITE" || got.URI != invite.URI || !got.Request() || got.CallID() != "c1@192.0.2.21" || string(got.Body) != string(invite.Body) {
		t.Fatalf("%+v", got)
	}
	if n, m := got.CSeq(); n != 1 || m != "INVITE" {
		t.Fatal(n, m)
	}
	if User(got.Get("From")) != "201" || User(got.Get("t")) != "202" {
		t.Fatal(got.Get("From"))
	}
	sdp, err := ParseSDP(got.Body)
	if err != nil {
		t.Fatal(err)
	}
	a, ok := sdp.Audio()
	if !ok || !reflect.DeepEqual(a, media) || a.Endpoint().String() != "192.0.2.21:16384" {
		t.Fatalf("%+v", a)
	}

	ok200 := Message{Status: 200, Reason: "OK", Headers: []Header{{"Call-ID", "c1@192.0.2.21"}, {"CSeq", "1 INVITE"}}}
	got, err = Parse(ok200.Marshal())
	if err != nil || got.Request() || got.Status != 200 || got.Reason != "OK" || got.Body != nil {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestCompactAndFolded(t *testing.T) {
	raw := "OPTIONS sip:100@198.51.100.20 SIP/2.0\n" +
		"v: SIP/2.0/UDP 203.0.113.99:5070\n" +
		"i: scan-1\n" +
		"f: <sip:100@198.51.100.20>;tag=x\n" +
		"user-agent: friendly-scanner\n" +
		"Subject: one\n  two\n" +
		"l: 0\n\n"
	m, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if m.CallID() != "scan-1" || m.Get("User-Agent") != "friendly-scanner" || m.Get("subject") != "one two" || m.Get("Via") == "" {
		t.Fatalf("%+v", m.Headers)
	}
	if n, meth := m.CSeq(); n != 0 || meth != "" {
		t.Fatal("no cseq")
	}
	// No blank line at all, and a bad CSeq number.
	m, err = Parse([]byte("SIP/2.0 401 Unauthorized\r\nCSeq: x REGISTER"))
	if err != nil || m.Status != 401 {
		t.Fatal(err)
	}
	if n, _ := m.CSeq(); n != 0 {
		t.Fatal(n)
	}
	if Canonical("WWW-AUTHENTICATE") != "WWW-Authenticate" || Canonical("max-FORWARDS") != "Max-Forwards" || Canonical("x--y") != "X--Y" {
		t.Fatal(Canonical("max-FORWARDS"))
	}
}

func TestParseErrors(t *testing.T) {
	for _, c := range []struct {
		raw  string
		want error
	}{
		{"", ErrNotSIP},
		{"HTTP/1.1 200 OK\r\n\r\n", ErrNotSIP},
		{"SIP/2.0 99 Low\r\n\r\n", ErrNotSIP},
		{"SIP/2.0 abc Bad\r\n\r\n", ErrNotSIP},
		{"INV ITE sip:x SIP/2.0\r\n\r\n", ErrNotSIP},
		{"INVITE sip:x SIP/2.0\r\nno colon here\r\n\r\n", ErrHeaders},
		{"INVITE sip:x SIP/2.0\r\nbad name: 1\r\n\r\n", ErrHeaders},
		{"INVITE sip:x SIP/2.0\r\nContent-Length: 50\r\n\r\nshort", ErrHeaders},
		{"INVITE sip:x SIP/2.0\r\nContent-Length: -1\r\n\r\n", ErrHeaders},
		{"INVITE sip:x SIP/2.0\r\n" + strings.Repeat("X-A: 1\r\n", maxHeaders+1) + "\r\n", ErrTooBig},
		{"INVITE sip:x SIP/2.0\r\n\r\n" + strings.Repeat("a", maxSize), ErrTooBig},
	} {
		if _, err := Parse([]byte(c.raw)); !errors.Is(err, c.want) {
			t.Errorf("%.40q: %v", c.raw, err)
		}
	}
	if !token("a.b-c") || token("") || token("a b") {
		t.Fatal("token")
	}
}

func TestUser(t *testing.T) {
	for in, want := range map[string]string{
		`"Bob" <sip:201@pbx.example>;tag=1`:    "201",
		"sip:alice@192.0.2.5":                  "alice",
		"<tel:+15550100>":                      "+15550100",
		"sips:carol@example.org;transport=tls": "carol",
		"sip:192.0.2.5":                        "",
		"<sip:202@192.0.2.5":                   "202",
		"301":                                  "301",
	} {
		if got := User(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}

func TestSDP(t *testing.T) {
	raw := "v=0\r\no=- 1 1 IN IP6 2001:db8::30\r\nc=IN IP6 2001:db8::30\r\nm=audio 4000 RTP/SAVP 96 junk 9\r\n" +
		"a=rtpmap:96 opus/48000/2\r\na=rtpmap:bad\r\na=sendonly\r\nm=video 0 RTP/AVP 97\r\nc=IN IP4 192.0.2.30/127\r\na=inactive\r\nx\r\n"
	s, err := ParseSDP([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Audio()
	if len(s.Media) != 2 || a.Port != 4000 || !a.Crypto || a.Direction != "sendonly" || a.Types[96] != "opus/48000/2" || a.Types[9] != "G722/8000" || a.Addr.String() != "2001:db8::30" {
		t.Fatalf("%+v", s)
	}
	if v := s.Media[1]; v.Addr.String() != "192.0.2.30" || v.Direction != "inactive" {
		t.Fatalf("%+v", v)
	}
	if _, ok := (SDP{}).Audio(); ok {
		t.Fatal("no audio")
	}
	if n, r := Codec("opus/48000/2"); n != "opus" || r != 48000 {
		t.Fatal(n, r)
	}
	if n, r := Codec("PCMU"); n != "PCMU" || r != 0 {
		t.Fatal(n, r)
	}
	for _, bad := range []string{"c=IN IP4", "c=IN IP4 nowhere", "m=audio", "m=audio x RTP/AVP 0"} {
		if _, err := ParseSDP([]byte(bad)); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
	// Built with SRTP keys on a plain profile, an IPv6 address and no
	// order given.
	m := Media{Kind: "audio", Addr: netip.MustParseAddr("2001:db8::31"), Port: 5000, Proto: "RTP/AVP", Types: map[uint8]string{8: "PCMA/8000", 0: "PCMU/8000"}, Crypto: true}
	s, err = ParseSDP(m.Marshal("x"))
	if a, _ := s.Audio(); err != nil || !a.Crypto || !reflect.DeepEqual(a.Order, []uint8{0, 8}) || a.Addr != m.Addr {
		t.Fatalf("%+v %v", s, err)
	}
}
