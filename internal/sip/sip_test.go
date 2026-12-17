package sip

import (
	"errors"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	invite := Message{Method: "INVITE", URI: "sip:202@192.0.2.5", Headers: []Header{
		{"Via", "SIP/2.0/UDP 192.0.2.21:5060;branch=z9hG4bK-1"},
		{"From", `"Desk 21" <sip:201@192.0.2.5>;tag=a1`},
		{"To", "<sip:202@192.0.2.5>"},
		{"Call-ID", "c1@192.0.2.21"},
		{"CSeq", "1 INVITE"},
		{"Content-Type", "application/sdp"},
	}, Body: []byte("v=0\r\n")}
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
