package voip

import (
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/jitterbug/internal/packet"
	"github.com/betulaydurmuss/jitterbug/internal/policy"
	"github.com/betulaydurmuss/jitterbug/internal/rtp"
	"github.com/betulaydurmuss/jitterbug/internal/sip"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

// lab is a small voice network that sends datagrams into an auditor.
type lab struct {
	a   *Auditor
	rng *rand.Rand
}

func newLab(t testing.TB, pol string, tune ...func(*Options)) *lab {
	t.Helper()
	opt := DefaultOptions()
	if pol != "" {
		p, err := policy.Load(strings.NewReader(pol), "test.policy")
		if err != nil {
			t.Fatal(err)
		}
		opt.Policy = p
	}
	for _, f := range tune {
		f(&opt)
	}
	if err := opt.Check(); err != nil {
		t.Fatal(err)
	}
	return &lab{a: New(opt), rng: rand.New(rand.NewPCG(1, 2))} //nolint:gosec // a fixed seed keeps tests repeatable
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func at(sec float64) time.Time { return t0.Add(time.Duration(sec * float64(time.Second))) }

func (l *lab) send(ts time.Time, src, dst string, dscp uint8, payload []byte) {
	s, d := ap(src), ap(dst)
	l.a.Add(packet.Packet{Src: s.Addr(), Dst: d.Addr(), SrcPort: s.Port(), DstPort: d.Port(), TTL: 64, DSCP: dscp,
		Payload: payload, Len: len(payload)}, ts)
}

func (l *lab) sip(ts time.Time, src, dst string, m sip.Message) { l.send(ts, src, dst, 0, m.Marshal()) }

func req(method, uri, id, from, to string, cseq int, extra ...sip.Header) sip.Message {
	h := []sip.Header{
		{Name: "Via", Value: "SIP/2.0/UDP x;branch=z9hG4bK-" + id},
		{Name: "From", Value: "<sip:" + from + "@pbx>;tag=1"},
		{Name: "To", Value: "<sip:" + to + "@pbx>"},
		{Name: "Call-ID", Value: id},
		{Name: "CSeq", Value: itoa(cseq) + " " + method},
	}
	return sip.Message{Method: method, URI: uri, Headers: append(h, extra...)}
}

func resp(status int, reason string, r sip.Message, extra ...sip.Header) sip.Message {
	var h []sip.Header
	for _, x := range r.Headers {
		if x.Name != "Authorization" && x.Name != "User-Agent" && x.Name != "Content-Type" {
			h = append(h, x)
		}
	}
	return sip.Message{Status: status, Reason: reason, Headers: append(h, extra...)}
}

func withSDP(m sip.Message, ep string, crypto bool, pts ...uint8) sip.Message {
	e := ap(ep)
	types := map[uint8]string{0: "PCMU/8000", 8: "PCMA/8000", 18: "G729/8000", 101: "telephone-event/8000", 96: "opus/48000/2"}
	md := sip.Media{Kind: "audio", Addr: e.Addr(), Port: e.Port(), Proto: "RTP/AVP", Types: map[uint8]string{}, Order: pts, Direction: "sendrecv", Crypto: crypto}
	if crypto {
		md.Proto = "RTP/SAVP"
	}
	for _, pt := range pts {
		md.Types[pt] = types[pt]
	}
	m.Headers = append(m.Headers, sip.Header{Name: "Content-Type", Value: "application/sdp"})
	m.Body = md.Marshal("- 1 1 IN IP4 " + e.Addr().String())
	return m
}

// dial runs the signalling of a call through a proxy: INVITE, 100, 180,
// 200 with SDP, ACK. It returns the INVITE.
func (l *lab) dial(start float64, id, caller, proxy, callee, from, to, callerMedia, calleeMedia string, crypto bool, pts ...uint8) sip.Message {
	inv := withSDP(req("INVITE", "sip:"+to+"@pbx", id, from, to, 1, sip.Header{Name: "User-Agent", Value: "DeskPhone/4.2"}), callerMedia, crypto, pts...)
	l.sip(at(start), caller, proxy, inv)
	l.sip(at(start+0.01), proxy, caller, resp(100, "Trying", inv))
	l.sip(at(start+0.02), proxy, callee, inv)
	l.sip(at(start+0.3), callee, proxy, resp(180, "Ringing", inv))
	l.sip(at(start+0.31), proxy, caller, resp(180, "Ringing", inv))
	ok := withSDP(resp(200, "OK", inv), calleeMedia, crypto, pts[0])
	l.sip(at(start+2), callee, proxy, ok)
	l.sip(at(start+2.01), proxy, caller, ok)
	ack := req("ACK", "sip:"+to+"@pbx", id, from, to, 1)
	l.sip(at(start+2.05), caller, proxy, ack)
	l.sip(at(start+2.06), proxy, callee, ack)
	return inv
}

func (l *lab) hangup(when float64, id, caller, proxy, callee, from, to string) {
	bye := req("BYE", "sip:"+to+"@pbx", id, from, to, 2)
	l.sip(at(when), caller, proxy, bye)
	l.sip(at(when+0.01), proxy, callee, bye)
	l.sip(at(when+0.05), callee, proxy, resp(200, "OK", bye))
	l.sip(at(when+0.06), proxy, caller, resp(200, "OK", bye))
}

// flow is one direction of media.
type flow struct {
	src, dst string
	ssrc     uint32
	pt       uint8
	seq      uint16
	ts       uint32
	dscp     uint8
	step     uint32
	started  bool
}

// play sends n packets 20ms apart from start. lose says which are never
// sent; delay how late each one arrives.
func (l *lab) play(f *flow, start float64, n int, lose func(i int) bool, delay func(i int) float64) {
	if f.step == 0 {
		f.step = 160
	}
	for i := range n {
		p := rtp.Packet{PayloadType: f.pt, Seq: f.seq, Timestamp: f.ts, SSRC: f.ssrc, Payload: make([]byte, 20), Marker: !f.started}
		f.started = true
		f.seq++
		f.ts += f.step
		if lose != nil && lose(i) {
			continue
		}
		d := 0.0
		if delay != nil {
			d = delay(i)
		}
		l.send(at(start+float64(i)*0.02+d), f.src, f.dst, f.dscp, p.Marshal())
	}
}

func (l *lab) rtcp(when float64, src, dst string, rs ...rtp.Report) {
	l.send(at(when), src, dst, 46, rtp.Compound(rs...))
}

func codes(fs []Finding) map[string]int {
	out := map[string]int{}
	for _, f := range fs {
		out[f.Code]++
	}
	return out
}

func find(t testing.TB, fs []Finding, code, subject string) Finding {
	t.Helper()
	for _, f := range fs {
		if f.Code == code && (subject == "" || f.Subject == subject) {
			return f
		}
	}
	t.Fatalf("no %s finding about %q in %+v", code, subject, fs)
	return Finding{}
}

const (
	pbx   = "192.0.2.5:5060"
	desk1 = "192.0.2.21:5060"
	desk2 = "192.0.2.22:5060"
	m1    = "192.0.2.21:16384"
	m2    = "192.0.2.22:16384"
)

func (l *lab) register(when float64, phone, user string) {
	r := req("REGISTER", "sip:pbx", "reg-"+user, user, user, 1, sip.Header{Name: "User-Agent", Value: "DeskPhone/4.2"})
	l.sip(at(when), phone, pbx, r)
	l.sip(at(when+0.01), pbx, phone, resp(401, "Unauthorized", r, sip.Header{Name: "WWW-Authenticate", Value: `Digest realm="pbx", nonce="1"`}))
	r2 := req("REGISTER", "sip:pbx", "reg-"+user, user, user, 2, sip.Header{Name: "Authorization", Value: `Digest username="` + user + `"`})
	l.sip(at(when+0.02), phone, pbx, r2)
	l.sip(at(when+0.03), pbx, phone, resp(200, "OK", r2, sip.Header{Name: "Server", Value: "OfficePBX/18"}))
}

// cleanCall is a ten-second call between two desks that registered.
func cleanCall(l *lab) {
	l.register(0, desk1, "201")
	l.register(0.5, desk2, "202")
	l.dial(1, "call-1", desk1, pbx, desk2, "201", "202", m1, m2, false, 0, 101)
	a := &flow{src: m1, dst: m2, ssrc: 0x1111, dscp: 46}
	b := &flow{src: m2, dst: m1, ssrc: 0x2222, dscp: 46}
	l.play(a, 3.1, 500, nil, nil)
	l.play(b, 3.1, 500, nil, nil)
	sr := rtp.Report{Type: rtp.TypeSR, SSRC: 0x1111, NTP: 0x0000_1234_5678_0000, Packets: 250}
	l.rtcp(8, "192.0.2.21:16385", "192.0.2.22:16385", sr, rtp.Report{Type: rtp.TypeSDES, SSRC: 0x1111, CNAME: "201@192.0.2.21"})
	rr := rtp.Report{Type: rtp.TypeRR, SSRC: 0x2222, Blocks: []rtp.Block{{SSRC: 0x1111, FractionLost: 0, LSR: 0x1234_5678, DLSR: 65536 / 10, Jitter: 8}}}
	l.rtcp(8.14, "192.0.2.22:16385", "192.0.2.21:16385", rr)
	l.rtcp(9, "192.0.2.22:16385", "192.0.2.21:16385", rtp.Report{Type: rtp.TypeSR, SSRC: 0x2222})
	l.hangup(13.2, "call-1", desk1, pbx, desk2, "201", "202")
}

func TestOptionsCheck(t *testing.T) {
	for _, f := range []func(*Options){
		func(o *Options) { o.StreamMin = 1 },
		func(o *Options) { o.ScanUsers = 1 },
		func(o *Options) { o.ScanWindow = 0 },
		func(o *Options) { o.BruteFails = 0 },
		func(o *Options) { o.MaxCalls = 0 },
	} {
		o := DefaultOptions()
		f(&o)
		if o.Check() == nil {
			t.Errorf("%+v passed", o)
		}
	}
}

func TestProtocol(t *testing.T) {
	r := rtp.Packet{PayloadType: 0, Seq: 1, SSRC: 1}.Marshal()
	for _, c := range []struct {
		p    packet.Packet
		want int
		ok   bool
	}{
		{packet.Packet{SrcPort: 5060, DstPort: 5060, Payload: []byte("x")}, SIP, true},
		{packet.Packet{SrcPort: 5070, DstPort: 40000, Payload: []byte("OPTIONS sip:100@x SIP/2.0\r\n")}, SIP, true},
		{packet.Packet{SrcPort: 5070, DstPort: 40000, Payload: []byte("SIP/2.0 200 OK\r\n\r\n")}, SIP, true},
		{packet.Packet{SrcPort: 16384, DstPort: 16384, Payload: r}, RTP, true},
		{packet.Packet{SrcPort: 16385, DstPort: 16385, Payload: rtp.Report{Type: rtp.TypeRR}.Marshal()}, RTCP, true},
		{packet.Packet{SrcPort: 53, DstPort: 40000, Payload: r}, 0, false},
		{packet.Packet{SrcPort: 40000, DstPort: 5353, Payload: r}, 0, false},
		{packet.Packet{SrcPort: 40000, DstPort: 40002, Payload: r[:8]}, 0, false},
		{packet.Packet{SrcPort: 40000, DstPort: 40002, Payload: append([]byte{0x80, 50}, r[2:]...)}, 0, false},
		{packet.Packet{SrcPort: 40000, DstPort: 40002, Payload: append([]byte{0x40}, r[1:]...)}, 0, false},
		{packet.Packet{SrcPort: 40000, DstPort: 40002, Payload: []byte("GET / HTTP/1.1\r\n")}, 0, false},
	} {
		got, ok := Protocol(c.p)
		if got != c.want || ok != c.ok {
			t.Errorf("%d→%d %.20q: %d %v", c.p.SrcPort, c.p.DstPort, c.p.Payload, got, ok)
		}
	}
}

func TestCleanCall(t *testing.T) {
	l := newLab(t, "")
	cleanCall(l)
	a := l.a
	s := a.Summary()
	if s.Calls != 1 || s.Answered != 1 || s.Streams != 2 || s.RTP != 1000 || s.RTCP != 3 || s.Bad != 0 || s.Warn != 0 ||
		s.MOS < 4.3 || s.WorstMOS < 4.3 || len(s.Networks) != 1 || s.Networks[0] != "192.0.2.0/24" || s.Endpoints != 3 {
		t.Fatalf("%+v\n%+v", s, a.Findings())
	}
	if c := codes(a.Findings()); len(c) != 1 || c["plain-sip"] != 1 {
		t.Fatal(c)
	}
	calls := a.Calls()
	c := calls[0]
	if c.State != "answered" || c.From != "201" || c.To != "202" || c.PDD != 0.3 || c.Duration != 10.2 || c.Codec != "PCMU" || c.SRTP || len(c.Streams) != 2 || c.MOS < 4.3 {
		t.Fatalf("%+v", c)
	}
	st := a.Streams()
	if st[0].Lost != 0 || st[0].Jitter != 0 || st[0].Ptime != 20 || st[0].Call != "call-1" || st[0].DSCP != 46 || !st[0].RTCP || st[0].RTT != 40 || st[0].Reports != 1 || st[0].RemoteJit != 1 {
		t.Fatalf("%+v", st[0])
	}
	if st[0].SrcLabel != "201" || st[0].DstLabel != "202" {
		t.Fatalf("%+v", st[0])
	}
	d, ok := a.Call("call-1")
	if !ok || len(d.Parties) != 3 || d.Labels[1] != "OfficePBX" || len(d.Ladder) != 13 || d.Ladder[0].Label != "INVITE" || !d.Ladder[0].SDP || d.Offer == nil || d.Answered == nil ||
		d.Offer.Codecs[1] != "telephone-event/8000" || len(d.Media) != 2 || len(d.Media[0].Series) == 0 {
		t.Fatalf("%+v", d)
	}
	if _, ok := a.Call("nope"); ok {
		t.Fatal("unknown call")
	}
	eps := a.Endpoints()
	kinds := map[string]string{}
	for _, e := range eps {
		kinds[e.Addr] = e.Kind
	}
	if kinds["192.0.2.5"] != "pbx" || kinds["192.0.2.21"] != "phone" || kinds["192.0.2.22"] != "phone" {
		t.Fatal(kinds)
	}
	e, ok := a.Endpoint(netip.MustParseAddr("::ffff:192.0.2.21"))
	if !ok || e.Label != "201" || e.Requests["REGISTER"] != 2 || len(e.Calls) != 1 || len(e.Streams) != 2 || e.Packets != 500 || !e.Local {
		t.Fatalf("%+v", e)
	}
	if _, ok := a.Endpoint(netip.MustParseAddr("192.0.2.99")); ok {
		t.Fatal("unknown endpoint")
	}
	sd, ok := a.Stream(st[1].ID)
	if !ok || sd.Step != 1 || sd.Series[0].Packets == 0 {
		t.Fatalf("%+v", sd)
	}
	if _, ok := a.Stream("s99"); ok {
		t.Fatal("unknown stream")
	}
	act := a.Activity()
	if len(act.RTP) == 0 || act.RTP[5] != 100 || act.SIP[0] == 0 {
		t.Fatalf("%+v", act)
	}
}

func TestImpairments(t *testing.T) {
	l := newLab(t, "max-loss 1%\nmax-jitter 20ms\njitter-buffer 40ms\nmin-mos 4")
	l.dial(0, "wan", desk1, pbx, "198.51.100.20:5060", "201", "0215550100", m1, "198.51.100.30:20000", false, 18)
	// Out: bursts of four lost packets every 50, jitter up to 60ms, and
	// a duplicate and a reordered pair.
	out := &flow{src: m1, dst: "198.51.100.30:20000", ssrc: 7, pt: 18, seq: 65500, dscp: 46}
	l.play(out, 2.1, 1500, func(i int) bool { return i%50 >= 46 }, func(i int) float64 { return l.rng.Float64() * 0.08 })
	// In: random loss of 2%, steady timing, no DSCP.
	in := &flow{src: "198.51.100.30:20000", dst: m1, ssrc: 8, pt: 18}
	l.play(in, 2.1, 1500, func(int) bool { return l.rng.Float64() < 0.02 }, nil)
	fs := l.a.Findings()
	c := codes(fs)
	for _, code := range []string{"poor-mos", "packet-loss", "burst-loss", "high-jitter", "late-packets", "no-dscp", "missing-rtcp"} {
		if c[code] == 0 {
			t.Errorf("no %s in %v", code, c)
		}
	}
	st := l.a.Streams()
	o, i := st[0], st[1]
	if o.Expected != 1496 || o.Lost != 116 || o.Burst < 3 || o.MOS >= 3.1 || o.Codec != "G729" || o.Late == 0 {
		t.Fatalf("%+v", o)
	}
	if i.Burst > 1.5 || i.Loss < 1 || i.Loss > 3 || i.DSCP != 0 || i.Jitter > 1 {
		t.Fatalf("%+v", i)
	}
	if f := find(t, fs, "no-dscp", i.ID); f.Detail != "sent with DSCP 0, not 46" {
		t.Fatal(f.Detail)
	}
	if c["low-mos"] == 0 {
		t.Errorf("incoming stream should be below the policy: %+v", i)
	}
}

func TestReorderAndWrap(t *testing.T) {
	l := newLab(t, "")
	f := &flow{src: m1, dst: m2, ssrc: 9, seq: 65530, dscp: 46}
	l.play(f, 0, 20, nil, nil)
	// Packet 20 and 21 swapped.
	p21 := rtp.Packet{Seq: f.seq + 1, Timestamp: f.ts + 160, SSRC: 9}
	p20 := rtp.Packet{Seq: f.seq, Timestamp: f.ts, SSRC: 9}
	l.send(at(0.42), m1, m2, 46, p21.Marshal())
	l.send(at(0.43), m1, m2, 46, p20.Marshal())
	f.seq += 2
	f.ts += 320
	l.play(f, 0.44, 40, nil, nil)
	// One packet twice.
	dup := rtp.Packet{Seq: f.seq - 1, Timestamp: f.ts - 160, SSRC: 9}
	l.send(at(1.3), m1, m2, 46, dup.Marshal())
	s := l.a.Streams()[0]
	if s.Expected != 62 || s.Lost != 0 || s.OutOfOrder != 1 || s.Packets != 63 || s.Duplicates != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestOneWayMismatchAndInjection(t *testing.T) {
	l := newLab(t, "")
	l.dial(0, "nat", desk1, pbx, "203.0.113.40:5060", "201", "remote", m1, "203.0.113.40:4000", false, 8)
	out := &flow{src: m1, dst: "203.0.113.40:4000", ssrc: 21, pt: 8, dscp: 46}
	l.play(out, 2.1, 400, nil, nil)
	l.hangup(12, "nat", desk1, pbx, "203.0.113.40:5060", "201", "remote")

	l.dial(20, "mismatch", desk1, pbx, desk2, "201", "202", "192.0.2.21:16390", "192.0.2.22:16390", false, 0)
	l.play(&flow{src: "192.0.2.21:16390", dst: "192.0.2.22:16390", ssrc: 31, pt: 18, dscp: 46}, 22.1, 300, nil, nil)
	l.play(&flow{src: "192.0.2.22:16390", dst: "192.0.2.21:16390", ssrc: 32, pt: 0, dscp: 46}, 22.1, 300, nil, nil)
	// Someone else plays into desk 2 with desk 1's SSRC.
	l.play(&flow{src: "192.0.2.66:30000", dst: "192.0.2.22:16390", ssrc: 31, pt: 18, seq: 9000, dscp: 46}, 24, 60, nil, nil)
	// Desk 1 is put on hold and resumes with a new source.
	l.play(&flow{src: "192.0.2.21:16390", dst: "192.0.2.22:16390", ssrc: 33, pt: 18, dscp: 46}, 30, 100, nil, nil)
	fs := l.a.Findings()
	if f := find(t, fs, "one-way-audio", "nat"); !strings.Contains(f.Detail, "400 packets reached 203.0.113.40:4000 (remote), but nothing reached 192.0.2.21:16384 (201)") {
		t.Fatal(f.Detail)
	}
	if f := find(t, fs, "codec-mismatch", "s2"); f.Detail != "sends payload type 18 (G729) where the receiver offered PCMU/8000" {
		t.Fatal(f.Detail)
	}
	inj := find(t, fs, "rtp-injection", "s4")
	if !strings.Contains(inj.Detail, "192.0.2.66 sent 60 packets with SSRC 0x0000001f, the source of 192.0.2.21's stream") || len(inj.Hosts) != 3 {
		t.Fatal(inj)
	}
	if f := find(t, fs, "ssrc-change", "s5"); f.Detail != "SSRC changed from 0x0000001f to 0x00000021 on 192.0.2.21:16390 → 192.0.2.22:16390" {
		t.Fatal(f.Detail)
	}
	// The other direction of a one-way call.
	l2 := newLab(t, "")
	l2.dial(0, "back", desk1, pbx, desk2, "201", "202", m1, m2, false, 0)
	l2.play(&flow{src: m2, dst: m1, ssrc: 5, dscp: 46}, 2.1, 300, nil, nil)
	l2.hangup(9, "back", desk1, pbx, desk2, "201", "202")
	if f := find(t, l2.a.Findings(), "one-way-audio", "back"); !strings.HasPrefix(f.Detail, "300 packets reached 192.0.2.21:16384 (201), but nothing reached 192.0.2.22:16384 (202)") {
		t.Fatal(f.Detail)
	}
}

func TestScannerAndBruteForce(t *testing.T) {
	l := newLab(t, "")
	cleanCall(l)
	const sc = "203.0.113.99:5070"
	for i := range 12 {
		o := req("OPTIONS", "sip:"+itoa(100+i)+"@192.0.2.5", "scan-"+itoa(i), "100", itoa(100+i), 1, sip.Header{Name: "User-Agent", Value: "friendly-scanner"})
		l.sip(at(20+float64(i)*0.1), sc, pbx, o)
		l.sip(at(20.01+float64(i)*0.1), pbx, sc, resp(404, "Not Found", o))
	}
	const guesser = "203.0.113.98:5070"
	for i := range 15 {
		r := req("REGISTER", "sip:pbx", "brute", "201", "201", i+1, sip.Header{Name: "Authorization", Value: `Digest username="201", response="` + itoa(i) + `"`})
		l.sip(at(30+float64(i)*0.2), guesser, pbx, r)
		l.sip(at(30.01+float64(i)*0.2), pbx, guesser, resp(403, "Forbidden", r))
	}
	// Many extensions asked by one host without a telling user agent.
	const quiet = "203.0.113.97:5060"
	for i := range 10 {
		inv := req("INVITE", "sip:"+itoa(300+i)+"@pbx", "q-"+itoa(i), "x", itoa(300+i), 1)
		l.sip(at(40+float64(i)), quiet, pbx, inv)
	}
	fs := l.a.Findings()
	if f := find(t, fs, "sip-scanner", "203.0.113.99"); f.Detail != `calls itself "friendly-scanner" and asked for 12 extensions within 1m0s` || f.Count != 12 {
		t.Fatal(f)
	}
	if f := find(t, fs, "register-bruteforce", "203.0.113.98"); f.Detail != "sent 15 REGISTER requests with credentials and 0 were accepted" || f.Count != 15 {
		t.Fatal(f)
	}
	find(t, fs, "sip-scanner", "203.0.113.97")
	kinds := map[string]string{}
	for _, e := range l.a.Endpoints() {
		kinds[e.Addr] = e.Kind
	}
	if kinds["203.0.113.99"] != "scanner" || kinds["203.0.113.98"] != "scanner" || kinds["203.0.113.97"] != "scanner" {
		t.Fatal(kinds)
	}
	if s := l.a.Summary(); s.Calls != 11 || s.Failed != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestPolicyFindings(t *testing.T) {
	l := newLab(t, "network 192.0.2.0/24\nsip-server 192.0.2.5\nrequire srtp\nmax-setup 3s\ndscp 46")
	cleanCall(l)
	// A rogue registrar answers desk 3.
	r := req("REGISTER", "sip:rogue", "reg-203", "203", "203", 1)
	l.sip(at(1), "192.0.2.23:5060", "198.51.100.66:5060", r)
	l.sip(at(1.1), "198.51.100.66:5060", "192.0.2.23:5060", resp(200, "OK", r))
	// A slow call to the trunk that fails.
	inv := withSDP(req("INVITE", "sip:0215550199@pbx", "fail", "201", "0215550199", 1), "192.0.2.21:16400", false, 0)
	l.sip(at(50), desk1, pbx, inv)
	l.sip(at(55), pbx, desk1, resp(183, "Session Progress", inv))
	l.sip(at(58), pbx, desk1, resp(503, "Service Unavailable", inv))
	// A busy one and a cancelled one are not failures.
	busy := req("INVITE", "sip:202@pbx", "busy", "201", "202", 1)
	l.sip(at(60), desk1, pbx, busy)
	l.sip(at(60.2), pbx, desk1, resp(486, "Busy Here", busy))
	cancel := req("INVITE", "sip:202@pbx", "cancel", "201", "202", 1)
	l.sip(at(61), desk1, pbx, cancel)
	l.sip(at(62), desk1, pbx, req("CANCEL", "sip:202@pbx", "cancel", "201", "202", 1))
	l.sip(at(62.1), pbx, desk1, resp(487, "Request Terminated", cancel))
	ringing := req("INVITE", "sip:202@pbx", "ringing", "201", "202", 1)
	l.sip(at(63), desk1, pbx, ringing)
	l.sip(at(63.5), pbx, desk1, resp(180, "Ringing", ringing))
	trying := req("INVITE", "sip:202@pbx", "trying", "201", "202", 1)
	l.sip(at(64), desk1, pbx, trying)
	// Unreadable messages.
	l.send(at(70), "192.0.2.40:5060", pbx, 0, []byte("INVITE sip:x SIP/2.0\r\nno colon\r\n\r\n"))
	l.send(at(70), "192.0.2.41:16385", "192.0.2.40:16385", 0, []byte{0x81, 201, 0, 9, 0, 0, 0, 0})
	bad := req("INVITE", "sip:202@pbx", "badsdp", "201", "202", 1, sip.Header{Name: "Content-Type", Value: "application/sdp"})
	bad.Body = []byte("v=0\r\nc=IN IP4 nowhere\r\n")
	l.sip(at(71), desk1, pbx, bad)
	// A timestamp jump and a stream with the wrong mark.
	f := &flow{src: "192.0.2.24:16384", dst: "192.0.2.25:16384", ssrc: 77, dscp: 0}
	l.play(f, 80, 100, nil, nil)
	f.ts += 8000 * 5
	l.play(f, 82, 100, nil, nil)

	fs := l.a.Findings()
	c := codes(fs)
	want := map[string]int{"unknown-server": 1, "srtp-required": 1, "slow-setup": 1, "failed-call": 1, "malformed": 2, "timestamp-jump": 1, "no-dscp": 1, "plain-sip": 1}
	for code, n := range want {
		if c[code] != n {
			t.Errorf("%s: %d, want %d (%v)", code, c[code], n, c)
		}
	}
	if f := find(t, fs, "unknown-server", "198.51.100.66"); f.Detail != "answered registrations of 192.0.2.23" {
		t.Fatal(f.Detail)
	}
	if f := find(t, fs, "failed-call", "fail"); f.Detail != "ended with 503 Service Unavailable after 8.0s" {
		t.Fatal(f.Detail)
	}
	if f := find(t, fs, "slow-setup", "fail"); f.Detail != "took 5.0s from INVITE to ringing, more than 3s" {
		t.Fatal(f.Detail)
	}
	states := map[string]string{}
	for _, c := range l.a.Calls() {
		states[c.ID] = c.State
	}
	if states["busy"] != "busy" || states["cancel"] != "cancelled" || states["ringing"] != "ringing" || states["trying"] != "trying" || states["fail"] != "failed" {
		t.Fatal(states)
	}
	if s := l.a.Summary(); s.Malformed != 3 || s.Failed != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestSRTPAndEvents(t *testing.T) {
	l := newLab(t, "require srtp")
	l.dial(0, "secure", desk1, pbx, desk2, "201", "202", m1, m2, true, 96, 101)
	a := &flow{src: m1, dst: m2, ssrc: 1, pt: 96, step: 960, dscp: 46}
	l.play(a, 2.1, 200, nil, nil)
	// DTMF on the same source: its own clock, but in the same sequence.
	for i := range 5 {
		p := rtp.Packet{PayloadType: 101, Seq: a.seq, Timestamp: a.ts, SSRC: 1, Payload: []byte{1, 0, 0, 160}}
		a.seq++
		l.send(at(6.1+float64(i)*0.05), m1, m2, 46, p.Marshal())
	}
	l.play(a, 6.5, 100, nil, nil)
	if c := codes(l.a.Findings()); c["srtp-required"] != 0 || c["packet-loss"] != 0 || c["timestamp-jump"] != 0 {
		t.Fatal(c)
	}
	s := l.a.Streams()[0]
	if s.Codec != "opus" || s.Rate != 48000 || !s.Encrypted || s.Lost != 0 || s.Ptime != 20 {
		t.Fatalf("%+v", s)
	}
	if c := l.a.Calls()[0]; !c.SRTP || c.Codec != "opus" {
		t.Fatalf("%+v", c)
	}
	// A dynamic type nobody described.
	l2 := newLab(t, "")
	l2.play(&flow{src: m1, dst: m2, ssrc: 2, pt: 120, dscp: 46}, 0, 60, nil, nil)
	if s := l2.a.Streams()[0]; s.Codec != "PT 120" || s.Call != "" {
		t.Fatalf("%+v", s)
	}
}

func TestNotAStream(t *testing.T) {
	l := newLab(t, "")
	// Random datagrams that look like RTP once but never in sequence.
	for i := range 30 {
		p := rtp.Packet{Seq: uint16(i * 977), SSRC: uint32(i % 3)} //nolint:gosec // small test numbers
		l.send(at(float64(i)), "192.0.2.50:40000", "192.0.2.51:40002", 0, p.Marshal())
	}
	if s := l.a.Summary(); s.Streams != 0 || s.RTP != 0 || s.Endpoints != 0 {
		t.Fatalf("%+v", s)
	}
	if len(l.a.Streams()) != 0 || len(l.a.Activity().RTP) != 0 {
		t.Fatal("junk counted")
	}
	// A broken RTP packet is skipped.
	l.send(at(40), "192.0.2.50:40000", "192.0.2.51:40002", 0, []byte{0x90, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1})
}

func TestLimits(t *testing.T) {
	l := newLab(t, "", func(o *Options) {
		o.MaxStreams, o.MaxCalls, o.MaxEndpoints, o.MaxFindings, o.MaxSeconds = 2, 1, 3, 1, 10
	})
	cleanCall(l)
	l.play(&flow{src: "192.0.2.30:20000", dst: "192.0.2.31:20000", ssrc: 3}, 20, 10, nil, nil)
	l.dial(30, "second", desk1, pbx, desk2, "201", "202", m1, m2, false, 0)
	l.sip(at(40), "192.0.2.77:5060", pbx, req("OPTIONS", "sip:pbx", "o", "a", "b", 1))
	l.send(at(41), desk1, pbx, 0, []byte("SIP/2.0 x\r\n\r\n"))
	s := l.a.Summary()
	if s.Streams != 2 || s.Dropped != 10 || s.Calls != 1 || s.Endpoints != 3 || len(l.a.Findings()) != 1 {
		t.Fatalf("%+v", s)
	}
	// Timelines merge as a capture grows long.
	var tl timeline
	for i := range 1300 {
		tl.at(t0.Add(time.Duration(i)*time.Second), 86400).packets++
	}
	if tl.step != 4 || len(tl.buckets) != 325 || tl.buckets[0].packets != 4 {
		t.Fatalf("%d %d", tl.step, len(tl.buckets))
	}
	if b := tl.at(t0.Add(-time.Hour), 10); b != &tl.buckets[0] {
		t.Fatal("before the start is the first step")
	}
}

func TestLearn(t *testing.T) {
	l := newLab(t, "")
	cleanCall(l)
	d := l.a.Learn()
	p := d.Policy
	if len(p.Networks) != 1 || len(p.SIPServers) != 1 || p.SIPServers[0].String() != "192.0.2.5" || p.DSCP != 46 || p.RequireSRTP || len(d.Skipped) != 0 {
		t.Fatalf("%+v %+v", p, d.Skipped)
	}
	// A registrar that guesses passwords is not learned; mixed marks and
	// mixed SRTP are reported.
	l.sip(at(20), "192.0.2.23:5060", "203.0.113.98:5060", req("REGISTER", "sip:x", "r", "203", "203", 1))
	l.sip(at(20.1), "203.0.113.98:5060", "192.0.2.23:5060", resp(200, "OK", req("REGISTER", "sip:x", "r", "203", "203", 1)))
	for i := range 12 {
		l.sip(at(21+float64(i)), "203.0.113.98:5060", pbx, req("REGISTER", "sip:pbx", "b", "201", "201", i, sip.Header{Name: "Authorization", Value: "Digest"}))
	}
	l.dial(40, "sec", desk1, pbx, desk2, "201", "202", "192.0.2.21:17000", "192.0.2.22:17000", true, 0)
	l.play(&flow{src: "192.0.2.21:17000", dst: "192.0.2.22:17000", ssrc: 50, dscp: 34}, 42, 100, nil, nil)
	d = l.a.Learn()
	skipped := map[string]bool{}
	for _, s := range d.Skipped {
		skipped[s.Subject] = true
	}
	if !skipped["203.0.113.98"] || !skipped["require srtp"] || !skipped["dscp"] || d.Policy.DSCP != 0 || len(d.Policy.SIPServers) != 1 {
		t.Fatalf("%+v %+v", d.Policy, d.Skipped)
	}
	// Unmarked voice everywhere.
	l2 := newLab(t, "network 192.0.2.0/24")
	l2.play(&flow{src: m1, dst: m2, ssrc: 1}, 0, 60, nil, nil)
	if d := l2.a.Learn(); len(d.Skipped) != 1 || d.Skipped[0].Reason != "no voice stream was marked" || len(d.Policy.Networks) != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestNetworksWithoutRegistrations(t *testing.T) {
	l := newLab(t, "")
	l.dial(0, "c", desk1, pbx, desk2, "201", "202", m1, m2, false, 0)
	if n := l.a.Summary().Networks; len(n) != 1 || n[0] != "192.0.2.0/24" {
		t.Fatal(n)
	}
	l6 := newLab(t, "")
	l6.sip(at(0), "[2001:db8:1::21]:5060", "[2001:db8:1::5]:5060", req("OPTIONS", "sip:pbx", "o", "a", "b", 1))
	if n := l6.a.Summary().Networks; len(n) != 1 || n[0] != "2001:db8:1::/64" {
		t.Fatal(n)
	}
}

func TestHelpers(t *testing.T) {
	if itoa(0) != "0" || itoa(503) != "503" || plural(1, "call") != "1 call" || plural(2, "call") != "2 calls" {
		t.Fatal("helpers")
	}
	if Rank("bad") != 3 || Rank("warn") != 2 || Rank("info") != 1 || Rank("") != 0 {
		t.Fatal("rank")
	}
	if CheckFor("poor-mos").Level != Bad || catalogIndex("nope") != len(Checks) {
		t.Fatal("catalog")
	}
	if median(nil) != 0 || median([]float64{3, 1, 2}) != 2 || ratio(1, 0) != 0 {
		t.Fatal("median")
	}
	if protoOf(&call{}) != "RTP/AVP" || protoOf(&call{offer: &sip.Media{Proto: "RTP/SAVP"}}) != "RTP/SAVP" {
		t.Fatal("proto")
	}
	if mediaView(nil) != nil || since(time.Time{}, t0) != 0 {
		t.Fatal("views")
	}
	if label(&endpoint{addr: netip.MustParseAddr("192.0.2.9"), agents: []string{"Grandstream GXP2170 1.0"}}) != "Grandstream" {
		t.Fatal("label")
	}
}
