// Package demo writes a made-up capture for trying jitterbug without one
// of one's own: five minutes of an office's telephony, seen from a switch
// port that mirrors the voice VLAN and the uplink. Desk phones register
// with the PBX and call each other with SRTP; calls to the outside go
// through a trunk provider as plain RTP. Along the way: a call over a
// congested uplink loses packets in bursts, another suffers jitter, an
// inbound call has audio one way only, a softphone sends unmarked media
// in the wrong codec and no RTCP, a trunk call fails after a slow setup, a
// phone resumes from hold with a new source and its clock jumps, a desk
// phone registers with a server nobody knows, a host on the LAN plays
// audio into a call, and a scanner on the internet sweeps extensions and
// guesses a password. Policy is what the office means to allow. Every
// address is from the documentation ranges (192.0.2.0/24,
// 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32).
package demo

import (
	"context"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/netip"
	"sort"
	"time"

	"github.com/betulaydurmuss/jitterbug/internal/packet"
	"github.com/betulaydurmuss/jitterbug/internal/pcap"
	"github.com/betulaydurmuss/jitterbug/internal/rtp"
	"github.com/betulaydurmuss/jitterbug/internal/sip"
)

// Start is when the demo capture begins.
var Start = time.Date(2026, 11, 19, 14, 0, 0, 0, time.UTC)

// Length is how long the demo capture runs.
const Length = 300 * time.Second

// Policy is what the demo office means to allow.
const Policy = `# The office and its voice VLAN.
network 192.0.2.0/24

# The PBX and the trunk provider's border controller.
sip-server 192.0.2.5 198.51.100.20

# What a good call looks like here.
min-mos 3.6
max-jitter 20ms
max-loss 1%
jitter-buffer 60ms
max-setup 4s

# Voice is marked expedited forwarding, and media is encrypted.
dscp 46
require srtp
`

// Frame is one Ethernet frame of the demo capture.
type Frame struct {
	At   time.Duration
	Data []byte
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// The hosts of the office and beyond.
var (
	pbx      = ap("192.0.2.5:5060")
	trunk    = ap("198.51.100.20:5060")
	trunkRTP = "198.51.100.21"
	rogue    = ap("198.51.100.66:5060")
	injector = "192.0.2.66"
	scanner  = ap("203.0.113.99:5070")
	intercom = ap("192.0.2.40:5060")
)

type phone struct {
	sip   netip.AddrPort
	user  string
	agent string
}

func desk(n int) phone {
	return phone{ap(fmt.Sprintf("192.0.2.%d:5060", n)), fmt.Sprint(180 + n), "DeskPhone/4.2"}
}

var softphone = phone{ap("192.0.2.30:5060"), "230", "Softphone/2.1"}

const (
	pbxAgent   = "OfficePBX/18.4"
	trunkAgent = "CarrierSBC/7"
)

type gen struct {
	rng    *rand.Rand
	frames []Frame
}

func (g *gen) send(at time.Duration, src, dst netip.AddrPort, dscp uint8, payload []byte) {
	if at < 0 || at >= Length {
		return
	}
	g.frames = append(g.frames, Frame{At: at, Data: packet.Ethernet(packet.Spec{Src: src, Dst: dst, DSCP: dscp, Payload: payload})})
}

func sec(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }

func (g *gen) sip(at float64, src, dst netip.AddrPort, m sip.Message) {
	g.send(sec(at), src, dst, 24, m.Marshal())
}

func header(name, value string) sip.Header { return sip.Header{Name: name, Value: value} }

func request(method, id, from, to string, cseq int, agent string) sip.Message {
	return sip.Message{Method: method, URI: "sip:" + to + "@192.0.2.5", Headers: []sip.Header{
		header("Via", "SIP/2.0/UDP 192.0.2.5;branch=z9hG4bK-"+id+"-"+fmt.Sprint(cseq)),
		header("From", "<sip:"+from+"@192.0.2.5>;tag="+id),
		header("To", "<sip:"+to+"@192.0.2.5>"),
		header("Call-ID", id),
		header("CSeq", fmt.Sprint(cseq)+" "+method),
		header("User-Agent", agent),
	}}
}

func reply(status int, reason string, r sip.Message, agent string) sip.Message {
	var h []sip.Header
	for _, x := range r.Headers {
		if x.Name != "User-Agent" && x.Name != "Content-Type" && x.Name != "Authorization" {
			h = append(h, x)
		}
	}
	return sip.Message{Status: status, Reason: reason, Headers: append(h, header("Server", agent))}
}

var codecs = map[uint8]string{0: "PCMU/8000", 8: "PCMA/8000", 18: "G729/8000", 9: "G722/8000", 101: "telephone-event/8000"}

func withSDP(m sip.Message, media string, secure bool, pts ...uint8) sip.Message {
	ep := ap(media)
	md := sip.Media{Kind: "audio", Addr: ep.Addr(), Port: ep.Port(), Proto: "RTP/AVP", Types: map[uint8]string{}, Order: pts, Direction: "sendrecv", Ptime: 20}
	if secure {
		md.Proto = "RTP/SAVP"
		md.Crypto = true
	}
	for _, pt := range pts {
		md.Types[pt] = codecs[pt]
	}
	m.Headers = append(m.Headers, header("Content-Type", "application/sdp"))
	m.Body = md.Marshal("- " + fmt.Sprint(len(media)) + " 1 IN IP4 " + ep.Addr().String())
	return m
}

// register is a phone's registration: a challenge, then credentials.
func (g *gen) register(at float64, p phone, server netip.AddrPort, agent string) {
	id := "reg-" + p.user
	r := request("REGISTER", id, p.user, p.user, 1, p.agent)
	g.sip(at, p.sip, server, r)
	ch := reply(401, "Unauthorized", r, agent)
	ch.Headers = append(ch.Headers, header("WWW-Authenticate", `Digest realm="office", nonce="`+id+`"`))
	g.sip(at+0.004, server, p.sip, ch)
	r2 := request("REGISTER", id, p.user, p.user, 2, p.agent)
	r2.Headers = append(r2.Headers, header("Authorization", `Digest username="`+p.user+`", realm="office"`))
	g.sip(at+0.03, p.sip, server, r2)
	g.sip(at+0.034, server, p.sip, reply(200, "OK", r2, agent))
}

// leg describes one side of a call.
type leg struct {
	sip   netip.AddrPort
	user  string
	agent string
	media string
}

func (p phone) leg(port int) leg {
	return leg{p.sip, p.user, p.agent, fmt.Sprintf("%s:%d", p.sip.Addr(), port)}
}

func trunkLeg(number string, port int) leg {
	return leg{trunk, number, trunkAgent, fmt.Sprintf("%s:%d", trunkRTP, port)}
}

// setup is the signalling of a call through the PBX. ring and answer are
// seconds after the INVITE; answer 0 means it is not answered and status
// ends it instead.
type setup struct {
	id             string
	at             float64
	from, to       leg
	secure         bool
	offer, answer  []uint8
	ring, pickup   float64
	status         int
	reason         string
	hangup         float64
	provisional    int
	provisionalMsg string
}

func (g *gen) call(c setup) {
	inv := withSDP(request("INVITE", c.id, c.from.user, c.to.user, 1, c.from.agent), c.from.media, c.secure, c.offer...)
	g.sip(c.at, c.from.sip, pbx, inv)
	g.sip(c.at+0.003, pbx, c.from.sip, reply(100, "Trying", inv, pbxAgent))
	fwd := inv
	fwd.Headers = append([]sip.Header{}, inv.Headers...)
	g.sip(c.at+0.008, pbx, c.to.sip, fwd)
	prov, provMsg := 180, "Ringing"
	if c.provisional != 0 {
		prov, provMsg = c.provisional, c.provisionalMsg
	}
	if c.ring > 0 {
		g.sip(c.at+c.ring, c.to.sip, pbx, reply(prov, provMsg, inv, c.to.agent))
		g.sip(c.at+c.ring+0.002, pbx, c.from.sip, reply(prov, provMsg, inv, pbxAgent))
	}
	if c.pickup == 0 {
		end := c.at + c.ring + 2
		if c.hangup > 0 {
			end = c.at + c.hangup
		}
		g.sip(end, c.to.sip, pbx, reply(c.status, c.reason, inv, c.to.agent))
		g.sip(end+0.002, pbx, c.from.sip, reply(c.status, c.reason, inv, pbxAgent))
		ack := request("ACK", c.id, c.from.user, c.to.user, 1, c.from.agent)
		g.sip(end+0.01, c.from.sip, pbx, ack)
		return
	}
	ok := withSDP(reply(200, "OK", inv, c.to.agent), c.to.media, c.secure, c.answer...)
	g.sip(c.at+c.pickup, c.to.sip, pbx, ok)
	g.sip(c.at+c.pickup+0.002, pbx, c.from.sip, ok)
	ack := request("ACK", c.id, c.from.user, c.to.user, 1, c.from.agent)
	g.sip(c.at+c.pickup+0.02, c.from.sip, pbx, ack)
	g.sip(c.at+c.pickup+0.022, pbx, c.to.sip, ack)
	bye := request("BYE", c.id, c.from.user, c.to.user, 2, c.from.agent)
	end := c.at + c.hangup
	g.sip(end, c.from.sip, pbx, bye)
	g.sip(end+0.002, pbx, c.to.sip, bye)
	g.sip(end+0.03, c.to.sip, pbx, reply(200, "OK", bye, c.to.agent))
	g.sip(end+0.032, pbx, c.from.sip, reply(200, "OK", bye, pbxAgent))
}

// path is what the network does to one direction of media.
type path struct {
	// lose says whether packet i is lost.
	lose func(i int) bool
	// delay is how late packet i arrives, beyond its 20ms slot.
	delay func(i int) float64
	// dscp marks the packets; rtcp sends a report every five seconds.
	dscp uint8
	rtcp bool
}

type stream struct {
	src, dst string
	ssrc     uint32
	pt       uint8
	seq      uint16
	ts       uint32
	size     int
	started  bool
}

var payloadSize = map[uint8]int{0: 160, 8: 160, 9: 160, 18: 20}

// play sends n packets of 20ms from start, with an RTCP sender report
// every five seconds and the receiver report the other side answers it
// with.
func (g *gen) play(s *stream, start float64, n int, p path) {
	if s.size == 0 {
		s.size = payloadSize[s.pt]
	}
	src, dst := ap(s.src), ap(s.dst)
	rtcpSrc := netip.AddrPortFrom(src.Addr(), src.Port()+1)
	rtcpDst := netip.AddrPortFrom(dst.Addr(), dst.Port()+1)
	// What the receiver reports: losses since the last report, all of
	// them, and its jitter estimate in timestamp units.
	sent, lostWin, lostAll := uint32(0), 0, 0
	jitter, lastDelay := 0.0, 0.0
	for i := range n {
		pk := rtp.Packet{Marker: !s.started, PayloadType: s.pt, Seq: s.seq, Timestamp: s.ts, SSRC: s.ssrc, Payload: make([]byte, s.size)}
		s.started = true
		s.seq++
		s.ts += 160
		at := start + float64(i)*0.02
		if p.rtcp && i > 0 && i%250 == 0 {
			ntp := uint64(Start.Add(sec(at)).Unix()+2208988800)<<32 | uint64(i)                                                     //nolint:gosec // NTP seconds of the demo date
			sr := rtp.Report{Type: rtp.TypeSR, SSRC: s.ssrc, NTP: ntp, RTPTime: s.ts, Packets: sent, Octets: sent * uint32(s.size)} //nolint:gosec // small sizes
			sdes := rtp.Report{Type: rtp.TypeSDES, SSRC: s.ssrc, CNAME: fmt.Sprintf("%x@%s", s.ssrc, src.Addr())}
			g.send(sec(at), rtcpSrc, rtcpDst, p.dscp, rtp.Compound(sr, sdes))
			block := rtp.Block{SSRC: s.ssrc, FractionLost: uint8(min(255, lostWin*256/250)), Lost: int32(lostAll), Highest: uint32(s.seq), //nolint:gosec // bounded counts
				Jitter: uint32(jitter * 8000), LSR: uint32(ntp >> 16), DLSR: 65536 / 20} //nolint:gosec // middle bits
			rr := rtp.Report{Type: rtp.TypeRR, SSRC: s.ssrc ^ 0xffff, Blocks: []rtp.Block{block}}
			g.send(sec(at+0.05+0.03), rtcpDst, rtcpSrc, p.dscp, rtp.Compound(rr))
			lostWin = 0
		}
		if p.lose != nil && p.lose(i) {
			lostWin++
			lostAll++
			continue
		}
		sent++
		d := 0.0
		if p.delay != nil {
			d = p.delay(i)
		}
		jitter += (math.Abs(d-lastDelay) - jitter) / 16
		lastDelay = d
		g.send(sec(at+d), src, dst, p.dscp, pk.Marshal())
	}
}

var clean = path{dscp: 46, rtcp: true}

// Frames returns the demo capture, sorted by time. It is the same on
// every call.
func Frames() []Frame {
	g := &gen{rng: rand.New(rand.NewPCG(5060, 16384))} //nolint:gosec // a fixed demo, not secrets
	g.registrations()
	g.calls()
	g.attacks()
	g.noiseTraffic()
	sort.SliceStable(g.frames, func(i, j int) bool { return g.frames[i].At < g.frames[j].At })
	return g.frames
}

func (g *gen) registrations() {
	for i, n := range []int{21, 22, 23, 24, 25, 26, 28} {
		g.register(1+float64(i)*0.7, desk(n), pbx, pbxAgent)
	}
	g.register(6.5, softphone, pbx, pbxAgent)
	// Desk 27 was given the wrong registrar.
	g.register(7, desk(27), rogue, "Asterisk PBX 1.6")
	// Phones keep in touch with the PBX.
	for at := 30.0; at < 300; at += 60 {
		for i, n := range []int{21, 22, 23, 24} {
			o := request("OPTIONS", fmt.Sprintf("ka-%d-%d", n, int(at)), "pbx", desk(n).user, 1, pbxAgent)
			g.sip(at+float64(i)*0.2, pbx, desk(n).sip, o)
			g.sip(at+float64(i)*0.2+0.01, desk(n).sip, pbx, reply(200, "OK", o, desk(n).agent))
		}
	}
}

func (g *gen) calls() {
	// 1. Desk 201 calls 202 with SRTP; someone on the LAN plays into it.
	a1, b1 := desk(21).leg(16384), desk(22).leg(16384)
	g.call(setup{id: "7f3a91c2@192.0.2.21", at: 10, from: a1, to: b1, secure: true, offer: []uint8{0, 8, 101}, answer: []uint8{0, 101}, ring: 0.18, pickup: 3.2, hangup: 58})
	g.play(&stream{src: a1.media, dst: b1.media, ssrc: 0x5e1a2201, pt: 0}, 13.3, 2700, clean)
	g.play(&stream{src: b1.media, dst: a1.media, ssrc: 0x5e1a2202, pt: 0}, 13.3, 2700, clean)
	g.play(&stream{src: injector + ":31000", dst: b1.media, ssrc: 0x5e1a2201, pt: 0, seq: 40000, ts: 9000000}, 40, 250, path{dscp: 46})

	// 2. Desk 203 calls a customer through the trunk: jitter on the way
	// back, and some loss.
	a2, b2 := desk(23).leg(16384), trunkLeg("02079460123", 20002)
	g.call(setup{id: "b81c0e44@192.0.2.23", at: 20, from: a2, to: b2, offer: []uint8{18, 0, 101}, answer: []uint8{18, 101}, ring: 1.4, pickup: 6, hangup: 76})
	g.play(&stream{src: a2.media, dst: b2.media, ssrc: 0x6b230001, pt: 18}, 26.1, 3450, clean)
	g.play(&stream{src: b2.media, dst: a2.media, ssrc: 0x0c4a7710, pt: 18}, 26.1, 3450, path{dscp: 46, rtcp: true,
		lose:  func(int) bool { return g.rng.Float64() < 0.004 },
		delay: func(int) float64 { return g.rng.Float64() * g.rng.Float64() * 0.3 }})

	// 3. Desk 204 calls over the congested uplink: losses in bursts and
	// packets too late to play.
	a3, b3 := desk(24).leg(16384), trunkLeg("03069990142", 20010)
	burst := 0
	g.call(setup{id: "c4e02d19@192.0.2.24", at: 42, from: a3, to: b3, offer: []uint8{0, 8, 101}, answer: []uint8{0, 101}, ring: 0.9, pickup: 4.5, hangup: 57})
	g.play(&stream{src: a3.media, dst: b3.media, ssrc: 0x6b240001, pt: 0}, 46.6, 2600, path{dscp: 46, rtcp: true,
		lose: func(int) bool {
			if burst > 0 {
				burst--
				return true
			}
			if g.rng.Float64() < 0.007 {
				burst = 3 + g.rng.IntN(6)
				return true
			}
			return false
		},
		delay: func(i int) float64 {
			// The uplink queue fills and drains in waves while it is
			// congested.
			q := 0.0
			if (i/400)%2 == 1 {
				q = 0.04 * (1 - math.Cos(float64(i%400)*math.Pi/100))
			}
			return q + g.rng.Float64()*0.004
		}})
	g.play(&stream{src: b3.media, dst: a3.media, ssrc: 0x0c4a8820, pt: 0}, 46.6, 2600, path{dscp: 46, rtcp: true,
		delay: func(int) float64 { return g.rng.Float64() * 0.012 }})

	// 4. A customer calls desk 205; the provider's media never gets back
	// through the firewall.
	a4, b4 := trunkLeg("02079460555", 20020), desk(25).leg(16384)
	g.call(setup{id: "9d00a1f7@198.51.100.20", at: 75, from: a4, to: b4, offer: []uint8{8, 0, 101}, answer: []uint8{8, 101}, ring: 0.2, pickup: 5.1, hangup: 26})
	g.play(&stream{src: b4.media, dst: a4.media, ssrc: 0x6b250001, pt: 8}, 80.2, 1040, clean)

	// 5. Desk 206 calls the softphone: it agrees to PCMA but sends PCMU,
	// unmarked, without RTCP, and without SRTP.
	a5, b5 := desk(26).leg(16384), softphone.leg(50000)
	g.call(setup{id: "e5b77c30@192.0.2.26", at: 100, from: a5, to: b5, offer: []uint8{8, 101}, answer: []uint8{8, 101}, ring: 0.4, pickup: 2.6, hangup: 44})
	g.play(&stream{src: a5.media, dst: b5.media, ssrc: 0x6b260001, pt: 8}, 102.7, 2050, clean)
	g.play(&stream{src: b5.media, dst: a5.media, ssrc: 0x2f00aa01, pt: 0}, 102.7, 2050, path{dscp: 0})

	// 6. Desk 208 calls out; the trunk takes six seconds to ring and then
	// gives up.
	a6, b6 := desk(28).leg(16384), trunkLeg("04045550199", 20030)
	g.call(setup{id: "0a6f1b82@192.0.2.28", at: 150, from: a6, to: b6, offer: []uint8{18, 0}, ring: 6.1, provisional: 183, provisionalMsg: "Session Progress", status: 503, reason: "Service Unavailable", hangup: 9.4})

	// 7. Desk 202 calls 201, who is busy on call 1... and a later caller
	// gives up.
	g.call(setup{id: "11ce93a0@192.0.2.22", at: 172, from: desk(22).leg(16390), to: desk(21).leg(16390), offer: []uint8{0}, status: 486, reason: "Busy Here", hangup: 0.4})

	// 8. Desk 206 calls 202 with SRTP, puts the call on hold and resumes
	// with a new source; 202's clock jumps once.
	a8, b8 := desk(26).leg(16392), desk(22).leg(16392)
	g.call(setup{id: "4b5d2e61@192.0.2.26", at: 200, from: a8, to: b8, secure: true, offer: []uint8{9, 0, 101}, answer: []uint8{9, 101}, ring: 0.2, pickup: 2.4, hangup: 70})
	s8a := &stream{src: a8.media, dst: b8.media, ssrc: 0x6b260002, pt: 9}
	g.play(s8a, 202.5, 1200, clean)
	g.play(&stream{src: a8.media, dst: b8.media, ssrc: 0x6b260003, pt: 9}, 230, 1950, clean)
	s8b := &stream{src: b8.media, dst: a8.media, ssrc: 0x5e1a2203, pt: 9}
	g.play(s8b, 202.5, 2000, clean)
	s8b.ts += 8000 * 30
	g.play(s8b, 242.5, 1350, clean)
}

func (g *gen) attacks() {
	// A scanner sweeps extensions from the internet.
	for i := range 40 {
		ext := fmt.Sprint(100 + i*5)
		o := request("OPTIONS", fmt.Sprintf("sv-%d", i), "100", ext, 1, "friendly-scanner")
		at := 120 + float64(i)*0.25
		g.sip(at, scanner, pbx, o)
		g.sip(at+0.002, pbx, scanner, reply(404, "Not Found", o, pbxAgent))
	}
	// Then guesses 201's password.
	for i := range 24 {
		r := request("REGISTER", "sv-reg", "201", "201", i+1, "friendly-scanner")
		r.Headers = append(r.Headers, header("Authorization", fmt.Sprintf(`Digest username="201", realm="office", response="%032x"`, i)))
		at := 135 + float64(i)*0.6
		g.sip(at, scanner, pbx, r)
		g.sip(at+0.003, pbx, scanner, reply(403, "Forbidden", r, pbxAgent))
	}
	// An intercom whose firmware writes broken SIP.
	for i := range 3 {
		g.send(sec(90+float64(i)*60), intercom, pbx, 24, []byte("NOTIFY sip:pbx SIP/2.0\r\nEvent dialog\r\n\r\n"))
	}
	g.send(sec(95), ap("192.0.2.40:16385"), ap("192.0.2.5:16385"), 46, []byte{0x81, 200, 0, 40, 1, 2, 3, 4})
}

// noiseTraffic is other UDP on the same mirror port, which jitterbug
// skips.
func (g *gen) noiseTraffic() {
	for i := range 30 {
		at := sec(float64(i)*10 + 0.7)
		q := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.21"), uint16(50000+i)) //nolint:gosec // small
		resolver := ap("192.0.2.1:53")
		g.send(at, q, resolver, 0, []byte("query "+fmt.Sprint(i)))
		g.send(at+2*time.Millisecond, resolver, q, 0, []byte("answer "+fmt.Sprint(i)))
	}
}

// WritePcap writes the demo capture as a classic pcap file and returns the
// number of frames written.
func WritePcap(w io.Writer) (int, error) {
	pw, err := pcap.NewWriter(w, pcap.LinkEthernet)
	if err != nil {
		return 0, err
	}
	frames := Frames()
	for _, f := range frames {
		if err := pw.Write(Start.Add(f.At), f.Data); err != nil {
			return 0, err
		}
	}
	return len(frames), nil
}

// Replay hands the demo frames to fn in step with a host running speed
// times faster than real time, returning after the last frame or when ctx
// is done. It is the live source for the panel's demo mode.
func Replay(ctx context.Context, speed float64, fn func(pcap.Packet)) {
	if speed <= 0 {
		speed = 1
	}
	begin := time.Now()
	for _, f := range Frames() {
		due := begin.Add(time.Duration(float64(f.At) / speed))
		if wait := time.Until(due); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		fn(pcap.Packet{Time: Start.Add(f.At), Data: f.Data, OrigLen: len(f.Data), Link: pcap.LinkEthernet})
	}
}
