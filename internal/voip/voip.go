// Package voip is the engine: it follows SIP calls, measures every RTP
// stream (loss, jitter, late packets, bursts and the E-model score), reads
// what RTCP reports say, ties streams to calls through SDP, and raises
// findings.
package voip

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/betulaydurmuss/jitterbug/internal/packet"
	"github.com/betulaydurmuss/jitterbug/internal/policy"
	"github.com/betulaydurmuss/jitterbug/internal/rtp"
	"github.com/betulaydurmuss/jitterbug/internal/sip"
)

// Protocols a datagram can carry.
const (
	SIP = iota
	RTP
	RTCP
)

// ProtocolNames names the protocols.
var ProtocolNames = []string{"sip", "rtp", "rtcp"}

// Options tune the auditor.
type Options struct {
	Policy *policy.Policy
	// StreamMin is how many packets in sequence make a run of datagrams
	// an RTP stream.
	StreamMin int
	// ScanUsers distinct extensions asked for within ScanWindow make a
	// scanner; BruteFails refused registrations make a password guesser.
	ScanUsers  int
	ScanWindow time.Duration
	BruteFails int
	// Limits on what is kept.
	MaxStreams, MaxCalls, MaxEndpoints, MaxFindings int
	// MaxSeconds bounds how far into a capture timelines reach.
	MaxSeconds int
}

// DefaultOptions are the settings the commands use.
func DefaultOptions() Options {
	return Options{
		StreamMin: 4, ScanUsers: 10, ScanWindow: time.Minute, BruteFails: 10,
		MaxStreams: 4096, MaxCalls: 4096, MaxEndpoints: 4096, MaxFindings: 2048, MaxSeconds: 86400,
	}
}

// Check reports the first option that cannot work.
func (o Options) Check() error {
	switch {
	case o.StreamMin < 2:
		return errors.New("stream minimum must be at least 2")
	case o.ScanUsers < 2 || o.ScanWindow <= 0 || o.BruteFails < 2:
		return errors.New("scan and brute-force thresholds must be at least 2 and the window positive")
	case o.MaxStreams < 1 || o.MaxCalls < 1 || o.MaxEndpoints < 1 || o.MaxFindings < 1 || o.MaxSeconds < 1:
		return errors.New("maximums must be positive")
	}
	return nil
}

// Finding is one problem, about a call, a stream, an endpoint or the
// network.
type Finding struct {
	Code    string    `json:"code"`
	Level   string    `json:"level"`
	Title   string    `json:"title"`
	Kind    string    `json:"kind"`
	Subject string    `json:"subject"`
	Label   string    `json:"label"`
	Detail  string    `json:"detail"`
	Hosts   []string  `json:"hosts"`
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

// timeline counts by the second, merging neighbours as it grows so it
// never holds more than maxBuckets.
type timeline struct {
	start   time.Time
	step    int
	buckets []bucket
}

type bucket struct {
	packets, lost, late int
	jitter              float64
	n                   int
	proto               [3]int
}

const maxBuckets = 600

func (t *timeline) at(ts time.Time, limit int) *bucket {
	if t.step == 0 {
		t.start, t.step = ts, 1
	}
	sec := int(ts.Sub(t.start) / time.Second)
	sec = max(0, min(sec, limit))
	i := sec / t.step
	for i >= maxBuckets {
		merged := make([]bucket, 0, maxBuckets)
		for j := 0; j < len(t.buckets); j += 2 {
			b := t.buckets[j]
			if j+1 < len(t.buckets) {
				c := t.buckets[j+1]
				b.packets += c.packets
				b.lost += c.lost
				b.late += c.late
				b.jitter += c.jitter
				b.n += c.n
				for k := range b.proto {
					b.proto[k] += c.proto[k]
				}
			}
			merged = append(merged, b)
		}
		t.buckets = merged
		t.step *= 2
		i = sec / t.step
	}
	for len(t.buckets) <= i {
		t.buckets = append(t.buckets, bucket{})
	}
	return &t.buckets[i]
}

type streamKey struct {
	ssrc     uint32
	src, dst netip.AddrPort
}

type stream struct {
	key        streamKey
	idx        int
	pt         uint8
	types      map[uint8]int
	first      time.Time
	last       time.Time
	packets    int
	bytes      int
	run        int
	confirmed  bool
	baseSeq    uint32
	maxSeq     uint32 // extended
	lastSeq    uint16
	seen       [1024]uint32
	dup, ooo   int
	transit    float64
	hasTransit bool
	jitter     float64
	jitterSum  float64
	jitterN    int
	maxJitter  float64
	minTransit float64
	late       int
	lastTS     uint32
	lastArr    time.Time
	maxDelta   time.Duration
	tsStep     uint32
	tsJumps    int
	jumpAt     time.Time
	markers    int
	dscp       map[uint8]int
	// Loss transitions for the burst ratio: received after received,
	// lost after received, lost after lost, received after lost.
	rr, rl, ll, lr int
	series         timeline
	// What receivers reported about this source in RTCP.
	reports    int
	remoteLost int32
	remoteJit  uint32
	rtt        []float64
	// Sender reports sent for this source, by NTP middle, with when the
	// capture saw them.
	srs map[uint32]time.Time
	// rtcp counts reports this source sent.
	rtcp int
}

type signal struct {
	at       time.Time
	from, to netip.AddrPort
	label    string
	sdp      bool
}

type call struct {
	id         string
	from, to   string
	caller     netip.Addr
	invite     time.Time
	ringing    time.Time
	answer     time.Time
	end        time.Time
	status     int
	reason     string
	cancelled  bool
	bye        bool
	agents     []string
	signals    []signal
	messages   int
	offer      *sip.Media
	answerSDP  *sip.Media
	inviteFrom map[netip.Addr]bool
	inviteTo   map[netip.Addr]bool
}

type media struct {
	call  *call
	m     sip.Media
	offer bool
}

type endpoint struct {
	addr      netip.Addr
	agents    []string
	users     []string
	registers int
	sipSent   int
	sipGot    int
	requests  map[string]int
	// asked keeps recent requests: when, and the user asked for.
	asked       []ask
	scanMax     int
	scanAt      time.Time
	authTries   int
	authOK      int
	authFirst   time.Time
	authLast    time.Time
	regOK       bool // a REGISTER of this host was accepted
	answeredReg map[netip.Addr]int
	// called and calling are the users INVITEs to and from this address
	// named: one phone has one, a trunk or a server many.
	called    []string
	calling   []string
	malformed int
	first     time.Time
	last      time.Time
}

type ask struct {
	at   time.Time
	user string
}

// Auditor gathers what one capture says. It is not safe for concurrent
// use; capture.Capture guards it.
type Auditor struct {
	opts      Options
	limits    policy.Limits
	start     time.Time
	end       time.Time
	counts    [3]int
	bytes     int
	malformed int
	dropped   int
	streams   map[streamKey]*stream
	order     []*stream
	calls     map[string]*call
	callOrder []*call
	media     map[netip.AddrPort]*media
	endpoints map[netip.Addr]*endpoint
	activity  timeline
	sent      map[uint32]int // RTCP sender SSRCs
}

// New returns an empty auditor.
func New(opt Options) *Auditor {
	return &Auditor{
		opts: opt, limits: opt.Policy.Limits(),
		streams: map[streamKey]*stream{}, calls: map[string]*call{}, media: map[netip.AddrPort]*media{},
		endpoints: map[netip.Addr]*endpoint{}, sent: map[uint32]int{},
	}
}

// ports RTP is never found on: other protocols that happen to look like
// it.
var notMedia = map[uint16]bool{53: true, 67: true, 68: true, 123: true, 137: true, 138: true, 161: true, 443: true, 500: true, 1900: true, 4500: true, 5353: true, 5355: true}

// Protocol says which protocol a datagram is, if it looks like one this
// package reads.
func Protocol(p packet.Packet) (int, bool) {
	b := p.Payload
	if p.SrcPort == sip.Port || p.DstPort == sip.Port || looksSIP(b) {
		return SIP, true
	}
	if p.SrcPort < 1024 || p.DstPort < 1024 || notMedia[p.SrcPort] || notMedia[p.DstPort] {
		return 0, false
	}
	if rtp.IsRTCP(b) {
		return RTCP, true
	}
	if len(b) < 12 || b[0]>>6 != 2 {
		return 0, false
	}
	pt := b[1] & 0x7f
	if pt > 34 && pt < 96 {
		return 0, false
	}
	return RTP, true
}

func looksSIP(b []byte) bool {
	if len(b) < 12 {
		return false
	}
	if string(b[:8]) == "SIP/2.0 " {
		return true
	}
	line, _, _ := strings.Cut(string(b[:min(len(b), 200)]), "\r\n")
	return strings.HasSuffix(line, " SIP/2.0")
}

func (a *Auditor) endpoint(x netip.Addr, ts time.Time) *endpoint {
	x = x.Unmap()
	e := a.endpoints[x]
	if e == nil {
		if len(a.endpoints) >= a.opts.MaxEndpoints {
			return nil
		}
		e = &endpoint{addr: x, requests: map[string]int{}, answeredReg: map[netip.Addr]int{}, first: ts}
		a.endpoints[x] = e
	}
	e.last = ts
	return e
}

// Add reads one datagram seen at ts.
func (a *Auditor) Add(p packet.Packet, ts time.Time) {
	proto, ok := Protocol(p)
	if !ok {
		return
	}
	if a.start.IsZero() || ts.Before(a.start) {
		a.start = ts
	}
	if ts.After(a.end) {
		a.end = ts
	}
	a.counts[proto]++
	a.bytes += p.Len
	if proto != RTP {
		a.activity.at(ts, a.opts.MaxSeconds).proto[proto]++
	}
	switch proto {
	case SIP:
		a.sip(p, ts)
	case RTCP:
		a.rtcp(p, ts)
	default:
		a.rtp(p, ts)
	}
}

func addUnique(xs []string, s string, limit int) []string {
	if s == "" || slices.Contains(xs, s) || len(xs) >= limit {
		return xs
	}
	return append(xs, s)
}

func (a *Auditor) sip(p packet.Packet, ts time.Time) {
	src := a.endpoint(p.Src, ts)
	dst := a.endpoint(p.Dst, ts)
	m, err := sip.Parse(p.Payload)
	if err != nil {
		a.malformed++
		if src != nil {
			src.malformed++
		}
		return
	}
	if src != nil {
		src.sipSent++
		src.agents = addUnique(src.agents, m.Get("User-Agent"), 8)
		src.agents = addUnique(src.agents, m.Get("Server"), 8)
	}
	if dst != nil {
		dst.sipGot++
	}
	n, method := m.CSeq()
	_ = n
	if m.Request() {
		a.request(m, p, ts, src)
	} else {
		a.response(m, p, ts, src, dst, method)
	}
	a.callMessage(m, p, ts, method)
}

func (a *Auditor) request(m sip.Message, p packet.Packet, ts time.Time, src *endpoint) {
	if src == nil {
		return
	}
	src.requests[m.Method]++
	user := sip.User(m.Get("To"))
	if user == "" {
		user = sip.User(m.URI)
	}
	if m.Method == "REGISTER" {
		src.registers++
		src.users = addUnique(src.users, sip.User(m.Get("From")), 8)
		if m.Get("Authorization") != "" || m.Get("Proxy-Authorization") != "" {
			// Credentials were sent: count the try, and see below if it worked.
			src.authTries++
			if src.authFirst.IsZero() {
				src.authFirst = ts
			}
			src.authLast = ts
		}
	}
	if user != "" && m.Method != "ACK" && m.Method != "BYE" && m.Method != "CANCEL" {
		src.asked = append(src.asked, ask{ts, user})
		cut := 0
		for cut < len(src.asked) && ts.Sub(src.asked[cut].at) > a.opts.ScanWindow {
			cut++
		}
		src.asked = src.asked[cut:]
		if len(src.asked) > 256 {
			src.asked = src.asked[len(src.asked)-256:]
		}
		users := map[string]bool{}
		for _, x := range src.asked {
			users[x.user] = true
		}
		if len(users) > src.scanMax {
			src.scanMax, src.scanAt = len(users), ts
		}
	}
}

func (a *Auditor) response(m sip.Message, p packet.Packet, ts time.Time, src, dst *endpoint, method string) {
	if method != "REGISTER" {
		return
	}
	if m.Status < 200 || src == nil || dst == nil {
		return
	}
	src.answeredReg[dst.addr]++
	if m.Status < 300 {
		dst.regOK = true
		dst.authOK++
	}
}

func (a *Auditor) callMessage(m sip.Message, p packet.Packet, ts time.Time, method string) {
	id := m.CallID()
	if id == "" || (method != "INVITE" && method != "BYE" && method != "CANCEL" && method != "ACK" && method != "PRACK" && method != "UPDATE") {
		return
	}
	c := a.calls[id]
	if c == nil {
		if !m.Request() || m.Method != "INVITE" || len(a.calls) >= a.opts.MaxCalls {
			return
		}
		c = &call{id: id, from: sip.User(m.Get("From")), to: sip.User(m.Get("To")), caller: p.Src.Unmap(), invite: ts,
			inviteFrom: map[netip.Addr]bool{}, inviteTo: map[netip.Addr]bool{}}
		a.calls[id] = c
		a.callOrder = append(a.callOrder, c)
	}
	c.messages++
	c.agents = addUnique(c.agents, m.Get("User-Agent"), 8)
	c.agents = addUnique(c.agents, m.Get("Server"), 8)
	label := m.Method
	if !m.Request() {
		label = strings.TrimSpace(strings.Join([]string{itoa(m.Status), m.Reason}, " "))
	}
	var body *sip.Media
	if len(m.Body) > 0 && strings.Contains(strings.ToLower(m.Get("Content-Type")), "sdp") {
		if s, err := sip.ParseSDP(m.Body); err == nil {
			if au, ok := s.Audio(); ok {
				body = &au
			}
		} else {
			a.malformed++
		}
	}
	if len(c.signals) < 200 {
		c.signals = append(c.signals, signal{ts, p.Source(), p.Destination(), label, body != nil})
	}
	switch {
	case m.Request() && m.Method == "INVITE":
		c.inviteFrom[p.Src.Unmap()] = true
		c.inviteTo[p.Dst.Unmap()] = true
		if e := a.endpoints[p.Dst.Unmap()]; e != nil {
			e.called = addUnique(e.called, sip.User(m.Get("To")), 16)
		}
		if e := a.endpoints[p.Src.Unmap()]; e != nil {
			e.calling = addUnique(e.calling, sip.User(m.Get("From")), 16)
		}
		if body != nil && c.offer == nil {
			c.offer = body
		}
	case m.Request() && m.Method == "CANCEL":
		c.cancelled = true
		c.end = ts
	case m.Request() && m.Method == "BYE":
		if !c.bye {
			c.bye, c.end = true, ts
		}
	case !m.Request() && method == "INVITE":
		switch {
		case m.Status == 180 || m.Status == 183:
			if c.ringing.IsZero() {
				c.ringing = ts
			}
		case m.Status >= 200 && m.Status < 300:
			if c.answer.IsZero() {
				c.answer, c.status, c.reason = ts, m.Status, m.Reason
			}
		case m.Status >= 300 && m.Status != 401 && m.Status != 407:
			if c.status == 0 {
				c.status, c.reason, c.end = m.Status, m.Reason, ts
			}
		}
		if body != nil && m.Status < 300 {
			c.answerSDP = body
		}
	}
	if body != nil {
		ep := body.Endpoint()
		if !ep.Addr().IsValid() || ep.Port() == 0 {
			return
		}
		ep = netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port())
		offer := m.Request()
		a.media[ep] = &media{call: c, m: *body, offer: offer}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func (a *Auditor) rtcp(p packet.Packet, ts time.Time) {
	reports, err := rtp.ParseRTCP(p.Payload)
	if err != nil {
		a.malformed++
		if e := a.endpoint(p.Src, ts); e != nil {
			e.malformed++
		}
		return
	}
	for _, r := range reports {
		switch r.Type {
		case rtp.TypeSR, rtp.TypeRR:
			a.sent[r.SSRC]++
			if r.Type == rtp.TypeSR {
				for _, s := range a.order {
					if s.key.ssrc == r.SSRC && s.key.src.Addr() == p.Src.Unmap() {
						if s.srs == nil {
							s.srs = map[uint32]time.Time{}
						}
						if len(s.srs) < 512 {
							s.srs[r.NTPMiddle()] = ts
						}
						s.rtcp++
					}
				}
			}
			for _, b := range r.Blocks {
				for _, s := range a.order {
					if s.key.ssrc != b.SSRC || s.key.dst.Addr() != p.Src.Unmap() {
						continue
					}
					s.reports++
					s.remoteLost, s.remoteJit = b.Lost, b.Jitter
					if sent, ok := s.srs[b.LSR]; ok && b.LSR != 0 {
						rtt := ts.Sub(sent).Seconds() - float64(b.DLSR)/65536
						if rtt >= 0 && rtt < 10 && len(s.rtt) < 256 {
							s.rtt = append(s.rtt, rtt*1000)
						}
					}
				}
			}
		case rtp.TypeSDES, rtp.TypeBYE:
			a.sent[r.SSRC]++
		}
	}
}

func (a *Auditor) rtp(p packet.Packet, ts time.Time) {
	pk, err := rtp.Parse(p.Payload)
	if err != nil {
		return
	}
	key := streamKey{pk.SSRC, netip.AddrPortFrom(p.Src.Unmap(), p.SrcPort), netip.AddrPortFrom(p.Dst.Unmap(), p.DstPort)}
	s := a.streams[key]
	if s == nil {
		if len(a.streams) >= a.opts.MaxStreams {
			a.dropped++
			return
		}
		s = &stream{key: key, pt: pk.PayloadType, types: map[uint8]int{}, first: ts, dscp: map[uint8]int{},
			baseSeq: uint32(pk.Seq), maxSeq: uint32(pk.Seq), lastSeq: pk.Seq, lastTS: pk.Timestamp, lastArr: ts, idx: len(a.order) + 1}
		a.streams[key] = s
		a.order = append(a.order, s)
	} else {
		d := rtp.Seq(s.lastSeq, pk.Seq)
		if d >= 1 && d <= 3 {
			s.run++
		} else if !s.confirmed {
			s.run = 0
		}
		if !s.confirmed && s.run+1 >= a.opts.StreamMin {
			// Both ends of a real stream are endpoints, SIP or not.
			s.confirmed = true
			a.endpoint(p.Src, s.first)
			a.endpoint(p.Dst, s.first)
		}
	}
	s.packets++
	s.bytes += len(pk.Payload)
	if ts.After(s.last) {
		s.last = ts
	}
	s.types[pk.PayloadType]++
	s.dscp[p.DSCP]++
	if pk.Marker {
		s.markers++
	}
	if s.confirmed {
		a.activity.at(ts, a.opts.MaxSeconds).proto[RTP]++
	}
	a.measure(s, pk, ts)
}

// codec returns the codec a stream's payload type stands for, as its
// receiver described it, or as RFC 3551 assigns it.
func (a *Auditor) codec(s *stream, pt uint8) (rtp.Codec, bool) {
	if m := a.media[s.key.dst]; m != nil {
		if name, ok := m.m.Types[pt]; ok {
			n, rate := sip.Codec(name)
			c, _ := rtp.Named(n, rate)
			return c, true
		}
	}
	if c, ok := rtp.Static(pt); ok {
		return c, true
	}
	return rtp.Codec{Name: "PT " + itoa(int(pt)), Rate: 8000, Kind: "audio", Ie: 10, Bpl: 20}, false
}

func (a *Auditor) measure(s *stream, pk rtp.Packet, ts time.Time) {
	b := s.series.at(ts, a.opts.MaxSeconds)
	b.packets++
	ext := s.extend(pk.Seq)
	if s.packets == 1 {
		s.seen[ext%1024] = ext + 1
		return
	}
	if s.seen[ext%1024] == ext+1 {
		s.dup++
		return
	}
	s.seen[ext%1024] = ext + 1
	codec, _ := a.codec(s, pk.PayloadType)
	rate := float64(max(1, codec.Rate))
	voice := codec.Kind != "event"
	if ext <= s.maxSeq {
		// A packet that arrives after a later one fills a gap.
		s.ooo++
		b.lost--
		return
	}
	gap := int(ext - s.maxSeq)
	if gap == 1 {
		s.rr++
	} else {
		s.rl++
		s.ll += gap - 2
		s.lr++
		b.lost += gap - 1
	}
	if voice {
		// The timestamp should move in step with the sequence number.
		if step := pk.Timestamp - s.lastTS; s.tsStep == 0 && gap == 1 && step > 0 && step < uint32(rate) {
			s.tsStep = step
		} else if s.tsStep > 0 && !pk.Marker && step > s.tsStep*uint32(gap)+uint32(rate) && step < 1<<31 { //nolint:gosec // gap is a small positive count here
			s.tsJumps++
			s.jumpAt = ts
		}
		if delta := ts.Sub(s.lastArr); delta > s.maxDelta {
			s.maxDelta = delta
		}
	}
	s.maxSeq, s.lastSeq, s.lastTS, s.lastArr = ext, pk.Seq, pk.Timestamp, ts
	if !voice {
		// DTMF and comfort noise keep their own rhythm; they say nothing
		// about the network's.
		return
	}
	// Interarrival jitter (RFC 3550 6.4.1), in timestamp units.
	transit := ts.Sub(s.first).Seconds() - float64(pk.Timestamp)/rate
	if s.hasTransit {
		d := (transit - s.transit) * rate
		if d < 0 {
			d = -d
		}
		if d < 10*rate {
			s.jitter += (d - s.jitter) / 16
		}
		ms := s.jitter / rate * 1000
		s.jitterSum += ms
		s.jitterN++
		s.maxJitter = max(s.maxJitter, ms)
		b.jitter += ms
		b.n++
		s.minTransit = min(s.minTransit, transit)
		if over := transit - s.minTransit; over > a.limits.JitterBuffer.Seconds() && over < 10 {
			s.late++
			b.late++
		}
	} else {
		s.minTransit = transit
	}
	s.transit, s.hasTransit = transit, true
}

// extend turns a sequence number into one that keeps counting across
// wraps, relative to the highest seen.
func (s *stream) extend(seq uint16) uint32 {
	d := rtp.Seq(s.lastSeq, seq)
	ext := int64(s.maxSeq) + int64(d)
	if ext < 0 {
		ext = 0
	}
	return uint32(ext) //nolint:gosec // a stream would need years to pass 2^32 packets
}
