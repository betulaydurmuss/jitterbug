package voip

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/betulaydurmuss/jitterbug/internal/rtp"
	"github.com/betulaydurmuss/jitterbug/internal/sip"
)

// Summary is the headline of a capture.
type Summary struct {
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Duration  float64   `json:"duration"`
	SIP       int       `json:"sip"`
	RTP       int       `json:"rtp"`
	RTCP      int       `json:"rtcp"`
	Bytes     int       `json:"bytes"`
	Calls     int       `json:"calls"`
	Answered  int       `json:"answered"`
	Failed    int       `json:"failed"`
	Streams   int       `json:"streams"`
	Endpoints int       `json:"endpoints"`
	// MOS is the mean score of the voice streams, WorstMOS the lowest.
	MOS       float64  `json:"mos"`
	WorstMOS  float64  `json:"worstMos"`
	Malformed int      `json:"malformed"`
	Dropped   int      `json:"dropped"`
	Networks  []string `json:"networks"`
	Bad       int      `json:"bad"`
	Warn      int      `json:"warn"`
	Info      int      `json:"info"`
}

// Stream is one direction of media: one source sending to one address.
type Stream struct {
	ID         string    `json:"id"`
	SSRC       string    `json:"ssrc"`
	Src        string    `json:"src"`
	Dst        string    `json:"dst"`
	SrcLabel   string    `json:"srcLabel"`
	DstLabel   string    `json:"dstLabel"`
	Call       string    `json:"call,omitempty"`
	Codec      string    `json:"codec"`
	PT         int       `json:"pt"`
	Rate       int       `json:"rate"`
	Voice      bool      `json:"voice"`
	Packets    int       `json:"packets"`
	Expected   int       `json:"expected"`
	Lost       int       `json:"lost"`
	Loss       float64   `json:"loss"`
	Late       int       `json:"late"`
	LatePct    float64   `json:"latePct"`
	Duplicates int       `json:"duplicates"`
	OutOfOrder int       `json:"outOfOrder"`
	Jitter     float64   `json:"jitter"`
	MaxJitter  float64   `json:"maxJitter"`
	MaxGap     float64   `json:"maxGap"`
	Ptime      float64   `json:"ptime"`
	Burst      float64   `json:"burst"`
	MOS        float64   `json:"mos"`
	R          float64   `json:"r"`
	Delay      float64   `json:"delay"`
	DSCP       int       `json:"dscp"`
	Encrypted  bool      `json:"encrypted"`
	RTCP       bool      `json:"rtcp"`
	RemoteLoss float64   `json:"remoteLoss"`
	RemoteJit  float64   `json:"remoteJitter"`
	Reports    int       `json:"reports"`
	RTT        float64   `json:"rtt"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Duration   float64   `json:"duration"`
	Level      string    `json:"level"`
}

// Point is one step of a stream's timeline.
type Point struct {
	// T is seconds from the start of the capture.
	T       float64 `json:"t"`
	Packets int     `json:"packets"`
	Lost    int     `json:"lost"`
	Late    int     `json:"late"`
	Jitter  float64 `json:"jitter"`
}

// StreamDetail is a stream with its timeline and findings.
type StreamDetail struct {
	Stream
	Step     float64   `json:"step"`
	Series   []Point   `json:"series"`
	Findings []Finding `json:"findings"`
}

// Call is one SIP dialog that tried to set up a call.
type Call struct {
	ID       string    `json:"id"`
	From     string    `json:"from"`
	To       string    `json:"to"`
	Caller   string    `json:"caller"`
	State    string    `json:"state"`
	Status   int       `json:"status"`
	Reason   string    `json:"reason"`
	Invite   time.Time `json:"invite"`
	Ringing  time.Time `json:"ringing"`
	Answer   time.Time `json:"answer"`
	End      time.Time `json:"end"`
	PDD      float64   `json:"pdd"`
	Duration float64   `json:"duration"`
	Codec    string    `json:"codec"`
	SRTP     bool      `json:"srtp"`
	Streams  []string  `json:"streams"`
	MOS      float64   `json:"mos"`
	Agents   []string  `json:"agents"`
	Messages int       `json:"messages"`
	Level    string    `json:"level"`
}

// Signal is one SIP message of a call.
type Signal struct {
	At    time.Time `json:"at"`
	T     float64   `json:"t"`
	From  string    `json:"from"`
	To    string    `json:"to"`
	Label string    `json:"label"`
	SDP   bool      `json:"sdp"`
}

// Media is what one side of a call announced in SDP.
type Media struct {
	Endpoint  string   `json:"endpoint"`
	Proto     string   `json:"proto"`
	Codecs    []string `json:"codecs"`
	Direction string   `json:"direction"`
	Crypto    bool     `json:"crypto"`
}

// CallDetail is a call with its signalling, media and findings.
type CallDetail struct {
	Call
	Parties  []string       `json:"parties"`
	Labels   []string       `json:"labels"`
	Ladder   []Signal       `json:"ladder"`
	Offer    *Media         `json:"offer,omitempty"`
	Answered *Media         `json:"answered,omitempty"`
	Media    []StreamDetail `json:"media"`
	Findings []Finding      `json:"findings"`
}

// Endpoint is one address that sent or received SIP or media.
type Endpoint struct {
	Addr    string   `json:"addr"`
	Label   string   `json:"label"`
	Kind    string   `json:"kind"`
	Local   bool     `json:"local"`
	Users   []string `json:"users"`
	Agents  []string `json:"agents"`
	SIP     int      `json:"sip"`
	Calls   int      `json:"calls"`
	Streams int      `json:"streams"`
	Packets int      `json:"packets"`
	MOS     float64  `json:"mos"`
	Level   string   `json:"level"`
}

// EndpointDetail is an endpoint with its calls, streams and findings.
type EndpointDetail struct {
	Endpoint
	Requests map[string]int `json:"requests"`
	Calls    []Call         `json:"calls"`
	Streams  []Stream       `json:"streams"`
	Findings []Finding      `json:"findings"`
}

// Activity counts messages per protocol in at most 120 steps.
type Activity struct {
	Start time.Time `json:"start"`
	Step  float64   `json:"step"`
	SIP   []int     `json:"sip"`
	RTP   []int     `json:"rtp"`
	RTCP  []int     `json:"rtcp"`
}

// --- local network -----------------------------------------------------------

func subnet(x netip.Addr) netip.Prefix {
	bits := 24
	if x.Is6() {
		bits = 64
	}
	p, _ := x.Prefix(bits)
	return p
}

// networks are the policy's, or the subnets of hosts that registered,
// or failing that of hosts that sent SIP requests.
func (a *Auditor) networks() []netip.Prefix {
	if p := a.opts.Policy; p != nil && len(p.Networks) > 0 {
		return p.Networks
	}
	seen := map[netip.Prefix]bool{}
	for _, e := range a.endpoints {
		if e.registers > 0 && e.regOK {
			seen[subnet(e.addr)] = true
		}
	}
	if len(seen) == 0 {
		for _, e := range a.endpoints {
			if len(e.requests) > 0 && e.malformed == 0 {
				seen[subnet(e.addr)] = true
			}
		}
	}
	out := make([]netip.Prefix, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr().Less(out[j].Addr()) })
	return out
}

func (a *Auditor) local(x netip.Addr, nets []netip.Prefix) bool {
	return slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(x.Unmap()) })
}

// --- streams -------------------------------------------------------------------

func (a *Auditor) id(s *stream) string {
	return fmt.Sprintf("s%d", s.idx)
}

func (a *Auditor) confirmed() []*stream {
	var out []*stream
	for _, s := range a.order {
		if s.confirmed {
			out = append(out, s)
		}
	}
	return out
}

func mainKey[K comparable](m map[K]int) K {
	var best K
	n := -1
	for k, c := range m {
		if c > n || (c == n && fmt.Sprint(k) < fmt.Sprint(best)) {
			best, n = k, c
		}
	}
	return best
}

func round(x float64, digits int) float64 {
	p := math.Pow(10, float64(digits))
	return math.Round(x*p) / p
}

func median(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	ys := slices.Clone(xs)
	slices.Sort(ys)
	return ys[len(ys)/2]
}

func (a *Auditor) stream(s *stream, labels map[netip.Addr]string) Stream {
	pt := mainKey(s.types)
	c, _ := a.codec(s, pt)
	expected := int(s.maxSeq-s.baseSeq) + 1
	received := s.packets - s.dup
	lost := max(0, expected-received)
	v := Stream{
		ID: a.id(s), SSRC: fmt.Sprintf("0x%08x", s.key.ssrc), Src: s.key.src.String(), Dst: s.key.dst.String(),
		SrcLabel: labels[s.key.src.Addr()], DstLabel: labels[s.key.dst.Addr()],
		Codec: c.Name, PT: int(pt), Rate: c.Rate, Voice: c.Voice(), Packets: s.packets, Expected: expected, Lost: lost,
		Late: s.late, Duplicates: s.dup, OutOfOrder: s.ooo, DSCP: int(mainKey(s.dscp)),
		RTCP: s.rtcp > 0 || a.sent[s.key.ssrc] > 0, Reports: s.reports,
		First: s.first, Last: s.last, Duration: round(s.last.Sub(s.first).Seconds(), 1),
	}
	if m := a.media[s.key.dst]; m != nil {
		v.Call = m.call.id
		v.Encrypted = m.m.Crypto
	} else if m := a.media[s.key.src]; m != nil {
		v.Call = m.call.id
		v.Encrypted = m.m.Crypto
	}
	if expected > 0 {
		v.Loss = round(100*float64(lost)/float64(expected), 2)
		v.LatePct = round(100*float64(s.late)/float64(expected), 2)
	}
	if s.jitterN > 0 {
		v.Jitter = round(s.jitterSum/float64(s.jitterN), 2)
	}
	v.MaxJitter = round(s.maxJitter, 2)
	v.MaxGap = round(s.maxDelta.Seconds()*1000, 1)
	if s.tsStep > 0 && c.Rate > 0 {
		v.Ptime = round(float64(s.tsStep)/float64(c.Rate)*1000, 1)
	}
	if s.reports > 0 {
		// The cumulative count, against what the stream should have
		// carried: the fraction covers only the last interval.
		if exp := s.packets + int(max(0, s.remoteLost)); exp > 0 {
			v.RemoteLoss = round(float64(max(0, s.remoteLost))/float64(exp)*100, 2)
		}
		if c.Rate > 0 {
			v.RemoteJit = round(float64(s.remoteJit)/float64(c.Rate)*1000, 2)
		}
	}
	v.RTT = round(median(s.rtt), 1)
	// Burst ratio from the two-state loss model (ITU-T G.113): 1 for
	// random loss, more when losses cluster.
	v.Burst = 1
	if p, q := ratio(s.rl, s.rr+s.rl), ratio(s.lr, s.ll+s.lr); p > 0 && q > 0 {
		v.Burst = round(math.Max(1, 1/(p+q)), 2)
	}
	if v.Voice && expected > 0 {
		ptime := v.Ptime
		if ptime == 0 {
			ptime = 20
		}
		delay := v.RTT/2 + a.limits.JitterBuffer.Seconds()*1000 + ptime + c.Lookahead
		q := rtp.Rate(c, delay, 100*float64(lost+s.late)/float64(expected), v.Burst)
		v.MOS, v.R, v.Delay = round(q.MOS, 2), round(q.R, 1), round(delay, 1)
	}
	return v
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

func (a *Auditor) series(s *stream) ([]Point, float64) {
	t := s.series
	pts := make([]Point, 0, len(t.buckets))
	off := t.start.Sub(a.start).Seconds()
	for i, b := range t.buckets {
		p := Point{T: round(off+float64(i*t.step), 1), Packets: b.packets, Lost: max(0, b.lost), Late: b.late}
		if b.n > 0 {
			p.Jitter = round(b.jitter/float64(b.n), 2)
		}
		pts = append(pts, p)
	}
	return pts, float64(t.step)
}

// --- labels, kinds -----------------------------------------------------------------

var scannerAgents = []string{"friendly-scanner", "sipvicious", "sipcli", "sip-scan", "sipscan", "vaxsipuseragent", "sundayddr", "iwar", "pplsip", "sipsak"}

func scanner(agents []string) bool {
	for _, ag := range agents {
		l := strings.ToLower(ag)
		for _, s := range scannerAgents {
			if strings.Contains(l, s) {
				return true
			}
		}
	}
	return false
}

// proxies are the addresses that carry calls for others: they passed an
// INVITE on (received one and sent one of the same call), or were sent
// calls for several numbers, or sent calls from several.
func (a *Auditor) proxies() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for _, c := range a.callOrder {
		for x := range c.inviteTo {
			if c.inviteFrom[x] {
				out[x] = true
			}
		}
	}
	for x, e := range a.endpoints {
		if len(e.called) >= 2 && len(e.calling) >= 1 || len(e.calling) >= 2 && len(e.called) >= 1 {
			out[x] = true
		}
	}
	return out
}

func (a *Auditor) labels() map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for x, e := range a.endpoints {
		out[x] = label(e)
	}
	return out
}

// label names an endpoint by its user, unless it never got in with the
// credentials it tried or calls itself a scanner: then the user is a
// guess and the user agent says more.
func label(e *endpoint) string {
	if len(e.users) > 0 && !scanner(e.agents) && (e.authTries == 0 || e.regOK) {
		return e.users[0]
	}
	for _, ag := range e.agents {
		if f := strings.Fields(ag); len(f) > 0 {
			return strings.Split(f[0], "/")[0]
		}
	}
	return e.addr.String()
}

func (a *Auditor) kind(e *endpoint, proxies map[netip.Addr]bool, local bool, streams int) string {
	switch {
	case scanner(e.agents) || e.scanMax >= a.opts.ScanUsers || e.authTries-e.authOK >= a.opts.BruteFails:
		return "scanner"
	case len(e.answeredReg) > 0 || proxies[e.addr]:
		switch {
		case local:
			return "pbx"
		case proxies[e.addr]:
			return "trunk"
		}
		return "server"
	case e.sipSent+e.sipGot == 0:
		if streams > 0 {
			return "media"
		}
		return "host"
	case e.registers > 0 || streams > 0:
		if local {
			return "phone"
		}
		return "remote"
	}
	return "host"
}

// --- the views -------------------------------------------------------------------

// Summary is the headline numbers.
func (a *Auditor) Summary() Summary {
	s := Summary{Start: a.start, End: a.end, SIP: a.counts[SIP], RTCP: a.counts[RTCP], Bytes: a.bytes,
		Calls: len(a.calls), Endpoints: len(a.endpoints), Malformed: a.malformed, Dropped: a.dropped, Networks: []string{}}
	if !a.start.IsZero() {
		s.Duration = round(a.end.Sub(a.start).Seconds(), 1)
	}
	for _, p := range a.networks() {
		s.Networks = append(s.Networks, p.String())
	}
	labels := a.labels()
	var sum float64
	n := 0
	s.WorstMOS = 0
	for _, st := range a.confirmed() {
		s.Streams++
		s.RTP += st.packets
		v := a.stream(st, labels)
		if v.Voice && v.MOS > 0 && st.packets >= 50 {
			sum += v.MOS
			n++
			if s.WorstMOS == 0 || v.MOS < s.WorstMOS {
				s.WorstMOS = v.MOS
			}
		}
	}
	if n > 0 {
		s.MOS = round(sum/float64(n), 2)
	}
	for _, c := range a.callOrder {
		switch callState(c) {
		case "answered":
			s.Answered++
		case "failed":
			s.Failed++
		}
	}
	for _, f := range a.derive() {
		switch f.Level {
		case Bad:
			s.Bad++
		case Warn:
			s.Warn++
		default:
			s.Info++
		}
	}
	return s
}

func callState(c *call) string {
	switch {
	case !c.answer.IsZero():
		return "answered"
	case c.status == 486 || c.status == 600 || c.status == 603:
		return "busy"
	case c.status == 487 || (c.cancelled && c.status == 0):
		return "cancelled"
	case c.status >= 300:
		return "failed"
	case !c.ringing.IsZero():
		return "ringing"
	}
	return "trying"
}

func worst(fs []Finding, match func(Finding) bool) string {
	lv := ""
	for _, f := range fs {
		if match(f) && Rank(f.Level) > Rank(lv) {
			lv = f.Level
		}
	}
	return lv
}

// Streams lists the RTP streams in the order they started.
func (a *Auditor) Streams() []Stream {
	fs := a.derive()
	labels := a.labels()
	out := []Stream{}
	for _, s := range a.confirmed() {
		v := a.stream(s, labels)
		v.Level = worst(fs, func(f Finding) bool { return f.Kind == KindStream && f.Subject == v.ID })
		out = append(out, v)
	}
	return out
}

// Stream returns one stream in full.
func (a *Auditor) Stream(id string) (StreamDetail, bool) {
	for _, s := range a.confirmed() {
		if a.id(s) == id {
			return a.streamDetail(s, a.derive(), a.labels()), true
		}
	}
	return StreamDetail{}, false
}

func (a *Auditor) streamDetail(s *stream, fs []Finding, labels map[netip.Addr]string) StreamDetail {
	d := StreamDetail{Stream: a.stream(s, labels), Findings: []Finding{}}
	d.Series, d.Step = a.series(s)
	for _, f := range fs {
		if f.Kind == KindStream && f.Subject == d.ID {
			d.Findings = append(d.Findings, f)
		}
	}
	d.Level = worst(d.Findings, func(Finding) bool { return true })
	return d
}

func (a *Auditor) streamsOf(c *call) []*stream {
	var out []*stream
	for _, s := range a.confirmed() {
		for _, ep := range []netip.AddrPort{s.key.dst, s.key.src} {
			if m := a.media[ep]; m != nil && m.call == c {
				out = append(out, s)
				break
			}
		}
	}
	return out
}

func since(a, b time.Time) float64 {
	if a.IsZero() || b.IsZero() {
		return 0
	}
	return round(b.Sub(a).Seconds(), 2)
}

func (a *Auditor) call(c *call, fs []Finding, labels map[netip.Addr]string) Call {
	v := Call{ID: c.id, From: c.from, To: c.to, Caller: c.caller.String(), State: callState(c), Status: c.status, Reason: c.reason,
		Invite: c.invite, Ringing: c.ringing, Answer: c.answer, End: c.end, Agents: slices.Clone(c.agents), Messages: c.messages, Streams: []string{}}
	if v.Agents == nil {
		v.Agents = []string{}
	}
	switch {
	case !c.ringing.IsZero():
		v.PDD = since(c.invite, c.ringing)
	case !c.answer.IsZero():
		v.PDD = since(c.invite, c.answer)
	}
	if !c.answer.IsZero() {
		end := c.end
		if end.IsZero() {
			end = a.end
		}
		v.Duration = since(c.answer, end)
	}
	v.SRTP = c.offer != nil && c.offer.Crypto && (c.answerSDP == nil || c.answerSDP.Crypto)
	worstMOS := 0.0
	for _, s := range a.streamsOf(c) {
		st := a.stream(s, labels)
		v.Streams = append(v.Streams, st.ID)
		if st.Voice {
			if v.Codec == "" {
				v.Codec = st.Codec
			}
			if st.MOS > 0 && (worstMOS == 0 || st.MOS < worstMOS) {
				worstMOS = st.MOS
			}
		}
	}
	v.MOS = worstMOS
	if v.Codec == "" && c.answerSDP != nil && len(c.answerSDP.Order) > 0 {
		if name, ok := c.answerSDP.Types[c.answerSDP.Order[0]]; ok {
			v.Codec, _ = sip.Codec(name)
		}
	}
	v.Level = worst(fs, func(f Finding) bool {
		return (f.Kind == KindCall && f.Subject == c.id) || (f.Kind == KindStream && slices.Contains(v.Streams, f.Subject))
	})
	return v
}

// Calls lists the calls in the order they were placed.
func (a *Auditor) Calls() []Call {
	fs := a.derive()
	labels := a.labels()
	out := []Call{}
	for _, c := range a.callOrder {
		out = append(out, a.call(c, fs, labels))
	}
	return out
}

func mediaView(m *sip.Media) *Media {
	if m == nil {
		return nil
	}
	v := &Media{Endpoint: m.Endpoint().String(), Proto: m.Proto, Direction: m.Direction, Crypto: m.Crypto, Codecs: []string{}}
	for _, pt := range m.Order {
		if name, ok := m.Types[pt]; ok {
			v.Codecs = append(v.Codecs, name)
		}
	}
	return v
}

// Call returns one call in full.
func (a *Auditor) Call(id string) (CallDetail, bool) {
	c := a.calls[id]
	if c == nil {
		return CallDetail{}, false
	}
	fs := a.derive()
	labels := a.labels()
	d := CallDetail{Call: a.call(c, fs, labels), Ladder: []Signal{}, Parties: []string{}, Labels: []string{}, Media: []StreamDetail{}, Findings: []Finding{},
		Offer: mediaView(c.offer), Answered: mediaView(c.answerSDP)}
	party := func(ap netip.AddrPort) string {
		x := ap.Addr().Unmap().String()
		if !slices.Contains(d.Parties, x) {
			d.Parties = append(d.Parties, x)
			d.Labels = append(d.Labels, labels[ap.Addr().Unmap()])
		}
		return x
	}
	for _, s := range c.signals {
		d.Ladder = append(d.Ladder, Signal{At: s.at, T: since(c.invite, s.at), From: party(s.from), To: party(s.to), Label: s.label, SDP: s.sdp})
	}
	for _, s := range a.streamsOf(c) {
		d.Media = append(d.Media, a.streamDetail(s, fs, labels))
	}
	for _, f := range fs {
		if (f.Kind == KindCall && f.Subject == c.id) || (f.Kind == KindStream && slices.Contains(d.Streams, f.Subject)) {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

func (a *Auditor) endpointView(e *endpoint, fs []Finding, nets []netip.Prefix, proxies map[netip.Addr]bool, labels map[netip.Addr]string) Endpoint {
	x := e.addr.String()
	v := Endpoint{Addr: x, Label: label(e), Local: a.local(e.addr, nets), Users: slices.Clone(e.users), Agents: slices.Clone(e.agents), SIP: e.sipSent}
	if v.Users == nil {
		v.Users = []string{}
	}
	if v.Agents == nil {
		v.Agents = []string{}
	}
	for _, c := range a.callOrder {
		if c.inviteFrom[e.addr] || c.inviteTo[e.addr] {
			v.Calls++
		}
	}
	for _, s := range a.confirmed() {
		if s.key.src.Addr() == e.addr {
			v.Streams++
			v.Packets += s.packets
			if st := a.stream(s, labels); st.Voice && st.MOS > 0 && (v.MOS == 0 || st.MOS < v.MOS) {
				v.MOS = st.MOS
			}
		}
	}
	v.Kind = a.kind(e, proxies, v.Local, v.Streams)
	v.Level = worst(fs, func(f Finding) bool { return blames(f, x) })
	return v
}

// Endpoints lists every address that took part, by address.
func (a *Auditor) Endpoints() []Endpoint {
	fs := a.derive()
	nets := a.networks()
	proxies := a.proxies()
	labels := a.labels()
	out := []Endpoint{}
	for _, e := range a.sortedEndpoints() {
		out = append(out, a.endpointView(e, fs, nets, proxies, labels))
	}
	return out
}

func (a *Auditor) sortedEndpoints() []*endpoint {
	es := make([]*endpoint, 0, len(a.endpoints))
	for _, e := range a.endpoints {
		es = append(es, e)
	}
	sort.Slice(es, func(i, j int) bool { return es[i].addr.Less(es[j].addr) })
	return es
}

// Endpoint returns one address in full.
func (a *Auditor) Endpoint(x netip.Addr) (EndpointDetail, bool) {
	e := a.endpoints[x.Unmap()]
	if e == nil {
		return EndpointDetail{}, false
	}
	fs := a.derive()
	labels := a.labels()
	d := EndpointDetail{Endpoint: a.endpointView(e, fs, a.networks(), a.proxies(), labels), Requests: map[string]int{}, Calls: []Call{}, Streams: []Stream{}, Findings: []Finding{}}
	for k, n := range e.requests {
		d.Requests[k] = n
	}
	for _, c := range a.callOrder {
		if c.inviteFrom[e.addr] || c.inviteTo[e.addr] {
			d.Calls = append(d.Calls, a.call(c, fs, labels))
		}
	}
	ids := map[string]bool{}
	for _, s := range a.confirmed() {
		if s.key.src.Addr() == e.addr || s.key.dst.Addr() == e.addr {
			st := a.stream(s, labels)
			st.Level = worst(fs, func(f Finding) bool { return f.Kind == KindStream && f.Subject == st.ID })
			d.Streams = append(d.Streams, st)
			ids[st.ID] = true
		}
	}
	for _, f := range fs {
		if blames(f, d.Addr) || (f.Kind == KindStream && ids[f.Subject] && slices.Contains(f.Hosts, d.Addr)) {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

// blames says whether a finding is the doing of the endpoint at addr:
// one about the endpoint, or audio it played into another's call.
func blames(f Finding, addr string) bool {
	return f.Kind == KindEndpoint && f.Subject == addr || f.Code == "rtp-injection" && len(f.Hosts) > 0 && f.Hosts[0] == addr
}

// Activity counts SIP, RTP and RTCP messages over the capture.
func (a *Auditor) Activity() Activity {
	t := a.activity
	act := Activity{Start: t.start, Step: float64(t.step), SIP: []int{}, RTP: []int{}, RTCP: []int{}}
	group := max(1, (len(t.buckets)+119)/120)
	act.Step *= float64(group)
	for i := 0; i < len(t.buckets); i += group {
		var p [3]int
		for j := i; j < min(i+group, len(t.buckets)); j++ {
			for k := range p {
				p[k] += t.buckets[j].proto[k]
			}
		}
		act.SIP = append(act.SIP, p[SIP])
		act.RTP = append(act.RTP, p[RTP])
		act.RTCP = append(act.RTCP, p[RTCP])
	}
	return act
}

// Findings lists every finding, worst first.
func (a *Auditor) Findings() []Finding { return a.derive() }

// --- findings ----------------------------------------------------------------------

func (a *Auditor) finding(code, kind, subject, label, detail string, hosts []string, count int, first, last time.Time) Finding {
	c := CheckFor(code)
	if hosts == nil {
		hosts = []string{}
	}
	return Finding{Code: code, Level: c.Level, Title: c.Title, Kind: kind, Subject: subject, Label: label, Detail: detail, Hosts: hosts, Count: count, First: first, Last: last}
}

func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func (a *Auditor) derive() []Finding {
	var out []Finding
	add := func(f Finding) {
		if len(out) < a.opts.MaxFindings {
			out = append(out, f)
		}
	}
	lim := a.limits
	labels := a.labels()
	name := func(ap netip.AddrPort) string {
		if l := labels[ap.Addr()]; l != "" && l != ap.Addr().String() {
			return l
		}
		return ap.Addr().String()
	}
	streams := a.confirmed()

	// Streams.
	for _, s := range streams {
		v := a.stream(s, labels)
		lbl := name(s.key.src) + " → " + name(s.key.dst)
		hosts := []string{s.key.src.Addr().String(), s.key.dst.Addr().String()}
		f := func(code, detail string, count int, first, last time.Time) {
			add(a.finding(code, KindStream, v.ID, lbl, detail, hosts, count, first, last))
		}
		if v.Voice && s.packets >= 50 {
			switch {
			case v.MOS < 3.1:
				f("poor-mos", fmt.Sprintf("scores %.2f (R %.0f) with %s: %.1f%% lost, %.1f%% late, burst ratio %.1f, %.0fms mouth to ear", v.MOS, v.R, v.Codec, v.Loss, v.LatePct, v.Burst, v.Delay), s.packets, s.first, s.last)
			case v.MOS < lim.MinMOS:
				f("low-mos", fmt.Sprintf("scores %.2f, below %.1f, with %s: %.1f%% lost, %.1f%% late", v.MOS, lim.MinMOS, v.Codec, v.Loss, v.LatePct), s.packets, s.first, s.last)
			}
			if v.Loss > lim.MaxLoss {
				f("packet-loss", fmt.Sprintf("lost %d of %d packets (%.1f%%), more than %.4g%%", v.Lost, v.Expected, v.Loss, lim.MaxLoss), v.Lost, s.first, s.last)
			}
			if v.Burst >= 2 && v.Lost >= 5 {
				f("burst-loss", fmt.Sprintf("lost %d packets with a burst ratio of %.1f: losses come %.1f times more together than at random", v.Lost, v.Burst, v.Burst), v.Lost, s.first, s.last)
			}
			if v.Jitter > lim.MaxJitter.Seconds()*1000 {
				f("high-jitter", fmt.Sprintf("mean jitter %.1fms, at most %.1fms, above %s", v.Jitter, v.MaxJitter, lim.MaxJitter), s.packets, s.first, s.last)
			}
			if v.LatePct > 1 {
				f("late-packets", fmt.Sprintf("%d packets (%.1f%%) arrived more than %s after the earliest, too late for the jitter buffer", s.late, v.LatePct, lim.JitterBuffer), s.late, s.first, s.last)
			}
			if lim.DSCP > 0 && v.DSCP != lim.DSCP {
				f("no-dscp", fmt.Sprintf("sent with DSCP %d, not %d", v.DSCP, lim.DSCP), s.packets, s.first, s.last)
			}
			if !v.RTCP && s.last.Sub(s.first) >= 10*time.Second {
				f("missing-rtcp", fmt.Sprintf("sent %s over %.0fs and no RTCP report", plural(s.packets, "packet"), v.Duration), s.packets, s.first, s.last)
			}
			if s.tsJumps > 0 {
				f("timestamp-jump", fmt.Sprintf("RTP timestamp jumped %s more than its packets account for", plural(s.tsJumps, "time")), s.tsJumps, s.jumpAt, s.jumpAt)
			}
		}
		if m := a.media[s.key.dst]; m != nil && len(m.m.Types) > 0 {
			pt := uint8(v.PT) //nolint:gosec // payload types fit seven bits
			if _, ok := m.m.Types[pt]; !ok && pt != 13 {
				var offered []string
				for _, t := range m.m.Order {
					offered = append(offered, m.m.Types[t])
				}
				f("codec-mismatch", fmt.Sprintf("sends payload type %d (%s) where the receiver offered %s", v.PT, v.Codec, strings.Join(offered, ", ")), s.types[pt], s.first, s.last)
			}
		}
	}

	// Two sources with one SSRC towards one receiver: one is injecting.
	type pair struct {
		ssrc uint32
		dst  netip.AddrPort
	}
	bySSRC := map[pair][]*stream{}
	byPorts := map[[2]netip.AddrPort][]*stream{}
	for _, s := range streams {
		k := pair{s.key.ssrc, s.key.dst}
		bySSRC[k] = append(bySSRC[k], s)
		pk := [2]netip.AddrPort{s.key.src, s.key.dst}
		byPorts[pk] = append(byPorts[pk], s)
	}
	for _, s := range streams {
		group := bySSRC[pair{s.key.ssrc, s.key.dst}]
		if len(group) < 2 {
			continue
		}
		var real *stream
		for _, x := range group {
			if a.media[x.key.src] != nil {
				real = x
				break
			}
		}
		if real == nil {
			real = group[0]
		}
		if s == real {
			continue
		}
		add(a.finding("rtp-injection", KindStream, a.id(s), name(s.key.src)+" → "+name(s.key.dst),
			fmt.Sprintf("%s sent %s with SSRC 0x%08x, the source of %s's stream to %s", s.key.src.Addr(), plural(s.packets, "packet"), s.key.ssrc, real.key.src.Addr(), s.key.dst),
			[]string{s.key.src.Addr().String(), s.key.dst.Addr().String(), real.key.src.Addr().String()}, s.packets, s.first, s.last))
	}
	for _, group := range byPorts {
		for _, s := range group[1:] {
			add(a.finding("ssrc-change", KindStream, a.id(s), name(s.key.src)+" → "+name(s.key.dst),
				fmt.Sprintf("SSRC changed from 0x%08x to 0x%08x on %s → %s", group[0].key.ssrc, s.key.ssrc, s.key.src, s.key.dst),
				[]string{s.key.src.Addr().String(), s.key.dst.Addr().String()}, 1, s.first, s.first))
		}
	}

	// Calls.
	for _, c := range a.callOrder {
		lbl := c.from + " → " + c.to
		hosts := []string{c.caller.String()}
		f := func(code, detail string, first, last time.Time) {
			add(a.finding(code, KindCall, c.id, lbl, detail, hosts, 1, first, last))
		}
		state := callState(c)
		end := c.end
		if end.IsZero() {
			end = a.end
		}
		if state == "answered" && c.offer != nil && c.answerSDP != nil && end.Sub(c.answer) >= 3*time.Second {
			toCaller, toCallee := c.offer.Endpoint(), c.answerSDP.Endpoint()
			n := map[netip.AddrPort]int{}
			for _, s := range streams {
				n[s.key.dst] += s.packets
			}
			in, out := n[netip.AddrPortFrom(toCaller.Addr().Unmap(), toCaller.Port())], n[netip.AddrPortFrom(toCallee.Addr().Unmap(), toCallee.Port())]
			switch {
			case in == 0 && out >= 50:
				f("one-way-audio", fmt.Sprintf("%s reached %s (%s), but nothing reached %s (%s)", plural(out, "packet"), toCallee, c.to, toCaller, c.from), c.answer, end)
			case out == 0 && in >= 50:
				f("one-way-audio", fmt.Sprintf("%s reached %s (%s), but nothing reached %s (%s)", plural(in, "packet"), toCaller, c.from, toCallee, c.to), c.answer, end)
			}
		}
		if state == "failed" {
			f("failed-call", fmt.Sprintf("ended with %d %s after %.1fs", c.status, c.reason, since(c.invite, c.end)), c.invite, c.end)
		}
		pdd := 0.0
		switch {
		case !c.ringing.IsZero():
			pdd = since(c.invite, c.ringing)
		case !c.answer.IsZero():
			pdd = since(c.invite, c.answer)
		}
		if pdd > lim.MaxSetup.Seconds() {
			f("slow-setup", fmt.Sprintf("took %.1fs from INVITE to ringing, more than %s", pdd, lim.MaxSetup), c.invite, c.invite.Add(time.Duration(pdd*float64(time.Second))))
		}
		secure := c.offer != nil && c.offer.Crypto && c.answerSDP != nil && c.answerSDP.Crypto
		if lim.RequireSRTP && state == "answered" && !secure {
			f("srtp-required", fmt.Sprintf("media was set up as %s without keys", protoOf(c)), c.answer, end)
		}
	}

	// Endpoints.
	pol := a.opts.Policy
	for _, e := range a.sortedEndpoints() {
		x := e.addr.String()
		lbl := label(e)
		f := func(code, detail string, hosts []string, count int, first, last time.Time) {
			add(a.finding(code, KindEndpoint, x, lbl, detail, hosts, count, first, last))
		}
		if scanner(e.agents) || e.scanMax >= a.opts.ScanUsers {
			why := fmt.Sprintf("asked for %s within %s", plural(e.scanMax, "extension"), a.opts.ScanWindow)
			if scanner(e.agents) {
				why = fmt.Sprintf("calls itself %q and %s", e.agents[0], why)
			}
			n := 0
			for _, k := range e.requests {
				n += k
			}
			f("sip-scanner", why, nil, n, e.first, e.scanAt)
		}
		if fails := e.authTries - e.authOK; fails >= a.opts.BruteFails {
			f("register-bruteforce", fmt.Sprintf("sent %d REGISTER requests with credentials and %d were accepted", e.authTries, e.authOK), nil, fails, e.authFirst, e.authLast)
		}
		if pol != nil && len(pol.SIPServers) > 0 && len(e.answeredReg) > 0 && !pol.Server(e.addr) {
			var who []string
			for p := range e.answeredReg {
				who = append(who, p.String())
			}
			sort.Strings(who)
			f("unknown-server", fmt.Sprintf("answered registrations of %s", strings.Join(who, ", ")), who, len(who), e.first, e.last)
		}
		if e.malformed > 0 {
			f("malformed", fmt.Sprintf("sent %s that could not be read", plural(e.malformed, "message")), nil, e.malformed, e.first, e.last)
		}
	}
	if a.counts[SIP] > 0 {
		add(a.finding("plain-sip", KindNet, "network", "SIP over UDP", fmt.Sprintf("%s of SIP crossed the network unencrypted", plural(a.counts[SIP], "message")), nil, a.counts[SIP], a.start, a.end))
	}

	sort.SliceStable(out, func(i, j int) bool {
		if r := Rank(out[i].Level) - Rank(out[j].Level); r != 0 {
			return r > 0
		}
		ci, cj := catalogIndex(out[i].Code), catalogIndex(out[j].Code)
		if ci != cj {
			return ci < cj
		}
		if !out[i].First.Equal(out[j].First) {
			return out[i].First.Before(out[j].First)
		}
		return out[i].Subject < out[j].Subject
	})
	return out
}

func protoOf(c *call) string {
	if c.answerSDP != nil {
		return c.answerSDP.Proto
	}
	if c.offer != nil {
		return c.offer.Proto
	}
	return "RTP/AVP"
}

func catalogIndex(code string) int {
	for i, c := range Checks {
		if c.Code == code {
			return i
		}
	}
	return len(Checks)
}
