package voip

// Levels of a finding.
const (
	Info = "info"
	Warn = "warn"
	Bad  = "bad"
)

// Rank orders levels: bad above warn above info.
func Rank(level string) int {
	switch level {
	case Bad:
		return 3
	case Warn:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Kinds of subject a finding is about.
const (
	KindCall     = "call"
	KindStream   = "stream"
	KindEndpoint = "endpoint"
	KindNet      = "network"
)

// Check describes one kind of finding.
type Check struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Title string `json:"title"`
	// Why says what the finding means and why it matters.
	Why string `json:"why"`
	// Fix says what to do about it.
	Fix string `json:"fix"`
	// Policy is set on checks that run only with a policy.
	Policy bool `json:"policy,omitempty"`
}

// Checks is every finding jitterbug can raise, worst first.
var Checks = []Check{
	{"poor-mos", Bad, "Call quality is poor",
		"The E-model rates this direction of the call below 3.1: most listeners would call it poor or bad, with words lost and people talking over each other. Loss, late packets and delay together put it there.",
		"Look at the loss and jitter of the stream and where on the path they start: a congested uplink, a Wi-Fi hop or a link without voice priority are the usual causes.", false},
	{"one-way-audio", Bad, "Audio flows one way only",
		"The call was answered, but media arrived in one direction only. One side hears the other and the other hears nothing. NAT that rewrites addresses without fixing the SDP, a firewall that drops the return port range or a wrong media address in the SDP are the usual causes.",
		"Compare the media address each side announced in its SDP with the address its packets came from, and check the firewall and NAT rules for the RTP port range.", false},
	{"rtp-injection", Bad, "Someone else sends media into a call",
		"Packets carrying the synchronisation source of a call's stream arrived from an address that is not the party of the call. Anyone who can guess or see the ports and SSRC can play audio into a call this way.",
		"Find the sending host and take it off the network. Encrypt media with SRTP so injected packets fail authentication, and make phones accept media only from the address in the SDP.", false},
	{"sip-scanner", Bad, "SIP scanner at work",
		"A host sent SIP requests with the user agent of a known scanner, or asked for many different extensions in a short time. This is how attackers find extensions to break into and toll-fraud.",
		"Block the host at the edge. Do not expose SIP to the internet unless it is needed; when it is, allow the trunk provider's addresses only and rate-limit the rest.", false},
	{"register-bruteforce", Bad, "Guessing SIP passwords",
		"A host had many REGISTER attempts refused for wrong credentials. Someone is trying passwords for extensions; a found one is used to place calls at the owner's cost.",
		"Block the host, check which extensions were attacked, and give them long random passwords. Lock out or rate-limit failed registrations on the PBX.", false},
	{"low-mos", Warn, "Call quality below the policy",
		"The E-model rates this direction of the call below the policy's minimum score. Listeners notice the impairment even if the call is usable.",
		"Look at loss, late packets and jitter of the stream. Mark voice with DSCP 46 and give it priority on every hop.", false},
	{"packet-loss", Warn, "Packets lost",
		"More RTP packets went missing than the policy allows. Each lost packet is 20 milliseconds or so of silence or concealment.",
		"Find where packets are dropped: interface errors, a full queue on an uplink, or Wi-Fi retries. Prioritise voice.", false},
	{"burst-loss", Warn, "Losses come in bursts",
		"Lost packets came together rather than one at a time. Concealment hides a single lost packet well, but a burst takes out whole syllables, so the same loss rate sounds much worse.",
		"Bursts point at queues that overflow, Wi-Fi roaming or a link that drops out. Look at what else crosses the path at those moments.", false},
	{"high-jitter", Warn, "Jitter above the policy",
		"Packets arrived with uneven spacing: the mean interarrival jitter (RFC 3550) is above the policy's limit. A jitter buffer has to hold packets longer to smooth it out, which adds delay, or discard the late ones.",
		"Give voice its own queue with priority, and keep large transfers from sharing a slow link with calls.", false},
	{"late-packets", Warn, "Packets arrive too late to be played",
		"Some packets arrived later than the jitter buffer could wait for them; a phone discards those, so they count as lost although the network delivered them.",
		"Reduce jitter on the path, or make the jitter buffer larger or adaptive on the phones.", false},
	{"codec-mismatch", Warn, "Media does not match what was agreed",
		"The RTP payload type of a stream is not one the receiver offered in its SDP. The receiver may play noise or nothing, and something between the two sides changed the media without telling the signalling.",
		"Check the codec lists on both sides and on any media gateway or session border controller between them.", false},
	{"srtp-required", Warn, "Media not encrypted",
		"The policy requires SRTP but this call's media was set up as plain RTP. Anyone on the path can record the conversation and play it back.",
		"Turn on SRTP on the phones and the PBX, and refuse calls that offer plain RTP.", true},
	{"no-dscp", Warn, "Voice not marked for priority",
		"RTP packets left the sender without the DSCP mark the policy expects (46, expedited forwarding, by default). Routers and switches cannot give unmarked voice priority, so it waits behind bulk traffic.",
		"Set the voice DSCP on the phones or softphones, and make sure switches trust and keep the mark.", false},
	{"failed-call", Warn, "Call failed",
		"A call ended with an error response rather than being answered, refused as busy or cancelled. Server errors and unknown numbers here mean callers cannot reach who they want.",
		"Look at the status and the server that sent it: routing, trunk capacity, codec negotiation and authentication are the usual causes.", false},
	{"slow-setup", Warn, "Slow call setup",
		"It took longer than the policy allows from the INVITE until the call rang or was answered. Callers hear silence and hang up.",
		"Look at DNS lookups, authentication round trips and trunk response times in the signalling of the call.", false},
	{"unknown-server", Warn, "SIP server the policy does not list",
		"A host answered registrations although the policy does not list it as a SIP server. Phones registering there can be redirected, overheard or used for toll fraud.",
		"Find out what the host is. Fix phones that were given its address, or add it to the policy if it is a new server.", true},
	{"plain-sip", Info, "SIP signalling in the clear",
		"SIP was sent over UDP without TLS. Anyone on the path can read who calls whom, the numbers dialled and the media addresses, and can forge messages.",
		"Use SIP over TLS (port 5061) between phones, the PBX and the trunk where they support it.", false},
	{"missing-rtcp", Info, "Stream without RTCP",
		"A sender kept a stream going without sending RTCP reports. Without them neither side learns the loss, jitter and round trip the other sees, and monitoring is blind.",
		"Turn RTCP on in the phone or softphone settings.", false},
	{"ssrc-change", Info, "Stream source changed mid-call",
		"The same ports carried RTP with a new synchronisation source. Phones do this when they are put on hold and resumed or when media is re-routed; receivers that do not expect it play a gap.",
		"Usually harmless. If calls drop audio at these moments, look at hold, transfer and re-INVITE handling.", false},
	{"timestamp-jump", Info, "RTP timestamps jump",
		"A stream's RTP timestamp jumped far more than the packets in between account for. Receivers may stretch, cut or drop audio at the jump.",
		"Usually a phone or gateway restarting its clock; look at the device if audio cuts out at these moments.", false},
	{"malformed", Info, "Messages that could not be read",
		"Some SIP or RTCP messages could not be decoded. A few are often cut captures; many from one host are a fuzzer, a broken device or an attack on parsers.",
		"Look at the hosts that sent them. Capture with a larger snap length if the frames were cut.", false},
}

var catalog = func() map[string]Check {
	m := make(map[string]Check, len(Checks))
	for _, c := range Checks {
		m[c.Code] = c
	}
	return m
}()

// CheckFor returns the check of a code.
func CheckFor(code string) Check { return catalog[code] }
