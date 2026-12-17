package rtp

import (
	"strings"
)

// Codec describes how a payload type is coded and what the E-model of
// ITU-T G.107 expects of it.
type Codec struct {
	Name string `json:"name"`
	// Rate is the RTP clock rate in hertz.
	Rate int `json:"rate"`
	// Ie is the equipment impairment of the codec with no loss, and Bpl
	// its robustness against loss, from ITU-T G.113 Appendix I.
	Ie  float64 `json:"ie"`
	Bpl float64 `json:"bpl"`
	// Lookahead is the delay the coder adds beyond one frame, in
	// milliseconds.
	Lookahead float64 `json:"lookahead"`
	// Kind is audio, video or event (DTMF and comfort noise).
	Kind string `json:"kind"`
}

// Voice reports whether the codec carries speech the E-model can rate.
func (c Codec) Voice() bool { return c.Kind == "audio" }

var known = map[string]Codec{
	"PCMU":            {"PCMU", 8000, 0, 25.1, 0, "audio"},
	"PCMA":            {"PCMA", 8000, 0, 25.1, 0, "audio"},
	"G722":            {"G722", 8000, 0, 25.1, 1.5, "audio"},
	"G729":            {"G729", 8000, 11, 19, 5, "audio"},
	"G723":            {"G723", 8000, 15, 16.1, 7.5, "audio"},
	"GSM":             {"GSM", 8000, 20, 10, 0, "audio"},
	"ILBC":            {"iLBC", 8000, 10, 32, 5, "audio"},
	"OPUS":            {"opus", 48000, 0, 30, 6.5, "audio"},
	"AMR":             {"AMR", 8000, 5, 10, 5, "audio"},
	"AMR-WB":          {"AMR-WB", 16000, 0, 13, 5, "audio"},
	"SPEEX":           {"speex", 8000, 8, 20, 5, "audio"},
	"TELEPHONE-EVENT": {"telephone-event", 8000, 0, 0, 0, "event"},
	"CN":              {"CN", 8000, 0, 0, 0, "event"},
	"H264":            {"H264", 90000, 0, 0, 0, "video"},
	"VP8":             {"VP8", 90000, 0, 0, 0, "video"},
}

// static is the payload types RFC 3551 assigns.
var static = map[uint8]string{0: "PCMU", 3: "GSM", 4: "G723", 8: "PCMA", 9: "G722", 13: "CN", 18: "G729"}

// Named returns the codec of an rtpmap name such as "opus" or
// "telephone-event", with the clock rate it was given.
func Named(name string, rate int) (Codec, bool) {
	c, ok := known[strings.ToUpper(name)]
	if !ok {
		return Codec{Name: name, Rate: rate, Kind: "audio", Ie: 10, Bpl: 20}, false
	}
	if rate > 0 && c.Kind != "event" {
		c.Rate = rate
	}
	return c, true
}

// Static returns the codec of a static payload type.
func Static(pt uint8) (Codec, bool) {
	n, ok := static[pt]
	if !ok {
		return Codec{}, false
	}
	return known[n], true
}
