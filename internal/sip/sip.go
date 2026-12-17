// Package sip reads and writes SIP messages (RFC 3261) as they travel over
// UDP, and the SDP bodies (RFC 4566) that set up their media.
package sip

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Port is the registered SIP port.
const Port = 5060

// Errors returned by Parse.
var (
	ErrNotSIP  = errors.New("sip: not a SIP message")
	ErrTooBig  = errors.New("sip: message too large")
	ErrHeaders = errors.New("sip: bad headers")
)

const (
	maxSize    = 16 << 10
	maxHeaders = 96
)

// Message is a SIP request or response.
type Message struct {
	// Method and URI are set on requests; Status and Reason on responses.
	Method string
	URI    string
	Status int
	Reason string
	// Headers keeps each header under its full, canonical name, in the
	// order it came.
	Headers []Header
	Body    []byte
}

// Header is one header line.
type Header struct{ Name, Value string }

// Request reports whether the message is a request.
func (m Message) Request() bool { return m.Method != "" }

var compact = map[string]string{
	"i": "Call-ID", "f": "From", "t": "To", "v": "Via", "m": "Contact", "l": "Content-Length",
	"c": "Content-Type", "k": "Supported", "s": "Subject", "e": "Content-Encoding",
}

var canonical = map[string]string{
	"call-id": "Call-ID", "cseq": "CSeq", "www-authenticate": "WWW-Authenticate", "user-agent": "User-Agent",
}

// Canonical returns the full, canonical form of a header name.
func Canonical(name string) string {
	if full, ok := compact[strings.ToLower(name)]; ok && len(name) == 1 {
		return full
	}
	l := strings.ToLower(name)
	if c, ok := canonical[l]; ok {
		return c
	}
	parts := strings.Split(l, "-")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "-")
}

// Get returns the first value of a header.
func (m Message) Get(name string) string {
	name = Canonical(name)
	for _, h := range m.Headers {
		if h.Name == name {
			return h.Value
		}
	}
	return ""
}

// CallID is the Call-ID header.
func (m Message) CallID() string { return m.Get("Call-ID") }

// CSeq returns the number and method of the CSeq header.
func (m Message) CSeq() (int, string) {
	f := strings.Fields(m.Get("CSeq"))
	if len(f) != 2 {
		return 0, ""
	}
	n, err := strconv.Atoi(f[0])
	if err != nil {
		return 0, ""
	}
	return n, strings.ToUpper(f[1])
}

// Parse reads a SIP message from one datagram.
func Parse(b []byte) (Message, error) {
	if len(b) > maxSize {
		return Message{}, fmt.Errorf("%w: %d bytes", ErrTooBig, len(b))
	}
	head, body, found := bytes.Cut(b, []byte("\r\n\r\n"))
	if !found {
		head, body, found = bytes.Cut(b, []byte("\n\n"))
		if !found {
			head, body = bytes.TrimRight(b, "\r\n"), nil
		}
	}
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	var m Message
	f := strings.SplitN(lines[0], " ", 3)
	switch {
	case len(f) == 3 && f[0] == "SIP/2.0":
		code, err := strconv.Atoi(f[1])
		if err != nil || code < 100 || code > 699 {
			return Message{}, fmt.Errorf("%w: status %q", ErrNotSIP, f[1])
		}
		m.Status, m.Reason = code, f[2]
	case len(f) == 3 && f[2] == "SIP/2.0" && token(f[0]):
		m.Method, m.URI = f[0], f[1]
	default:
		return Message{}, ErrNotSIP
	}
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && len(m.Headers) > 0 {
			// A folded line continues the header above.
			m.Headers[len(m.Headers)-1].Value += " " + strings.TrimSpace(line)
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || !token(name) {
			return Message{}, fmt.Errorf("%w: %q", ErrHeaders, line)
		}
		if len(m.Headers) == maxHeaders {
			return Message{}, fmt.Errorf("%w: more than %d", ErrTooBig, maxHeaders)
		}
		m.Headers = append(m.Headers, Header{Canonical(name), strings.TrimSpace(value)})
	}
	if l := m.Get("Content-Length"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 0 || n > len(body) {
			return Message{}, fmt.Errorf("%w: content length %q for %d bytes", ErrHeaders, l, len(body))
		}
		body = body[:n]
	}
	if len(body) > 0 {
		m.Body = body
	}
	return m, nil
}

func token(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		ok := r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("-.!%*_+`'~", r)
		if !ok {
			return false
		}
	}
	return true
}

// Marshal writes the message, setting Content-Length.
func (m Message) Marshal() []byte {
	var b bytes.Buffer
	if m.Request() {
		fmt.Fprintf(&b, "%s %s SIP/2.0\r\n", m.Method, m.URI)
	} else {
		fmt.Fprintf(&b, "SIP/2.0 %d %s\r\n", m.Status, m.Reason)
	}
	for _, h := range m.Headers {
		if h.Name != "Content-Length" {
			fmt.Fprintf(&b, "%s: %s\r\n", h.Name, h.Value)
		}
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(m.Body))
	b.Write(m.Body)
	return b.Bytes()
}

// User returns the user part of the URI in a From, To or Contact header
// value, or of a bare URI: "Bob" <sip:201@pbx> gives 201.
func User(v string) string {
	if i := strings.IndexByte(v, '<'); i >= 0 {
		v = v[i+1:]
		if j := strings.IndexByte(v, '>'); j >= 0 {
			v = v[:j]
		}
	} else if j := strings.IndexByte(v, ';'); j >= 0 {
		v = v[:j]
	}
	v = strings.TrimSpace(v)
	for _, s := range []string{"sips:", "sip:", "tel:"} {
		if strings.HasPrefix(strings.ToLower(v), s) {
			v = v[len(s):]
			break
		}
	}
	if at := strings.IndexByte(v, '@'); at >= 0 {
		return v[:at]
	}
	if strings.ContainsAny(v, ".:") {
		return ""
	}
	return v
}

// Media is one m= section of an SDP body.
type Media struct {
	Kind  string `json:"kind"`
	Addr  netip.Addr
	Port  uint16 `json:"port"`
	Proto string `json:"proto"`
	// Types maps the payload types offered to their codec names, in the
	// form "PCMU/8000".
	Types map[uint8]string `json:"types"`
	Order []uint8          `json:"order"`
	// Direction is sendrecv, sendonly, recvonly or inactive.
	Direction string `json:"direction"`
	Ptime     int    `json:"ptime,omitempty"`
	// Crypto is set when keys for SRTP are offered with a=crypto, or the
	// profile is a secure one.
	Crypto bool `json:"crypto"`
}

// Endpoint is where the media should arrive.
func (m Media) Endpoint() netip.AddrPort { return netip.AddrPortFrom(m.Addr, m.Port) }

// SDP is a session description.
type SDP struct {
	Origin string
	Addr   netip.Addr
	Media  []Media
}

// Audio returns the first audio section.
func (s SDP) Audio() (Media, bool) {
	for _, m := range s.Media {
		if m.Kind == "audio" {
			return m, true
		}
	}
	return Media{}, false
}

// ParseSDP reads a session description. Lines it does not need are
// skipped; a broken one it needs is an error.
func ParseSDP(b []byte) (SDP, error) {
	var s SDP
	var cur *Media
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if len(line) < 2 || line[1] != '=' {
			continue
		}
		v := line[2:]
		switch line[0] {
		case 'o':
			s.Origin = v
		case 'c':
			f := strings.Fields(v)
			if len(f) < 3 {
				return SDP{}, fmt.Errorf("sdp: bad connection %q", v)
			}
			a, err := netip.ParseAddr(strings.Split(f[2], "/")[0])
			if err != nil {
				return SDP{}, fmt.Errorf("sdp: bad connection %q", v)
			}
			if cur != nil {
				cur.Addr = a
			} else {
				s.Addr = a
			}
		case 'm':
			f := strings.Fields(v)
			if len(f) < 3 {
				return SDP{}, fmt.Errorf("sdp: bad media %q", v)
			}
			port, err := strconv.ParseUint(strings.Split(f[1], "/")[0], 10, 16)
			if err != nil {
				return SDP{}, fmt.Errorf("sdp: bad media port %q", f[1])
			}
			m := Media{Kind: f[0], Port: uint16(port), Proto: f[2], Types: map[uint8]string{}, Direction: "sendrecv", Addr: s.Addr,
				Crypto: strings.Contains(f[2], "SAVP")}
			for _, t := range f[3:] {
				pt, err := strconv.ParseUint(t, 10, 7)
				if err != nil {
					continue
				}
				m.Order = append(m.Order, uint8(pt))
				if c, ok := staticNames[uint8(pt)]; ok {
					m.Types[uint8(pt)] = c
				}
			}
			s.Media = append(s.Media, m)
			cur = &s.Media[len(s.Media)-1]
		case 'a':
			if cur == nil {
				continue
			}
			name, val, _ := strings.Cut(v, ":")
			switch name {
			case "rtpmap":
				pt, codec, ok := strings.Cut(val, " ")
				n, err := strconv.ParseUint(pt, 10, 7)
				if ok && err == nil {
					cur.Types[uint8(n)] = strings.TrimSpace(codec)
				}
			case "ptime":
				cur.Ptime, _ = strconv.Atoi(strings.TrimSpace(val))
			case "crypto":
				cur.Crypto = true
			case "sendrecv", "sendonly", "recvonly", "inactive":
				cur.Direction = name
			}
		}
	}
	return s, nil
}

var staticNames = map[uint8]string{0: "PCMU/8000", 3: "GSM/8000", 4: "G723/8000", 8: "PCMA/8000", 9: "G722/8000", 13: "CN/8000", 18: "G729/8000"}

// Codec splits "opus/48000/2" into its name and clock rate.
func Codec(s string) (string, int) {
	f := strings.Split(s, "/")
	rate := 0
	if len(f) > 1 {
		rate, _ = strconv.Atoi(f[1])
	}
	return f[0], rate
}

// Marshal writes the description of one audio stream.
func (m Media) Marshal(origin string) []byte {
	var b strings.Builder
	ip := "IP4"
	if m.Addr.Is6() {
		ip = "IP6"
	}
	fmt.Fprintf(&b, "v=0\r\no=%s\r\ns=call\r\nc=IN %s %s\r\nt=0 0\r\n", origin, ip, m.Addr)
	types := m.Order
	if len(types) == 0 {
		for pt := range m.Types {
			types = append(types, pt)
		}
		sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	}
	fmt.Fprintf(&b, "m=%s %d %s", m.Kind, m.Port, m.Proto)
	for _, pt := range types {
		fmt.Fprintf(&b, " %d", pt)
	}
	b.WriteString("\r\n")
	for _, pt := range types {
		if c, ok := m.Types[pt]; ok {
			fmt.Fprintf(&b, "a=rtpmap:%d %s\r\n", pt, c)
		}
	}
	if m.Ptime > 0 {
		fmt.Fprintf(&b, "a=ptime:%d\r\n", m.Ptime)
	}
	if m.Crypto && !strings.Contains(m.Proto, "SAVP") {
		b.WriteString("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:ZGVtby1rZXktbm90LXNlY3JldC0wMTIzNDU2Nzg5\r\n")
	}
	if m.Direction != "" {
		fmt.Fprintf(&b, "a=%s\r\n", m.Direction)
	}
	return []byte(b.String())
}
