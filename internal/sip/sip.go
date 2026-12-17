// Package sip reads and writes SIP messages (RFC 3261) as they travel over
// UDP, and the SDP bodies (RFC 4566) that set up their media.
package sip

import (
	"bytes"
	"errors"
	"fmt"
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

var staticNames = map[uint8]string{0: "PCMU/8000", 3: "GSM/8000", 4: "G723/8000", 8: "PCMA/8000", 9: "G722/8000", 13: "CN/8000", 18: "G729/8000"}
