// Package rtp reads and writes RTP packets and RTCP reports (RFC 3550),
// and knows the payload types and codecs voice calls use.
package rtp

import (
	"encoding/binary"
	"errors"
)

// Errors returned by Parse and ParseRTCP.
var (
	ErrShort   = errors.New("rtp: too short")
	ErrVersion = errors.New("rtp: not version 2")
	ErrLength  = errors.New("rtp: lengths do not add up")
)

// Packet is the header of an RTP packet.
type Packet struct {
	Marker      bool
	PayloadType uint8
	Seq         uint16
	Timestamp   uint32
	SSRC        uint32
	CSRC        []uint32
	// Extension is set when the packet carries a header extension, with
	// its profile.
	Extension bool
	Profile   uint16
	// Payload is the media after the header and before any padding.
	Payload []byte
	Padding int
}

// IsRTCP reports whether a datagram looks like RTCP rather than RTP: the
// byte where RTP keeps its marker and payload type holds an RTCP packet
// type (RFC 5761 keeps the two apart on one port this way).
func IsRTCP(b []byte) bool {
	return len(b) >= 8 && b[0]>>6 == 2 && b[1] >= 192 && b[1] <= 223
}

// Parse reads an RTP packet.
func Parse(b []byte) (Packet, error) {
	if len(b) < 12 {
		return Packet{}, ErrShort
	}
	if b[0]>>6 != 2 {
		return Packet{}, ErrVersion
	}
	p := Packet{
		Marker:      b[1]&0x80 != 0,
		PayloadType: b[1] & 0x7f,
		Seq:         binary.BigEndian.Uint16(b[2:]),
		Timestamp:   binary.BigEndian.Uint32(b[4:]),
		SSRC:        binary.BigEndian.Uint32(b[8:]),
	}
	off := 12
	cc := int(b[0] & 0x0f)
	if len(b) < off+4*cc {
		return Packet{}, ErrShort
	}
	for i := range cc {
		p.CSRC = append(p.CSRC, binary.BigEndian.Uint32(b[off+4*i:]))
	}
	off += 4 * cc
	if b[0]&0x10 != 0 {
		if len(b) < off+4 {
			return Packet{}, ErrShort
		}
		p.Extension = true
		p.Profile = binary.BigEndian.Uint16(b[off:])
		n := 4 + 4*int(binary.BigEndian.Uint16(b[off+2:]))
		if len(b) < off+n {
			return Packet{}, ErrShort
		}
		off += n
	}
	end := len(b)
	if b[0]&0x20 != 0 {
		p.Padding = int(b[len(b)-1])
		if p.Padding == 0 || end-p.Padding < off {
			return Packet{}, ErrLength
		}
		end -= p.Padding
	}
	p.Payload = b[off:end]
	return p, nil
}

// Marshal writes the packet. Header extensions are written empty.
func (p Packet) Marshal() []byte {
	b := make([]byte, 12, 12+4*len(p.CSRC)+4+len(p.Payload)+p.Padding)
	b[0] = 2<<6 | byte(len(p.CSRC)&0x0f) //nolint:gosec // masked to four bits
	if p.Marker {
		b[1] = 0x80
	}
	b[1] |= p.PayloadType & 0x7f
	binary.BigEndian.PutUint16(b[2:], p.Seq)
	binary.BigEndian.PutUint32(b[4:], p.Timestamp)
	binary.BigEndian.PutUint32(b[8:], p.SSRC)
	for _, c := range p.CSRC {
		b = binary.BigEndian.AppendUint32(b, c)
	}
	if p.Extension {
		b[0] |= 0x10
		b = binary.BigEndian.AppendUint16(b, p.Profile)
		b = append(b, 0, 0)
	}
	b = append(b, p.Payload...)
	if p.Padding > 0 {
		b[0] |= 0x20
		pad := make([]byte, p.Padding)
		pad[len(pad)-1] = byte(p.Padding) //nolint:gosec // padding is under 256
		b = append(b, pad...)
	}
	return b
}

// RTCP packet types.
const (
	TypeSR   = 200
	TypeRR   = 201
	TypeSDES = 202
	TypeBYE  = 203
	TypeAPP  = 204
	TypeXR   = 207
)

// Seq compares sequence numbers across the wrap: it returns how far b is
// ahead of a, between -32768 and 32767.
func Seq(a, b uint16) int { return int(int16(b - a)) } //nolint:gosec // the wrap is the point
