// Package rtp reads and writes RTP packets and RTCP reports (RFC 3550),
// and knows the payload types and codecs voice calls use.
package rtp

import (
	"encoding/binary"
	"errors"
	"fmt"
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

// Block is a reception report: what one receiver says about one source.
type Block struct {
	SSRC uint32
	// FractionLost is the share lost since the last report, in 256ths.
	FractionLost uint8
	// Lost is the cumulative number lost; it can be negative when
	// duplicates arrived.
	Lost    int32
	Highest uint32
	// Jitter is in timestamp units of the source.
	Jitter uint32
	// LSR is the middle of the NTP timestamp of the last sender report
	// received from the source; DLSR the delay since it, in 1/65536 s.
	LSR, DLSR uint32
}

// Report is one RTCP packet of a compound datagram.
type Report struct {
	Type uint8
	SSRC uint32
	// Sender information, for sender reports.
	NTP     uint64
	RTPTime uint32
	Packets uint32
	Octets  uint32
	Blocks  []Block
	// CNAME is the canonical name of a source description.
	CNAME string
	// Sources lists the sources leaving, for BYE.
	Sources []uint32
}

// NTPMiddle returns the middle 32 bits of the NTP timestamp, as LSR
// fields quote it.
func (r Report) NTPMiddle() uint32 { return uint32(r.NTP >> 16) } //nolint:gosec // the middle 32 bits are wanted

const maxReports = 32

// ParseRTCP reads a compound RTCP datagram. Every packet's length must
// fit, and together they must fill the datagram.
func ParseRTCP(b []byte) ([]Report, error) {
	var out []Report
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, ErrShort
		}
		if b[0]>>6 != 2 {
			return nil, ErrVersion
		}
		n := 4 * (int(binary.BigEndian.Uint16(b[2:])) + 1)
		if n > len(b) {
			return nil, fmt.Errorf("%w: packet of %d bytes in %d", ErrLength, n, len(b))
		}
		if len(out) == maxReports {
			return nil, fmt.Errorf("%w: more than %d packets", ErrLength, maxReports)
		}
		r, err := report(b[:n])
		if err != nil {
			return nil, err
		}
		out = append(out, r)
		b = b[n:]
	}
	if len(out) == 0 {
		return nil, ErrShort
	}
	return out, nil
}

func report(b []byte) (Report, error) {
	count := int(b[0] & 0x1f)
	r := Report{Type: b[1]}
	body := b[4:]
	if b[0]&0x20 != 0 {
		pad := int(b[len(b)-1])
		if pad == 0 || pad > len(body) {
			return Report{}, ErrLength
		}
		body = body[:len(body)-pad]
	}
	switch r.Type {
	case TypeSR, TypeRR:
		head := 4
		if r.Type == TypeSR {
			head = 24
		}
		if len(body) < head+24*count {
			return Report{}, ErrShort
		}
		r.SSRC = binary.BigEndian.Uint32(body)
		if r.Type == TypeSR {
			r.NTP = binary.BigEndian.Uint64(body[4:])
			r.RTPTime = binary.BigEndian.Uint32(body[12:])
			r.Packets = binary.BigEndian.Uint32(body[16:])
			r.Octets = binary.BigEndian.Uint32(body[20:])
		}
		for i := range count {
			x := body[head+24*i:]
			lost := int32(binary.BigEndian.Uint32(x[4:])<<8) >> 8 //nolint:gosec // sign-extends the 24-bit count
			r.Blocks = append(r.Blocks, Block{
				SSRC: binary.BigEndian.Uint32(x), FractionLost: x[4], Lost: lost,
				Highest: binary.BigEndian.Uint32(x[8:]), Jitter: binary.BigEndian.Uint32(x[12:]),
				LSR: binary.BigEndian.Uint32(x[16:]), DLSR: binary.BigEndian.Uint32(x[20:]),
			})
		}
	case TypeSDES:
		// Only the first chunk's CNAME is kept.
		if count > 0 && len(body) >= 4 {
			r.SSRC = binary.BigEndian.Uint32(body)
			items := body[4:]
			for len(items) >= 2 && items[0] != 0 {
				n := int(items[1])
				if len(items) < 2+n {
					return Report{}, ErrShort
				}
				if items[0] == 1 {
					r.CNAME = string(items[2 : 2+n])
				}
				items = items[2+n:]
			}
		}
	case TypeBYE:
		if len(body) < 4*count {
			return Report{}, ErrShort
		}
		for i := range count {
			r.Sources = append(r.Sources, binary.BigEndian.Uint32(body[4*i:]))
		}
		if count > 0 {
			r.SSRC = r.Sources[0]
		}
	default:
		if len(body) >= 4 {
			r.SSRC = binary.BigEndian.Uint32(body)
		}
	}
	return r, nil
}

// Marshal writes the report as one RTCP packet.
func (r Report) Marshal() []byte {
	// The count in the first byte: report blocks, SDES chunks or BYE
	// sources.
	count := 0
	switch r.Type {
	case TypeSR, TypeRR:
		count = len(r.Blocks)
	case TypeSDES:
		count = 1
	case TypeBYE:
		count = len(r.Sources)
	}
	b := []byte{2<<6 | byte(count&0x1f), r.Type, 0, 0} //nolint:gosec // masked to five bits
	switch r.Type {
	case TypeSR, TypeRR:
		b = binary.BigEndian.AppendUint32(b, r.SSRC)
		if r.Type == TypeSR {
			b = binary.BigEndian.AppendUint64(b, r.NTP)
			b = binary.BigEndian.AppendUint32(b, r.RTPTime)
			b = binary.BigEndian.AppendUint32(b, r.Packets)
			b = binary.BigEndian.AppendUint32(b, r.Octets)
		}
		for _, x := range r.Blocks {
			b = binary.BigEndian.AppendUint32(b, x.SSRC)
			b = binary.BigEndian.AppendUint32(b, uint32(x.FractionLost)<<24|uint32(x.Lost)&0xffffff) //nolint:gosec // the 24-bit field is masked
			b = binary.BigEndian.AppendUint32(b, x.Highest)
			b = binary.BigEndian.AppendUint32(b, x.Jitter)
			b = binary.BigEndian.AppendUint32(b, x.LSR)
			b = binary.BigEndian.AppendUint32(b, x.DLSR)
		}
	case TypeSDES:
		b = binary.BigEndian.AppendUint32(b, r.SSRC)
		name := r.CNAME
		if len(name) > 255 {
			name = name[:255]
		}
		b = append(b, 1, byte(len(name))) //nolint:gosec // cut to 255 above
		b = append(b, name...)
		b = append(b, 0)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	case TypeBYE:
		for _, s := range r.Sources {
			b = binary.BigEndian.AppendUint32(b, s)
		}
	default:
		b = binary.BigEndian.AppendUint32(b, r.SSRC)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)/4-1)) //nolint:gosec // reports built here are small
	return b
}

// Compound joins reports into one datagram.
func Compound(rs ...Report) []byte {
	var b []byte
	for _, r := range rs {
		b = append(b, r.Marshal()...)
	}
	return b
}

// Seq compares sequence numbers across the wrap: it returns how far b is
// ahead of a, between -32768 and 32767.
func Seq(a, b uint16) int { return int(int16(b - a)) } //nolint:gosec // the wrap is the point
