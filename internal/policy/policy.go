// Package policy reads what a voice network is meant to look like: its
// subnets, its SIP servers, and the quality and protection calls must
// have.
//
//	# The office and its telephony subnets.
//	network 192.0.2.0/24 2001:db8:1::/64
//
//	# The PBX and the trunk provider; nobody else should answer SIP.
//	sip-server 192.0.2.5 198.51.100.20
//
//	# What a good call looks like here.
//	min-mos 3.6
//	max-jitter 30ms
//	max-loss 1%
//	jitter-buffer 60ms
//	max-setup 4s
//
//	# Voice is marked expedited forwarding, and media is encrypted.
//	dscp 46
//	require srtp
package policy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Defaults used when a policy does not say, or there is none.
const (
	DefaultMinMOS       = 3.6
	DefaultMaxJitter    = 30 * time.Millisecond
	DefaultMaxLoss      = 1.0
	DefaultJitterBuffer = 60 * time.Millisecond
	DefaultMaxSetup     = 4 * time.Second
	DefaultDSCP         = 46
)

// Policy is a parsed policy file. Zero values mean "not said".
type Policy struct {
	Source     string         `json:"source"`
	Networks   []netip.Prefix `json:"networks"`
	SIPServers []netip.Addr   `json:"sipServers"`
	MinMOS     float64        `json:"minMos,omitempty"`
	MaxJitter  time.Duration  `json:"maxJitter,omitempty"`
	// MaxLoss is in percent.
	MaxLoss      float64       `json:"maxLoss,omitempty"`
	JitterBuffer time.Duration `json:"jitterBuffer,omitempty"`
	MaxSetup     time.Duration `json:"maxSetup,omitempty"`
	// DSCP is the code point voice must carry; -1 turns the check off.
	DSCP        int  `json:"dscp,omitempty"`
	RequireSRTP bool `json:"requireSrtp,omitempty"`
}

// Limits are the thresholds in force: the policy's, or the defaults.
type Limits struct {
	MinMOS       float64       `json:"minMos"`
	MaxJitter    time.Duration `json:"maxJitter"`
	MaxLoss      float64       `json:"maxLoss"`
	JitterBuffer time.Duration `json:"jitterBuffer"`
	MaxSetup     time.Duration `json:"maxSetup"`
	DSCP         int           `json:"dscp"`
	RequireSRTP  bool          `json:"requireSrtp"`
}

// Limits returns the thresholds of p, which may be nil.
func (p *Policy) Limits() Limits {
	l := Limits{DefaultMinMOS, DefaultMaxJitter, DefaultMaxLoss, DefaultJitterBuffer, DefaultMaxSetup, DefaultDSCP, false}
	if p == nil {
		return l
	}
	if p.MinMOS > 0 {
		l.MinMOS = p.MinMOS
	}
	if p.MaxJitter > 0 {
		l.MaxJitter = p.MaxJitter
	}
	if p.MaxLoss > 0 {
		l.MaxLoss = p.MaxLoss
	}
	if p.JitterBuffer > 0 {
		l.JitterBuffer = p.JitterBuffer
	}
	if p.MaxSetup > 0 {
		l.MaxSetup = p.MaxSetup
	}
	if p.DSCP != 0 {
		l.DSCP = p.DSCP
	}
	l.RequireSRTP = p.RequireSRTP
	return l
}

// Local reports whether a lies in one of the networks.
func (p *Policy) Local(a netip.Addr) bool {
	a = a.Unmap()
	return slices.ContainsFunc(p.Networks, func(pr netip.Prefix) bool { return pr.Contains(a) })
}

// Server reports whether a is a listed SIP server.
func (p *Policy) Server(a netip.Addr) bool { return slices.Contains(p.SIPServers, a.Unmap()) }

const maxLine = 64 << 10

// Load reads a policy. The first problem is returned as "source:line:
// message" and nothing is loaded.
func Load(r io.Reader, source string) (*Policy, error) {
	p := &Policy{Source: source, Networks: []netip.Prefix{}, SIPServers: []netip.Addr{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), maxLine)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		f := strings.Fields(text)
		if len(f) == 0 {
			continue
		}
		if err := p.statement(f); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, line, err)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%s:%d: line longer than %d bytes", source, line+1, maxLine)
		}
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return p, nil
}

func (p *Policy) statement(f []string) error {
	one := func() (string, error) {
		if len(f) != 2 {
			return "", fmt.Errorf("%s takes one value", f[0])
		}
		return f[1], nil
	}
	switch f[0] {
	case "network":
		if len(f) < 2 {
			return errors.New("network needs at least one prefix")
		}
		for _, s := range f[1:] {
			pr, err := prefix(s)
			if err != nil {
				return err
			}
			if slices.Contains(p.Networks, pr) {
				return fmt.Errorf("network %s is listed twice", pr)
			}
			p.Networks = append(p.Networks, pr)
		}
		return nil
	case "sip-server":
		if len(f) < 2 {
			return errors.New("sip-server needs at least one address")
		}
		for _, s := range f[1:] {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" || a.IsMulticast() || a.IsUnspecified() {
				return fmt.Errorf("%q is not a unicast IP address", s)
			}
			if a = a.Unmap(); !slices.Contains(p.SIPServers, a) {
				p.SIPServers = append(p.SIPServers, a)
			}
		}
		return nil
	case "min-mos":
		v, err := one()
		if err != nil {
			return err
		}
		x, err := strconv.ParseFloat(v, 64)
		if err != nil || x < 1 || x > 4.5 {
			return fmt.Errorf("min-mos takes a score from 1 to 4.5, not %q", v)
		}
		p.MinMOS = x
		return nil
	case "max-jitter", "jitter-buffer", "max-setup":
		v, err := one()
		if err != nil {
			return err
		}
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 || d > time.Minute {
			return fmt.Errorf("%s takes a duration such as 30ms, not %q", f[0], v)
		}
		switch f[0] {
		case "max-jitter":
			p.MaxJitter = d
		case "jitter-buffer":
			p.JitterBuffer = d
		default:
			p.MaxSetup = d
		}
		return nil
	case "max-loss":
		v, err := one()
		if err != nil {
			return err
		}
		x, err := strconv.ParseFloat(strings.TrimSuffix(v, "%"), 64)
		if err != nil || x <= 0 || x > 100 {
			return fmt.Errorf("max-loss takes a percentage such as 1%%, not %q", v)
		}
		p.MaxLoss = x
		return nil
	case "dscp":
		v, err := one()
		if err != nil {
			return err
		}
		switch strings.ToLower(v) {
		case "off":
			p.DSCP = -1
		case "ef":
			p.DSCP = 46
		default:
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 63 {
				return fmt.Errorf("dscp takes a code point from 1 to 63, ef or off, not %q", v)
			}
			p.DSCP = n
		}
		return nil
	case "require":
		if len(f) != 2 || f[1] != "srtp" {
			return errors.New("require takes srtp")
		}
		p.RequireSRTP = true
		return nil
	}
	return fmt.Errorf("unknown statement %q", f[0])
}

func prefix(s string) (netip.Prefix, error) {
	pr, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a prefix such as 192.0.2.0/24", s)
	}
	if pr.Masked() != pr {
		return netip.Prefix{}, fmt.Errorf("prefix %s has host bits set; did you mean %s?", s, pr.Masked())
	}
	return pr, nil
}

// Format writes a policy in the form Load reads, with a comment on top.
func Format(w io.Writer, p *Policy, comment string) error {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(comment), "\n") {
		if l != "" {
			fmt.Fprintf(&b, "# %s\n", l)
		}
	}
	block := func(lines ...string) {
		var kept []string
		for _, l := range lines {
			if l != "" {
				kept = append(kept, l)
			}
		}
		if len(kept) > 0 {
			b.WriteString("\n" + strings.Join(kept, "\n") + "\n")
		}
	}
	list := func(name string, xs []string) string {
		if len(xs) == 0 {
			return ""
		}
		return name + " " + strings.Join(xs, " ")
	}
	var nets, servers []string
	for _, pr := range p.Networks {
		nets = append(nets, pr.String())
	}
	for _, a := range p.SIPServers {
		servers = append(servers, a.String())
	}
	block(list("network", nets), list("sip-server", servers))
	opt := func(set bool, s string) string {
		if !set {
			return ""
		}
		return s
	}
	block(
		opt(p.MinMOS > 0, "min-mos "+strconv.FormatFloat(p.MinMOS, 'f', -1, 64)),
		opt(p.MaxJitter > 0, "max-jitter "+p.MaxJitter.String()),
		opt(p.MaxLoss > 0, "max-loss "+strconv.FormatFloat(p.MaxLoss, 'f', -1, 64)+"%"),
		opt(p.JitterBuffer > 0, "jitter-buffer "+p.JitterBuffer.String()),
		opt(p.MaxSetup > 0, "max-setup "+p.MaxSetup.String()),
	)
	dscp := ""
	switch {
	case p.DSCP < 0:
		dscp = "dscp off"
	case p.DSCP > 0:
		dscp = "dscp " + strconv.Itoa(p.DSCP)
	}
	block(dscp, opt(p.RequireSRTP, "require srtp"))
	_, err := io.WriteString(w, b.String())
	return err
}
