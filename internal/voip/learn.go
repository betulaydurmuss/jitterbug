package voip

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/betulaydurmuss/jitterbug/internal/policy"
)

// Skip is something Learn left out, and why.
type Skip struct {
	Subject string `json:"subject"`
	Reason  string `json:"reason"`
}

// Draft is a policy drafted from a capture.
type Draft struct {
	Policy  *policy.Policy `json:"policy"`
	Skipped []Skip         `json:"skipped"`
}

// Learn drafts a policy from what was heard: the networks, the SIP
// servers, SRTP when every call used it, and the DSCP every voice stream
// carried. Thresholds are left at their defaults. Servers with serious
// findings against them are left out, with the reason.
func (a *Auditor) Learn() Draft {
	d := Draft{Policy: &policy.Policy{Source: "learned", Networks: a.networks(), SIPServers: []netip.Addr{}}, Skipped: []Skip{}}
	if a.opts.Policy != nil && len(a.opts.Policy.Networks) == 0 {
		d.Policy.Networks = slices.Clone(d.Policy.Networks)
	}
	fs := a.derive()
	bad := map[string]string{}
	for _, f := range fs {
		if f.Kind == KindEndpoint && f.Level == Bad {
			bad[f.Subject] = f.Code
		}
	}
	proxies := a.proxies()
	for _, e := range a.sortedEndpoints() {
		if !proxies[e.addr] && len(e.answeredReg) == 0 {
			continue
		}
		if code, ok := bad[e.addr.String()]; ok {
			d.Skipped = append(d.Skipped, Skip{e.addr.String(), fmt.Sprintf("acts as a SIP server but has a %s finding against it", code)})
			continue
		}
		switch {
		case proxies[e.addr] || len(e.answeredReg) >= 2:
			d.Policy.SIPServers = append(d.Policy.SIPServers, e.addr)
		case len(e.answeredReg) == 1:
			d.Skipped = append(d.Skipped, Skip{e.addr.String(), "answered the registrations of one phone only: find out why it is not the PBX"})
		}
	}
	answered, encrypted := 0, 0
	for _, c := range a.callOrder {
		if callState(c) != "answered" {
			continue
		}
		answered++
		if c.offer != nil && c.offer.Crypto && c.answerSDP != nil && c.answerSDP.Crypto {
			encrypted++
		}
	}
	if answered > 0 && encrypted == answered {
		d.Policy.RequireSRTP = true
	} else if encrypted > 0 {
		d.Skipped = append(d.Skipped, Skip{"require srtp", fmt.Sprintf("only %d of %d answered calls used SRTP", encrypted, answered)})
	}
	marks := map[int]int{}
	voice := 0
	labels := a.labels()
	for _, s := range a.confirmed() {
		if v := a.stream(s, labels); v.Voice {
			marks[v.DSCP]++
			voice++
		}
	}
	if len(marks) == 1 && voice > 0 {
		for m := range marks {
			if m > 0 {
				d.Policy.DSCP = m
			} else {
				d.Skipped = append(d.Skipped, Skip{"dscp", "no voice stream was marked"})
			}
		}
	} else if len(marks) > 1 {
		d.Skipped = append(d.Skipped, Skip{"dscp", fmt.Sprintf("voice streams carried %d different marks", len(marks))})
	}
	return d
}
