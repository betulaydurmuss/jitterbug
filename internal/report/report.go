// Package report writes what the auditor found as a table for the
// terminal, as JSON, or as Markdown for a ticket.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/jitterbug/internal/capture"
	"github.com/betulaydurmuss/jitterbug/internal/voip"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

func checkFormat(f string) error {
	switch f {
	case Table, JSON, Markdown:
		return nil
	}
	return fmt.Errorf("format %q is not table, json or markdown", f)
}

// Options filter the findings of an audit.
type Options struct {
	Format string
	// Level keeps findings at this level or worse.
	Level string
	// Code keeps one kind of finding.
	Code  string
	Limit int
}

// Check reports options that make no sense.
func (o Options) Check() error {
	if err := checkFormat(o.Format); err != nil {
		return err
	}
	switch o.Level {
	case "", voip.Info, voip.Warn, voip.Bad:
	default:
		return fmt.Errorf("level %q is not info, warn or bad", o.Level)
	}
	if o.Code != "" && voip.CheckFor(o.Code).Why == "" {
		return fmt.Errorf("no finding is called %q; see jitterbug checks", o.Code)
	}
	if o.Limit < 0 {
		return fmt.Errorf("limit %d is negative", o.Limit)
	}
	return nil
}

// Pick returns the findings the options keep.
func Pick(fs []voip.Finding, o Options) []voip.Finding {
	out := []voip.Finding{}
	for _, f := range fs {
		if o.Level != "" && voip.Rank(f.Level) < voip.Rank(o.Level) {
			continue
		}
		if o.Code != "" && f.Code != o.Code {
			continue
		}
		out = append(out, f)
		if o.Limit > 0 && len(out) == o.Limit {
			break
		}
	}
	return out
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// table writes rows under a header, aligned for the terminal or as a
// Markdown table. Markdown cells are escaped.
func table(b *strings.Builder, md bool, head []string, rows [][]string) error {
	if md {
		b.WriteString("| " + strings.Join(head, " | ") + " |\n|")
		b.WriteString(strings.Repeat("---|", len(head)) + "\n")
		for _, r := range rows {
			cells := make([]string, len(r))
			for i, c := range r {
				cells[i] = mdEscape(c)
			}
			b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		}
		return nil
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.ToUpper(strings.Join(head, "\t")))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

func flush(w io.Writer, b *strings.Builder, err error) error {
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// Audit writes the summary and the findings of a capture.
func Audit(w io.Writer, v capture.View, policyName string, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	fs := Pick(v.Findings, o)
	switch o.Format {
	case JSON:
		return writeJSON(w, struct {
			Info     capture.Info   `json:"info"`
			Summary  voip.Summary   `json:"summary"`
			Findings []voip.Finding `json:"findings"`
		}{v.Info, v.Summary, fs})
	case Markdown:
		return auditMarkdown(w, v, policyName, fs)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n", headline(v, policyName), counts(v))
	if len(fs) == 0 {
		b.WriteString("No findings.\n")
		return flush(w, &b, nil)
	}
	rows := make([][]string, 0, len(fs))
	for _, f := range fs {
		rows = append(rows, []string{f.Level, f.Code, subject(f), fmt.Sprint(f.Count), clockTime(f.Last), f.Detail})
	}
	return flush(w, &b, table(&b, false, []string{"level", "finding", "subject", "seen", "last", "detail"}, rows))
}

// subject names what a finding is about: its label and, when they differ,
// its address, call or stream.
func subject(f voip.Finding) string {
	if f.Label == "" || f.Label == f.Subject {
		return f.Subject
	}
	if f.Kind == voip.KindNet {
		return f.Label
	}
	return f.Label + " " + f.Subject
}

// Worst is the worst level among a summary's findings, or "".
func Worst(s voip.Summary) string {
	switch {
	case s.Bad > 0:
		return voip.Bad
	case s.Warn > 0:
		return voip.Warn
	case s.Info > 0:
		return voip.Info
	}
	return ""
}

// Verdict sums up a summary in a few words.
func Verdict(s voip.Summary) string {
	switch Worst(s) {
	case voip.Bad:
		return "calls suffer or the phones are under attack"
	case voip.Warn:
		return "needs attention"
	}
	return "clean"
}

func headline(v capture.View, policyName string) string {
	pol := "no policy"
	if policyName != "" {
		pol = "policy " + policyName
	}
	return fmt.Sprintf("%s  %s  %s over %s, %s: %s", v.Info.Name, orDash(v.Info.Link), plural(v.Info.Frames, "frame"),
		Dur(time.Duration(v.Summary.Duration*float64(time.Second))), pol, Verdict(v.Summary))
}

func counts(v capture.View) string {
	s := v.Summary
	line := fmt.Sprintf("%s (%d answered, %d failed), %s, %s; %d SIP, %d RTP, %d RTCP",
		plural(s.Calls, "call"), s.Answered, s.Failed, plural(s.Streams, "stream"), plural(s.Endpoints, "endpoint"), s.SIP, s.RTP, s.RTCP)
	if s.MOS > 0 {
		line += fmt.Sprintf("\nMOS %.2f median, %.2f worst", s.MOS, s.WorstMOS)
	}
	if s.Malformed > 0 {
		line += fmt.Sprintf("; %d unreadable", s.Malformed)
	}
	if s.Dropped > 0 {
		line += fmt.Sprintf("; %d over the limits", s.Dropped)
	}
	if len(s.Networks) > 0 {
		line += "\nnetwork " + strings.Join(s.Networks, ", ")
	}
	return line + fmt.Sprintf("\nfindings: %d bad, %d warn, %d info", s.Bad, s.Warn, s.Info)
}

func auditMarkdown(w io.Writer, v capture.View, policyName string, fs []voip.Finding) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Voice audit: %s\n\n", mdEscape(v.Info.Name))
	fmt.Fprintf(&b, "%s\n\n%s\n", mdEscape(headline(v, policyName)), mdEscape(strings.ReplaceAll(counts(v), "\n", "\n\n")))
	if len(v.Calls) > 0 {
		b.WriteString("\n## Calls\n\n")
		if err := table(&b, true, callHead, callRows(v.Calls)); err != nil {
			return err
		}
	}
	if len(v.Streams) > 0 {
		b.WriteString("\n## Streams\n\n")
		if err := table(&b, true, streamHead, streamRows(v.Streams)); err != nil {
			return err
		}
	}
	b.WriteString("\n## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range fs {
		c := voip.CheckFor(f.Code)
		fmt.Fprintf(&b, "### %s: %s\n\n**%s** %s, seen %d times, last at %s.\n\n%s\n\n%s\n\n*What to do:* %s\n\n",
			f.Level, mdEscape(f.Title), f.Code, mdEscape(subject(f)), f.Count, clockTime(f.Last), mdEscape(f.Detail), mdEscape(c.Why), mdEscape(c.Fix))
	}
	return flush(w, &b, nil)
}

// list joins at most n items and counts the rest.
func list(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" +%d", len(xs)-n)
}

// rows writes a list in the given format.
func rows(w io.Writer, format string, v any, head []string, r [][]string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, v)
	}
	var b strings.Builder
	return flush(w, &b, table(&b, format == Markdown, head, r))
}

// mos writes a score, or a dash for none.
func mos(m float64) string {
	if m == 0 {
		return "-"
	}
	return fmt.Sprintf("%.2f", m)
}

func secs(s float64) string {
	if s == 0 {
		return "-"
	}
	return Dur(time.Duration(s * float64(time.Second)))
}

var callHead = []string{"Call", "From", "To", "State", "Setup", "Length", "Codec", "SRTP", "MOS", "Worst"}

func callRows(cs []voip.Call) [][]string {
	out := make([][]string, 0, len(cs))
	for _, c := range cs {
		state := c.State
		if c.Status >= 300 {
			state += fmt.Sprintf(" (%d %s)", c.Status, c.Reason)
		}
		srtp := "no"
		if c.SRTP {
			srtp = "yes"
		}
		out = append(out, []string{c.ID, c.From, c.To, state, secs(c.PDD), secs(c.Duration), orDash(c.Codec), srtp, mos(c.MOS), orDash(c.Level)})
	}
	return out
}

// Calls writes one line per call.
func Calls(w io.Writer, cs []voip.Call, format string) error {
	return rows(w, format, cs, callHead, callRows(cs))
}

var streamHead = []string{"Stream", "From", "To", "Codec", "Packets", "Loss", "Late", "Jitter", "Burst", "DSCP", "MOS", "Worst"}

func party(label, addr string) string {
	if label == "" || strings.HasPrefix(addr, label+":") {
		return addr
	}
	return label + " " + addr
}

func streamRows(ss []voip.Stream) [][]string {
	out := make([][]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, []string{s.ID, party(s.SrcLabel, s.Src), party(s.DstLabel, s.Dst), s.Codec, fmt.Sprint(s.Packets),
			fmt.Sprintf("%.1f%%", s.Loss), fmt.Sprintf("%.1f%%", s.LatePct), fmt.Sprintf("%.1fms", s.Jitter), fmt.Sprintf("%.1f", s.Burst),
			fmt.Sprint(s.DSCP), mos(s.MOS), orDash(s.Level)})
	}
	return out
}

// Streams writes one line per media stream.
func Streams(w io.Writer, ss []voip.Stream, format string) error {
	return rows(w, format, ss, streamHead, streamRows(ss))
}

var endpointHead = []string{"Endpoint", "Name", "Kind", "Users", "Agent", "SIP", "Calls", "Streams", "MOS", "Worst"}

func endpointRows(es []voip.Endpoint) [][]string {
	out := make([][]string, 0, len(es))
	for _, e := range es {
		name := e.Label
		if name == e.Addr {
			name = "-"
		}
		addr := e.Addr
		if !e.Local {
			addr += " (outside)"
		}
		out = append(out, []string{addr, name, e.Kind, orDash(list(e.Users, 3)), orDash(list(e.Agents, 1)), fmt.Sprint(e.SIP), fmt.Sprint(e.Calls),
			fmt.Sprint(e.Streams), mos(e.MOS), orDash(e.Level)})
	}
	return out
}

// Endpoints writes one line per endpoint.
func Endpoints(w io.Writer, es []voip.Endpoint, format string) error {
	return rows(w, format, es, endpointHead, endpointRows(es))
}

// doc writes a detail page: a title, a table of settings, sections and
// the findings.
type doc struct {
	b  strings.Builder
	md bool
}

func (d *doc) title(kind, name string) {
	if d.md {
		fmt.Fprintf(&d.b, "# %s %s\n\n", kind, mdEscape(name))
	} else {
		fmt.Fprintf(&d.b, "%s %s\n\n", strings.ToLower(kind), name)
	}
}

func (d *doc) head(s string) {
	if d.md {
		fmt.Fprintf(&d.b, "\n## %s\n\n", s)
	} else {
		fmt.Fprintf(&d.b, "\n%s\n", strings.ToUpper(s))
	}
}

func (d *doc) table(head []string, rows [][]string) error { return table(&d.b, d.md, head, rows) }

func (d *doc) findings(fs []voip.Finding) {
	d.head("Findings")
	if len(fs) == 0 {
		d.b.WriteString("None.\n")
	}
	for _, f := range fs {
		if d.md {
			fmt.Fprintf(&d.b, "- **%s** %s: %s\n", f.Level, mdEscape(f.Title), mdEscape(f.Detail))
		} else {
			fmt.Fprintf(&d.b, "%-4s  %s: %s\n", f.Level, f.Code, f.Detail)
		}
	}
}

func detail(w io.Writer, format string, v any, fill func(d *doc) error) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, v)
	}
	d := &doc{md: format == Markdown}
	return flush(w, &d.b, fill(d))
}

func media(m *voip.Media) string {
	if m == nil {
		return "-"
	}
	s := fmt.Sprintf("%s %s %s", m.Endpoint, m.Proto, strings.Join(m.Codecs, " "))
	if m.Direction != "" && m.Direction != "sendrecv" {
		s += " " + m.Direction
	}
	return s
}

// CallDetail writes one call in full: its parties, the SIP ladder, what
// was offered and answered, its media and its findings.
func CallDetail(w io.Writer, c voip.CallDetail, format string) error {
	return detail(w, format, c, func(d *doc) error {
		d.title("Call", c.ID)
		state := c.State
		if c.Status > 0 {
			state += fmt.Sprintf(" (%d %s)", c.Status, c.Reason)
		}
		settings := [][]string{
			{"from", c.From},
			{"to", c.To},
			{"state", state},
			{"invite", clockTime(c.Invite)},
			{"setup", secs(c.PDD)},
			{"length", secs(c.Duration)},
			{"offer", media(c.Offer)},
			{"answer", media(c.Answered)},
			{"agents", orDash(strings.Join(c.Agents, ", "))},
		}
		if err := d.table([]string{"setting", "value"}, settings); err != nil {
			return err
		}
		d.head("Ladder")
		ladder := make([][]string, 0, len(c.Ladder))
		for _, s := range c.Ladder {
			label := s.Label
			if s.SDP {
				label += " (SDP)"
			}
			ladder = append(ladder, []string{fmt.Sprintf("+%.3fs", s.T), s.From, s.To, label})
		}
		if err := d.table([]string{"time", "from", "to", "message"}, ladder); err != nil {
			return err
		}
		if len(c.Media) > 0 {
			d.head("Media")
			ss := make([]voip.Stream, 0, len(c.Media))
			for _, m := range c.Media {
				ss = append(ss, m.Stream)
			}
			if err := d.table(streamHead, streamRows(ss)); err != nil {
				return err
			}
		}
		d.findings(c.Findings)
		return nil
	})
}

// StreamDetail writes one stream in full, with its quality over time.
func StreamDetail(w io.Writer, s voip.StreamDetail, format string) error {
	return detail(w, format, s, func(d *doc) error {
		d.title("Stream", s.ID+" "+s.SSRC)
		mark := fmt.Sprint(s.DSCP)
		if s.DSCP == 46 {
			mark += " (EF)"
		}
		remote := "-"
		if s.Reports > 0 {
			remote = fmt.Sprintf("%d reports: %.1f%% lost, %.1fms jitter, %.0fms round trip", s.Reports, s.RemoteLoss, s.RemoteJit, s.RTT)
		}
		settings := [][]string{
			{"from", party(s.SrcLabel, s.Src)},
			{"to", party(s.DstLabel, s.Dst)},
			{"call", orDash(s.Call)},
			{"codec", fmt.Sprintf("%s (payload type %d, %d Hz, %gms packets)", s.Codec, s.PT, s.Rate, s.Ptime)},
			{"packets", fmt.Sprintf("%d of %d, %d lost, %d late, %d duplicated, %d out of order", s.Packets, s.Expected, s.Lost, s.Late, s.Duplicates, s.OutOfOrder)},
			{"jitter", fmt.Sprintf("%.1fms mean, %.1fms at most; longest gap %.0fms", s.Jitter, s.MaxJitter, s.MaxGap)},
			{"burst ratio", fmt.Sprintf("%.2f", s.Burst)},
			{"score", fmt.Sprintf("MOS %s, R %.0f, %.0fms mouth to ear", mos(s.MOS), s.R, s.Delay)},
			{"DSCP", mark},
			{"receiver reports", remote},
			{"heard", clockTime(s.First) + " to " + clockTime(s.Last)},
		}
		if err := d.table([]string{"setting", "value"}, settings); err != nil {
			return err
		}
		d.head(fmt.Sprintf("Over time (%gs steps)", s.Step))
		series := make([][]string, 0, len(s.Series))
		for _, p := range s.Series {
			series = append(series, []string{fmt.Sprintf("+%gs", p.T), fmt.Sprint(p.Packets), fmt.Sprint(p.Lost), fmt.Sprint(p.Late), fmt.Sprintf("%.1fms", p.Jitter)})
		}
		if err := d.table([]string{"time", "packets", "lost", "late", "jitter"}, series); err != nil {
			return err
		}
		d.findings(s.Findings)
		return nil
	})
}

// EndpointDetail writes one endpoint in full: what it is, what it sent,
// its calls and streams, and its findings.
func EndpointDetail(w io.Writer, e voip.EndpointDetail, format string) error {
	return detail(w, format, e, func(d *doc) error {
		name := e.Addr
		if e.Label != e.Addr {
			name = e.Label + " " + e.Addr
		}
		d.title("Endpoint", name)
		where := "inside the network"
		if !e.Local {
			where = "outside the network"
		}
		var reqs []string
		for _, m := range sortedKeys(e.Requests) {
			reqs = append(reqs, fmt.Sprintf("%d %s", e.Requests[m], m))
		}
		settings := [][]string{
			{"kind", e.Kind},
			{"where", where},
			{"users", orDash(strings.Join(e.Users, ", "))},
			{"agents", orDash(strings.Join(e.Agents, ", "))},
			{"requests", orDash(strings.Join(reqs, ", "))},
			{"media", fmt.Sprintf("%d packets sent", e.Packets)},
		}
		if err := d.table([]string{"setting", "value"}, settings); err != nil {
			return err
		}
		if len(e.Calls) > 0 {
			d.head("Calls")
			if err := d.table(callHead, callRows(e.Calls)); err != nil {
				return err
			}
		}
		if len(e.Streams) > 0 {
			d.head("Streams")
			if err := d.table(streamHead, streamRows(e.Streams)); err != nil {
				return err
			}
		}
		d.findings(e.Findings)
		return nil
	})
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Checks writes the catalog of findings.
func Checks(w io.Writer, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, voip.Checks)
	case Markdown:
		var b strings.Builder
		for _, c := range voip.Checks {
			pol := ""
			if c.Policy {
				pol = ", needs a policy"
			}
			fmt.Fprintf(&b, "## %s (%s%s)\n\n**%s.** %s\n\n*What to do:* %s\n\n", c.Code, c.Level, pol, mdEscape(c.Title), mdEscape(c.Why), mdEscape(c.Fix))
		}
		return flush(w, &b, nil)
	}
	out := make([][]string, 0, len(voip.Checks))
	for _, c := range voip.Checks {
		pol := ""
		if c.Policy {
			pol = "policy"
		}
		out = append(out, []string{c.Level, c.Code, c.Title, pol})
	}
	var b strings.Builder
	return flush(w, &b, table(&b, false, []string{"level", "code", "title", "needs"}, out))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// mdEscape keeps text from being read as Markdown or breaking a table.
func mdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "*", `\*`, "_", `\_`, "`", "\\`", "<", "&lt;", "\n", " ").Replace(s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "y") {
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(noun, "y"))
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// clockTime writes a time of day, or a dash for none.
func clockTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("15:04:05")
}

// Dur writes a duration rounded for reading.
func Dur(d time.Duration) string {
	switch {
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}
