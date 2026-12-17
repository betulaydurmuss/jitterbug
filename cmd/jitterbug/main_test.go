package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betulaydurmuss/jitterbug/internal/demo"
	"github.com/betulaydurmuss/jitterbug/internal/pcap"
)

func call(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// demoFiles writes the demo capture and its policy.
func demoFiles(t *testing.T) (pcapFile, policyFile string) {
	t.Helper()
	dir := t.TempDir()
	pcapFile, policyFile = filepath.Join(dir, "demo.pcap"), filepath.Join(dir, "demo.policy")
	if code, out, stderr := call("demo", "-o", pcapFile, "-policy-out", policyFile); code != 0 {
		t.Fatal(out, stderr)
	}
	return pcapFile, policyFile
}

func TestUsage(t *testing.T) {
	if code, _, stderr := call(); code != 2 || !strings.Contains(stderr, "audit") || !strings.Contains(stderr, "never sends a packet") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, out, _ := call("version"); code != 0 || out != "jitterbug dev\n" {
		t.Fatal(out)
	}
	if code, _, _ := call("nope"); code != 2 {
		t.Fatal("unknown command")
	}
	for _, args := range [][]string{{"audit"}, {"calls"}, {"streams"}, {"endpoints"}, {"learn"}, {"policy"}, {"call", "x.pcap"}, {"stream", "-id", "s1"}, {"endpoint", "-addr", "192.0.2.1"}} {
		if code, _, _ := call(args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestAudit(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("audit", "-policy", pol, file)
	if code != 0 || !strings.Contains(out, "calls suffer or the phones are under attack") || !strings.Contains(out, "rtp-injection") || !strings.Contains(out, "policy demo.policy") || !strings.Contains(out, "srtp-required") {
		t.Fatalf("%d\n%s", code, out)
	}
	code, out, _ = call("audit", "-format", "json", "-code", "one-way-audio", file)
	var v struct {
		Summary  struct{ Calls int }
		Findings []struct{ Code, Subject string }
	}
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v.Summary.Calls != 8 || len(v.Findings) != 1 || v.Findings[0].Subject != "9d00a1f7@198.51.100.20" {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := call("audit", "-policy", pol, "-fail-on", "bad", file); code != 1 {
		t.Fatal("a scanner should fail -fail-on bad")
	}
	for _, args := range [][]string{{"-fail-on", "info"}, {"-level", "loud"}, {"-code", "nope"}, {"-format", "xml"}, {"-policy", filepath.Join(t.TempDir(), "none")}} {
		if code, _, stderr := call(append(append([]string{"audit"}, args...), file)...); code != 1 || stderr == "" {
			t.Errorf("%v: %d %s", args, code, stderr)
		}
	}
	code, out, _ = call("audit", "-format", "markdown", "-limit", "1", file, filepath.Join(filepath.Dir(file), "*.pcap"))
	if code != 0 || !strings.Contains(out, "# Voice audit: 2 captures") {
		t.Fatalf("two files: %d\n%s", code, out)
	}
}

func TestAuditStdin(t *testing.T) {
	file, pol := demoFiles(t)
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old; f.Close() }()
	if code, out, _ := call("endpoints", "-policy", pol, "-"); code != 0 || !strings.Contains(out, "OfficePBX") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestBadFiles(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(text, []byte("these are not packets"), 0o600)
	if code, _, stderr := call("audit", text); code != 1 || !strings.Contains(stderr, "not a pcap") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, _, stderr := call("audit", filepath.Join(dir, "*.nothing")); code != 1 || !strings.Contains(stderr, "no files match") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("audit", filepath.Join(dir, "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	file, _ := demoFiles(t)
	data, _ := os.ReadFile(file)
	cut := filepath.Join(dir, "cut.pcap")
	_ = os.WriteFile(cut, data[:len(data)/3], 0o600)
	code, out, stderr := call("audit", cut)
	if code != 0 || !strings.Contains(stderr, "stopped early") || !strings.Contains(out, "LEVEL") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestDetails(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("call", "-policy", pol, "-id", "c4e02d19@192.0.2.24", file)
	if code != 0 || !strings.Contains(out, "call c4e02d19@192.0.2.24") || !strings.Contains(out, "LADDER") || !strings.Contains(out, "poor-mos") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, _, stderr := call("call", "-id", "nope", file); code != 1 || !strings.Contains(stderr, "run calls") {
		t.Fatal(stderr)
	}
	if code, out, _ := call("stream", "-id", "s7", "-format", "json", file); code != 0 || !json.Valid([]byte(out)) || !strings.Contains(out, "\"series\"") {
		t.Fatal("json")
	}
	if code, _, stderr := call("stream", "-id", "s99", file); code != 1 || !strings.Contains(stderr, "run streams") {
		t.Fatal(stderr)
	}
	code, out, _ = call("endpoint", "-policy", pol, "-addr", "::ffff:203.0.113.99", file)
	if code != 0 || !strings.Contains(out, "endpoint friendly-scanner 203.0.113.99") || !strings.Contains(out, "register-bruteforce") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, _, stderr := call("endpoint", "-addr", "192.0.2.250", file); code != 1 || !strings.Contains(stderr, "run endpoints") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("endpoint", "-addr", "x", file); code != 1 || !strings.Contains(stderr, "-addr") {
		t.Fatal(stderr)
	}
	if code, out, _ := call("endpoints", "-policy", pol, "-format", "markdown", file); code != 0 || !strings.Contains(out, "| 192.0.2.5 | OfficePBX | pbx |") {
		t.Fatal(out)
	}
	if code, out, _ := call("calls", file); code != 0 || !strings.Contains(out, "busy (486 Busy Here)") {
		t.Fatal(out)
	}
	if code, out, _ := call("streams", "-format", "json", file); code != 0 || !strings.Contains(out, "\"codec\": \"G722\"") {
		t.Fatal(out)
	}
}

func TestNoVoice(t *testing.T) {
	dir := t.TempDir()
	eth := filepath.Join(dir, "eth.pcap")
	var b bytes.Buffer
	w, _ := pcap.NewWriter(&b, pcap.LinkEthernet)
	_ = w.Write(demo.Start, make([]byte, 60))
	_ = os.WriteFile(eth, b.Bytes(), 0o600)
	code, _, stderr := call("calls", eth)
	if code != 0 || !strings.Contains(stderr, "udp port 5060") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestLearnAndPolicy(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, stderr := call("learn", file)
	if code != 0 || !strings.Contains(out, "sip-server 192.0.2.5 198.51.100.20") || strings.Contains(out, "198.51.100.66") ||
		!strings.Contains(stderr, "left out 198.51.100.66: answered the registrations of one phone only") || !strings.Contains(out, "network 192.0.2.0/24") {
		t.Fatalf("%d\n%s\n%s", code, out, stderr)
	}
	learned := filepath.Join(t.TempDir(), "learned.policy")
	if code, out, _ := call("learn", "-o", learned, file); code != 0 || !strings.Contains(out, "1 network and 2 SIP servers") {
		t.Fatal(out)
	}
	// A learned policy reads back and still flags the stray registrar.
	if code, out, _ := call("policy", "-check", learned); code != 0 || !strings.Contains(out, "learned.policy: 1 network, 2 SIP servers; calls need MOS 3.6, jitter under 30ms, loss under 1%.") {
		t.Fatal(out)
	}
	if code, out, _ := call("audit", "-policy", learned, "-code", "unknown-server", file); code != 0 || !strings.Contains(out, "198.51.100.66") {
		t.Fatal(out)
	}
	if code, out, _ := call("policy", "-example"); code != 0 || out != demo.Policy {
		t.Fatal(out)
	}
	if code, out, _ := call("policy", "-check", pol); code != 0 || !strings.Contains(out, "demo.policy: 1 network, 2 SIP servers; calls need MOS 3.6, jitter under 20ms, loss under 1%.") {
		t.Fatal(out)
	}
	bad := filepath.Join(t.TempDir(), "bad.policy")
	_ = os.WriteFile(bad, []byte("network 192.0.2.0/24\nmin-mos loud\n"), 0o600)
	if code, _, stderr := call("policy", "-check", bad); code != 1 || !strings.Contains(stderr, "bad.policy:2") {
		t.Fatal(stderr)
	}
	// Nothing to learn from a capture with nothing in it.
	empty := filepath.Join(t.TempDir(), "empty.pcap")
	data, _ := os.ReadFile(file)
	_ = os.WriteFile(empty, data[:24], 0o600)
	if code, _, stderr := call("learn", empty); code != 1 || !strings.Contains(stderr, "nothing to learn") {
		t.Fatal(stderr)
	}
}

func TestChecks(t *testing.T) {
	if code, out, _ := call("checks"); code != 0 || !strings.Contains(out, "register-bruteforce") {
		t.Fatal(out)
	}
	if code, _, _ := call("checks", "-format", "csv"); code != 1 {
		t.Fatal("bad format")
	}
}

func TestDemo(t *testing.T) {
	out := filepath.Join(t.TempDir(), "d.pcap")
	code, stdout, _ := call("demo", "-o", out)
	if code != 0 || !strings.Contains(stdout, "frames to") || strings.Contains(stdout, "policy") {
		t.Fatal(stdout)
	}
	if st, err := os.Stat(out); err != nil || st.Size() < 40_000 {
		t.Fatal(err)
	}
}

func TestServeChecks(t *testing.T) {
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0"); code != 1 || !strings.Contains(stderr, "loopback") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0", "-listen-any"); code != 1 || !strings.Contains(stderr, "-token") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-follow"); code != 1 || !strings.Contains(stderr, "-follow needs") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-policy", "x", "-no-policy"); code != 1 || !strings.Contains(stderr, "contradict") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", filepath.Join(t.TempDir(), "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", "-policy", filepath.Join(t.TempDir(), "missing.policy")); code != 1 {
		t.Fatal("missing policy")
	}
}

func TestCheckListenAndURL(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1"} {
		if err := checkListen(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if checkListen("nonsense", true) == nil {
		t.Fatal("bad address accepted")
	}
	if got := panelURL("127.0.0.1:8766", "a b"); got != "http://127.0.0.1:8766/?token=a+b" {
		t.Fatal(got)
	}
}
