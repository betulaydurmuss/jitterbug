package capture

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/jitterbug/internal/demo"
	"github.com/betulaydurmuss/jitterbug/internal/packet"
	"github.com/betulaydurmuss/jitterbug/internal/pcap"
	"github.com/betulaydurmuss/jitterbug/internal/policy"
	"github.com/betulaydurmuss/jitterbug/internal/rtp"
	"github.com/betulaydurmuss/jitterbug/internal/voip"
)

func demoFile(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func demoOptions(t *testing.T) voip.Options {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	o := voip.DefaultOptions()
	o.Policy = p
	return o
}

func TestReadFromAndView(t *testing.T) {
	s := NewSet(demoOptions(t))
	c := s.Add("demo.pcap", "demo.pcap")
	if err := c.ReadFrom(context.Background(), demoFile(t)); err != nil {
		t.Fatal(err)
	}
	v := c.View()
	if v.Info.Format != "pcap" || v.Info.Link != "ethernet" || v.Info.Frames != len(demo.Frames()) || v.Info.Skipped["not-voice"] != 60 || len(v.Info.Skipped) != 1 {
		t.Fatalf("info %+v", v.Info)
	}
	if len(v.Calls) != v.Summary.Calls || len(v.Streams) != v.Summary.Streams || len(v.Endpoints) != v.Summary.Endpoints ||
		len(v.Findings) != 25 || len(v.Activity.RTP) == 0 {
		t.Fatalf("summary %+v", v.Summary)
	}
	again := c.View()
	if again.Info.Version != v.Info.Version || &again.Calls[0] != &v.Calls[0] {
		t.Fatal("view not cached between calls")
	}
	e, ok := c.Endpoint(netip.MustParseAddr("203.0.113.99"))
	if !ok || e.Level != voip.Bad || e.Kind != "scanner" || len(e.Findings) != 2 {
		t.Fatalf("endpoint %+v", e)
	}
	if _, ok := c.Endpoint(netip.MustParseAddr("192.0.2.250")); ok {
		t.Fatal("unknown endpoint")
	}
	cd, ok := c.Call(v.Calls[0].ID)
	if !ok || len(cd.Ladder) == 0 || len(cd.Media) != 3 {
		t.Fatalf("call %+v", cd.Call)
	}
	sd, ok := c.Stream(v.Streams[0].ID)
	if !ok || len(sd.Series) == 0 {
		t.Fatalf("stream %+v", sd.Stream)
	}
	d := c.Learn()
	if len(d.Policy.SIPServers) == 0 || len(d.Skipped) == 0 {
		t.Fatal(d)
	}
	if s.Get(c.Info().ID) != c || s.Get("nope") != nil || len(s.Infos()) != 1 || s.Policy() == nil {
		t.Fatal("set lookup")
	}
}

func TestSkippedFramesAreCounted(t *testing.T) {
	c := New("1", "x", "x", voip.DefaultOptions())
	src, dst := netip.MustParseAddrPort("192.0.2.10:16384"), netip.MustParseAddrPort("192.0.2.11:16385")
	good := packet.Ethernet(packet.Spec{Src: src, Dst: dst, Payload: rtp.Report{Type: rtp.TypeRR, SSRC: 9}.Marshal()})
	other := packet.Ethernet(packet.Spec{Src: src, Dst: netip.MustParseAddrPort("192.0.2.53:53"), Payload: []byte{1}})
	frag := packet.Ethernet(packet.Spec{Src: src, Dst: dst, Payload: []byte{1}})
	frag[14+6] = 0x00
	frag[14+7] = 0x10
	tcp := append([]byte(nil), good...)
	tcp[14+9] = 6
	for i, p := range []pcap.Packet{
		{Data: good, Link: pcap.LinkEthernet},
		{Data: other, Link: pcap.LinkEthernet},
		{Data: frag, Link: pcap.LinkEthernet},
		{Data: tcp, Link: pcap.LinkEthernet},
		{Data: good[:20], Link: pcap.LinkEthernet},
		{Data: good, Link: pcap.LinkType(105)},
	} {
		p.Time = time.Unix(int64(i+1), 0)
		p.OrigLen = len(p.Data)
		c.Add(p)
	}
	in := c.Info()
	if in.Frames != 6 || in.Skipped["not-voice"] != 1 || in.Skipped["fragment"] != 1 || in.Skipped["not-udp"] != 1 || in.Skipped["truncated"] != 1 || in.Skipped["link-type"] != 1 || in.Link != "ethernet" {
		t.Fatalf("%+v", in)
	}
	if v := c.View(); v.Summary.RTCP != 1 || v.Summary.SIP != 0 {
		t.Fatalf("%+v", v.Summary)
	}
}

func TestReadFromBadInput(t *testing.T) {
	c := New("1", "x", "x", voip.DefaultOptions())
	if err := c.ReadFrom(context.Background(), bytes.NewReader([]byte("not a capture at all, sorry"))); err == nil {
		t.Fatal("want an error")
	}
	// A cut-off file keeps what was read and reports the cut.
	full := demoFile(t).Bytes()
	c = New("2", "x", "x", voip.DefaultOptions())
	if err := c.ReadFrom(context.Background(), bytes.NewReader(full[:len(full)/2])); err == nil {
		t.Fatal("want a truncation error")
	}
	if c.Info().Frames == 0 {
		t.Fatal("frames before the cut were lost")
	}
	c.SetError(context.Canceled)
	c.SetLive(true)
	if in := c.Info(); in.Error == "" || !in.Live {
		t.Fatalf("%+v", in)
	}
}

func TestSubscribeCoalesces(t *testing.T) {
	s := NewSet(voip.DefaultOptions())
	ch, stop := s.Subscribe()
	defer stop()
	c := s.Add("a", "a")
	for range 10 {
		c.SetLive(true)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no change signal")
	}
	select {
	case <-ch:
		t.Fatal("signals were not coalesced")
	default:
	}
	stop()
	c.SetLive(false)
	select {
	case <-ch:
		t.Fatal("signal after stop")
	default:
	}
}

func TestConcurrentReaders(t *testing.T) {
	s := NewSet(demoOptions(t))
	c := s.Add("live", "demo")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		demo.Replay(ctx, 400, c.Add)
	}()
	deadline := time.After(3 * time.Second)
	for {
		v := c.View()
		for _, e := range v.Endpoints {
			c.Endpoint(netip.MustParseAddr(e.Addr))
		}
		for _, x := range v.Calls {
			c.Call(x.ID)
		}
		for _, x := range v.Streams {
			c.Stream(x.ID)
		}
		c.Learn()
		_ = s.Infos()
		select {
		case <-deadline:
			cancel()
			<-done
			return
		case <-done:
			return
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
}
