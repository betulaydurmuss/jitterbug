# Architecture

jitterbug is one binary in plain Go with no dependencies. A packet goes
through the same steps whether it comes from a file, a file that is still
growing, an upload or the built-in demo.

```mermaid
flowchart TB
    subgraph input
        F[file or stdin] --> PR[pcap.Reader<br/>pcap, pcapng]
        G[growing file] --> FO[pcap.Follow] --> PR
        U[upload] --> PR
        DM[demo.Frames]
    end
    PR --> CA[capture.Capture]
    DM --> CA
    CA --> DE[packet.Decode<br/>link, IP, DSCP, UDP]
    DE --> PT{voip.Protocol}
    PT -->|SIP| SP[sip.Parse<br/>request, response, SDP]
    PT -->|RTP| RP[rtp.Parse]
    PT -->|RTCP| RC[rtp.ParseRTCP<br/>SR, RR, SDES, BYE]
    SP --> AU[voip.Auditor]
    RP --> AU
    RC --> AU
    PO[policy.Policy] --> AU
    AU --> V[views<br/>calls, streams, endpoints,<br/>activity, findings]
    V --> RE[report<br/>table, json, markdown]
    V --> SV[server<br/>JSON API, SSE, panel]
```

| Package | Role |
|---|---|
| `internal/pcap` | Reads classic pcap and pcapng, both byte orders and every timestamp resolution; `Follow` turns a file being written into a stream; writes pcap for the demo. |
| `internal/packet` | Decodes Ethernet (with VLAN tags), Linux cooked v1 and v2, BSD loopback and raw IP down to UDP, keeping the DSCP mark; builds frames with correct checksums for tests and the demo. |
| `internal/sip` | Reads and writes SIP messages (compact header forms, folded lines, Content-Length) and SDP: media lines, `rtpmap`, direction, `ptime` and SDES keys. |
| `internal/rtp` | Reads and writes RTP and compound RTCP; the codec table and the E-model. |
| `internal/policy` | Reads, checks and writes policy files. |
| `internal/voip` | The engine: follows calls, streams and endpoints, measures quality and raises findings. |
| `internal/capture` | Ties a source of frames to an auditor; safe for the server to read while frames arrive. |
| `internal/report` | Writes the views as a table, JSON or Markdown. |
| `internal/server` | The JSON API, the change stream and the embedded panel. |
| `internal/demo` | Five minutes of an office's telephony with every problem jitterbug knows. |

## From bytes to message

A frame is decoded down to UDP. Anything that is not UDP, a fragment, cut
short or of an unknown link type is counted by reason and skipped.

`voip.Protocol` then decides what the datagram is. Port 5060 on either
side, or a first line that is a SIP request or status line, is SIP.
Otherwise both ports must be 1024 or above and not ones other protocols
own (DNS, DHCP, NTP, NetBIOS, SNMP, HTTPS, IKE, SSDP, mDNS, LLMNR), and
the first two bits must be version 2. A second byte of 192 to 223 is an
RTCP packet type; anything else of at least twelve bytes whose payload
type is not 35 to 95 (where RTCP types would land with the marker bit) is
a candidate RTP packet. Everything else is counted as `not-voice`.

A SIP message is at most 16 KiB and 96 headers. A message without a
Content-Length takes the rest of the datagram as its body; one whose
Content-Length runs past it is malformed. An RTCP datagram holds at most
32 packets. A message that cannot be read is counted against the host
that sent it and becomes the `malformed` finding; it never stops the
capture.

## Streams

A stream is one RTP source in one direction: its SSRC, source address and
port and destination address and port. Random UDP can look like RTP once,
so a stream counts only after four packets in sequence (each one to three
numbers after the last); until then it has no endpoints, no activity and
no findings, and `jitterbug streams` does not show it.

Sequence numbers wrap at 65536. The highest one seen is extended by the
number of wraps, and expected packets are the span from the first to the
highest. A packet behind the highest is a duplicate when it was seen
already (the last 1024 numbers are remembered) and otherwise arrived out
of order, and is taken off the losses. Loss is expected minus received.

Each step forward of more than one is a run of losses. The two-state
Markov model counts the transitions between received and lost: `p` is
the chance of losing a packet after receiving one, `q` of receiving one
after a loss. The burst ratio is `1 / (p + q)`: 1 for losses at random,
higher the more they come together.

Jitter is the interarrival jitter of RFC 3550: for each packet in order,
the change in transit time `D` (arrival minus RTP timestamp, both in
seconds) updates `J += (|D| - J) / 16`. DTMF events and comfort noise
keep their own clock and are left out. The mean over the stream and the
largest value are reported.

A packet is late when its transit time is more than the jitter buffer
(60 ms by default) above the shortest transit the stream has had: a
fixed buffer that size would have dropped it. Late packets are counted
with the lost ones in the score.

The RTP timestamp should move in step with the sequence number. The step
of a stream is learned from its first in-order packets; a forward jump of
more than one second beyond what the gap accounts for, without a marker
bit, is a timestamp jump.

RTCP sender reports are remembered by the middle bits of their NTP time.
A receiver report block for the stream gives its cumulative loss and
jitter as the receiver saw them, and when its LSR names a sender report
seen in the capture, the round trip: the time between the two minus DLSR.
The median of these is the stream's round trip.

Every stream keeps a per-second timeline of packets, losses, late packets
and jitter. It holds at most 600 steps; when it would grow past that,
neighbouring steps merge and the step doubles.

## The score

The codec of a stream comes from the SDP its receiver offered or answered
(`a=rtpmap` names it), else from the static payload types of RFC 3551,
else it is shown as `PT n` and not scored. Each known codec carries its
equipment impairment `Ie`, packet-loss robustness `Bpl` and look-ahead
from ITU-T G.113.

The rating follows the simplified E-model of G.107:

```
R      = 93.2 - Id - Ie_eff
Ie_eff = Ie + (95 - Ie) * Ppl / (Ppl / BurstR + Bpl)
Id     = 0.024 d + 0.11 (d - 177.3) H(d - 177.3)
MOS    = 1 + 0.035 R + R (R - 60) (100 - R) 7e-6
```

`Ppl` is the percentage of packets lost or late, `BurstR` the burst
ratio, and `d` the delay from mouth to ear in milliseconds: half the RTCP
round trip, the jitter buffer, the packet time and the codec look-ahead.
`H` is 0 below zero and 1 above. R is not taken below 0, and MOS is
held between 1 and 4.5. Streams that are not voice (video, events, comfort
noise) get no score.

## Calls

A call is a Call-ID. INVITE, its responses, ACK, BYE and CANCEL are kept
in order as the ladder, at most 200 messages. The first INVITE gives the
caller, the callee and the time setup began; the first 180 or 183 gives
ringing; a 2xx answer to the INVITE gives the start of the conversation;
BYE or a final error gives the end. The state is answered, busy (486,
600, 603), cancelled (487 or a CANCEL), failed (any other final status
of 300 or more), ringing or trying.

The SDP of the offer and of the answer are kept. Each media line names
the address and port where its sender wants to receive, so a stream whose
destination is that address belongs to the call, and its codec is read
from that description.

## Endpoints

An endpoint is an address that sent or received SIP, or is the end of a
confirmed stream. It keeps the users it registered or called as, its user
agents, the SIP methods it sent, the registrations it answered and how
many credentials it sent and had accepted.

What it is, in order: a `scanner` if its agent names a scanning tool or it
asked for too many extensions or guessed too many passwords; a server if
it answered registrations or carried calls for others (it passed an
INVITE on, or was sent calls for several numbers and made calls itself),
called `pbx` inside the networks, `trunk` outside when it carries calls
and `server` otherwise; a `phone` (inside) or `remote` (outside) if it
registered or had streams; `media` if it had streams but no SIP; `host`
otherwise.

The networks are the policy's, else the /24 (IPv4) or /64 (IPv6) of
every address whose registration was accepted, else of every address that
sent a readable SIP request.

## Findings

| Code | How it decides |
|---|---|
| `poor-mos`, `low-mos` | a voice stream of 50 packets or more scores below 3.1, or below the policy's `min-mos` |
| `packet-loss` | loss above `max-loss` |
| `burst-loss` | five losses or more with a burst ratio of 2 or more |
| `high-jitter` | mean jitter above `max-jitter` |
| `late-packets` | more than 1% of packets later than the jitter buffer |
| `no-dscp` | the most used DSCP mark of a voice stream is not the policy's (`dscp off` turns this off) |
| `missing-rtcp` | a stream of ten seconds or more with no RTCP from its source |
| `timestamp-jump` | the RTP clock jumped at least once |
| `codec-mismatch` | the payload type a stream mostly uses is not among those its receiver described (comfort noise, type 13, is let through) |
| `rtp-injection` | streams with one SSRC reach one destination from more than one source; the source an SDP described, or else the first heard, is the real one, and every other is injection |
| `ssrc-change` | one source and destination address pair carries more than one SSRC: a hold and resume, or a restarted phone |
| `one-way-audio` | an answered call that lasted three seconds or more, with SDP on both sides, where 50 packets or more reached one side and none the other |
| `failed-call` | the call ended in the failed state |
| `slow-setup` | INVITE to ringing (or to the answer when there was no ringing) longer than `max-setup` |
| `srtp-required` | with `require srtp`, an answered call whose offer and answer did not both carry keys |
| `sip-scanner` | an agent naming a scanning tool (friendly-scanner, sipvicious, sipcli and others), or 10 or more different extensions asked for within a minute |
| `register-bruteforce` | 10 or more REGISTER requests with credentials more than were accepted |
| `unknown-server` | with `sip-server`, an address not listed answered a registration |
| `plain-sip` | any SIP was seen at all: over UDP it is always in the clear |
| `malformed` | an address sent SIP, SDP or RTCP that could not be read |

Findings are sorted by level, then by the order of the catalog, then by
time.

## Learning a policy

`learn` drafts from what the capture shows works: the networks as above;
as SIP servers, every address that relayed calls or answered the
registrations of two phones or more and has no serious finding against
it (one that answered a single phone is left out, as a stray registrar
would be); `require srtp` when every answered call carried keys; `dscp`
when every voice stream carried the same non-zero mark. The limits are
left at their defaults. Everything left out is listed with the reason.

## Limits

Memory is bounded: at most 4096 streams, 4096 calls and 4096 endpoints,
2048 findings, 200 messages per call, 1024 remembered sequence numbers per
stream and a timeline of 600 steps however long the capture. Anything
past a limit is counted as dropped and shown in the summary.

## Server

The panel is a few static files embedded in the binary: no build step, no
framework, no inline script or style, under a strict Content Security
Policy. The API is JSON:

| Route | Returns |
|---|---|
| `GET /api/meta` | version, mode, whether uploads are on and a policy is loaded, the captures |
| `GET /api/captures` | the captures |
| `POST /api/captures?name=` | reads an uploaded capture |
| `GET /api/captures/{id}` | summary, calls, streams, endpoints, findings and activity |
| `GET /api/captures/{id}/calls/{call}` | one call with its ladder, SDP and media timelines |
| `GET /api/captures/{id}/streams/{stream}` | one stream with its timeline |
| `GET /api/captures/{id}/endpoints/{addr}` | one endpoint with its calls, streams and findings |
| `GET /api/captures/{id}/learn` | a drafted policy |
| `GET /api/captures/{id}/report?format=` | the audit as Markdown, JSON or text |
| `GET /api/policy`, `POST /api/policy/check` | the policy in force; check a policy text |
| `GET /api/checks` | the catalog of findings |
| `GET /api/stream` | server-sent events when a capture changes |

Views are computed again only when frames arrived since the last request,
and change events are coalesced, so a busy live capture does not redraw
the panel more than every two seconds.
