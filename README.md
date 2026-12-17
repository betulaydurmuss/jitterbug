<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="jitterbug" src="docs/assets/wordmark-light.svg" width="500">
</picture>

Scores VoIP calls from packet captures. jitterbug reads SIP, RTP and RTCP, draws the message ladder of every call, measures loss, jitter, late packets and burstiness on every stream, turns them into a MOS estimate with the ITU-T E-model, and catches one-way audio, injected media, SIP scanners and password guessing.

[![ci](https://github.com/betulaydurmuss/jitterbug/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/jitterbug/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/jitterbug/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/jitterbug/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-a21caf)
[![MIT](https://img.shields.io/badge/license-MIT-57534e)](LICENSE)

## What it does

"The call sounded robotic" and "they could not hear me" are the two
complaints every phone system gets, and the answers are in the packets.
SIP (RFC 3261) sets a call up and says, in its SDP body, where the audio
should go and in which codec. RTP (RFC 3550) carries the audio as a packet
every 20 ms, numbered and timestamped, so a capture shows exactly which
packets never came and how unevenly the others did. RTCP reports tell the
same from the receiving end.

jitterbug reads a pcap or pcapng capture, decodes Ethernet, Linux cooked,
loopback and raw IP frames down to UDP, and recognises SIP by port or by
its first line and RTP and RTCP by their headers, on any port. From them
it builds:

- **calls**: each SIP dialog with its ladder of requests and responses,
  the offer and answer SDP, setup time, length, state (answered, busy,
  cancelled, failed) and the streams that belong to it;
- **streams**: each RTP source in one direction, with its codec, packets
  expected and lost, duplicates and reordering, RFC 3550 interarrival
  jitter, packets too late for the jitter buffer, the burst ratio of its
  losses, its DSCP mark, the round trip from RTCP and a MOS estimate,
  second by second;
- **endpoints**: phones, the PBX, trunks, other SIP servers, media relays
  and scanners, with their users, user agents, calls and streams.

The score follows ITU-T G.107: the codec's own impairment, raised by loss
(more when losses bunch together, from the two-state Markov model of the
stream), the delay from mouth to ear, and late packets counted as lost.

It checks them against a **policy** that names the networks of the
phones, the SIP servers they may use, what a good call is (MOS, jitter,
loss, jitter buffer, setup time), the DSCP mark voice must carry and
whether media must be encrypted, and raises **findings**: 21 checks, from
a stream without RTCP to someone playing audio into a call.

jitterbug only reads files. It never sends a packet and never plays or
stores audio. It has no dependencies beyond the Go standard library.

## Architecture

```mermaid
flowchart LR
    F[pcap / pcapng<br/>file, upload, growing file] --> R[pcap reader]
    D[demo office] --> C
    R --> C[capture]
    C --> K[packet<br/>Ethernet, SLL, IPv4, IPv6, UDP, DSCP]
    K --> S[sip<br/>messages, SDP]
    K --> T[rtp<br/>RTP, RTCP, codecs, E-model]
    S --> V[voip<br/>calls, streams, endpoints]
    T --> V
    P[policy] --> V
    V --> O[report<br/>table, json, markdown]
    V --> W[panel<br/>API + SSE]
```

How each measure is taken, how each check decides, the limits and the
policy format are described in [docs/architecture.md](docs/architecture.md).

## Screenshots

Calls: the verdict, then every call on one time axis. The dashed part is
ringing, the bar is the conversation shaded by its score, a fuchsia
underline means SRTP and a cross is a call that never connected. Media
packets and SIP messages run underneath on the same axis.

![Calls](docs/screenshots/calls.png)

One call: the SIP ladder between the phone, the PBX and the trunk, with
the conversation folded into one line, then both directions of the audio
mirrored on one axis. Grey is what arrived in time, amber what came too
late to be played, red what never came; the line is the jitter.

![Call](docs/screenshots/call.png)

One stream second by second, with what the receiver reported over RTCP.

![Stream](docs/screenshots/stream.png)

| | |
|---|---|
| ![Streams](docs/screenshots/streams.png) | ![Endpoints](docs/screenshots/endpoints.png) |
| ![Findings](docs/screenshots/findings.png) | ![Policy](docs/screenshots/policy.png) |

## Install

```sh
go install github.com/betulaydurmuss/jitterbug/cmd/jitterbug@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/jitterbug/releases).

## Capturing

Signalling and media take different paths: SIP goes through the PBX, RTP
usually flows between the phones or through a media relay. Capture where
both pass, on a mirror port of the voice VLAN or on the uplink, or on the
PBX itself for calls it relays.

```sh
tcpdump -i eth0 -w voice.pcap 'udp port 5060 or udp portrange 10000-20000'
```

Use the RTP port range your phones are set to. Media in the capture
without its signalling is still measured, but cannot be tied to a call or
told what codec it was offered.

## Usage

```sh
# Audit a capture against the policy of the site
jitterbug audit -policy site.policy voice.pcap

# Only the serious findings, as Markdown for a ticket
jitterbug audit -policy site.policy -level bad -format markdown voice.pcap > audit.md

# Fail a CI step or a cron job when anything serious turns up
jitterbug audit -policy site.policy -fail-on bad voice.pcap

# Calls, one call with its ladder, streams, one stream second by second
jitterbug calls voice.pcap
jitterbug call -id 'c4e02d19@192.0.2.24' voice.pcap
jitterbug streams -format json voice.pcap
jitterbug stream -id s7 voice.pcap

# Endpoints, and one in full
jitterbug endpoints voice.pcap
jitterbug endpoint -addr 203.0.113.99 voice.pcap

# Draft a policy from a capture of a healthy site, check it
jitterbug learn -o site.policy voice.pcap
jitterbug policy -check site.policy

# Every finding jitterbug can raise
jitterbug checks

# The panel, on files, on a file tcpdump is still writing, or on the demo
jitterbug serve -policy site.policy voice.pcap other.pcapng
jitterbug serve -follow -policy site.policy /tmp/voice.pcap
jitterbug serve -demo                     # http://127.0.0.1:8766/

# Write the demo capture and its policy to look at in other tools
jitterbug demo -o demo.pcap -policy-out demo.policy
```

Flags come before file names.

```
$ jitterbug audit -policy demo.policy -limit 6 demo.pcap
demo.pcap  ethernet  29812 frames over 4m30s, policy demo.policy: calls suffer or the phones are under attack
8 calls (6 answered, 1 failed), 13 streams, 16 endpoints; 299 SIP, 29250 RTP, 203 RTCP
MOS 4.02 median, 1.43 worst; 4 unreadable
network 192.0.2.0/24
findings: 5 bad, 15 warn, 5 info

LEVEL  FINDING              SUBJECT                                   SEEN  LAST      DETAIL
bad    poor-mos             204 → 198.51.100.21 s7                    2479  14:01:38  scores 1.43 (R 25) with PCMU: 4.7% lost, 15.0% late, burst ratio 5.8, 95ms mouth to ear
bad    one-way-audio        02079460555 → 205 9d00a1f7@198.51.100.20  1     14:01:41  1040 packets reached 198.51.100.21:20020 (02079460555), but nothing reached 192.0.2.25:16384 (205)
bad    rtp-injection        192.0.2.66 → 202 s5                       250   14:00:44  192.0.2.66 sent 250 packets with SSRC 0x5e1a2201, the source of 192.0.2.21's stream to 192.0.2.22:16384
bad    sip-scanner          friendly-scanner 203.0.113.99             64    14:02:15  calls itself "friendly-scanner" and asked for 41 extensions within 1m0s
bad    register-bruteforce  friendly-scanner 203.0.113.99             24    14:02:28  sent 24 REGISTER requests with credentials and 0 were accepted
warn   low-mos              198.51.100.21 → 203 s4                    3431  14:01:35  scores 3.19, below 3.6, with G729: 0.6% lost, 4.7% late
```

```
$ jitterbug calls demo.pcap
CALL                    FROM         TO           STATE                             SETUP  LENGTH  CODEC  SRTP  MOS   WORST
7f3a91c2@192.0.2.21     201          202          answered                          180ms  54.8s   PCMU   yes   4.36  bad
b81c0e44@192.0.2.23     203          02079460123  answered                          1.4s   1m10s   G729   no    3.19  warn
c4e02d19@192.0.2.24     204          03069990142  answered                          900ms  52.5s   PCMU   no    1.43  bad
9d00a1f7@198.51.100.20  02079460555  205          answered                          200ms  20.9s   PCMA   no    4.36  bad
e5b77c30@192.0.2.26     206          230          answered                          400ms  41.4s   PCMA   no    4.36  warn
0a6f1b82@192.0.2.28     208          04045550199  failed (503 Service Unavailable)  6.1s   -       -      no    -     warn
11ce93a0@192.0.2.22     202          201          busy (486 Busy Here)              -      -       -      no    -     -
4b5d2e61@192.0.2.26     206          202          answered                          200ms  1m8s    G722   yes   4.36  info
```

### Policy

```
# The office and its voice VLAN.
network 192.0.2.0/24

# The PBX and the trunk provider's border controller.
sip-server 192.0.2.5 198.51.100.20

# What a good call looks like here.
min-mos 3.6
max-jitter 20ms
max-loss 1%
jitter-buffer 60ms
max-setup 4s

# Voice is marked expedited forwarding, and media is encrypted.
dscp 46
require srtp
```

| Statement | Meaning | Default |
|---|---|---|
| `network PREFIX...` | the networks of the phones; anything else is outside. Without it, the subnets of phones that registered are used | taken from the capture |
| `sip-server ADDRESS...` | the only servers phones may register with; any other that answers a registration is `unknown-server` | any |
| `min-mos N` | a voice stream below it is `low-mos` (below 3.1 is always `poor-mos`) | 3.6 |
| `max-jitter D` | mean jitter above it is `high-jitter` | 30ms |
| `max-loss N%` | loss above it is `packet-loss` | 1% |
| `jitter-buffer D` | how late a packet may be and still be played; it also adds to the delay in the score | 60ms |
| `max-setup D` | time from INVITE to ringing above it is `slow-setup` | 4s |
| `dscp N\|ef\|off` | the mark voice must carry; any other is `no-dscp` | 46 (EF) |
| `require srtp` | an answered call whose SDP has no keys is `srtp-required` | off |

`jitterbug learn` writes a draft from a capture: the networks of the
phones, the servers they registered with or that relayed calls, `require
srtp` when every answered call used it, and `dscp` when every voice stream
carried the same mark. Left out, and listed on standard error: servers
with a serious finding, a registrar that answered only one phone, and
settings the capture did not agree on. Check each line before relying on
it.

### Findings

| Level | Code | Raised when |
|---|---|---|
| bad | `poor-mos` | a voice stream of 50 packets or more scores below MOS 3.1 |
| bad | `one-way-audio` | an answered call of three seconds or more has media in one direction only |
| bad | `rtp-injection` | packets with the SSRC of a call's stream reach its receiver from another address |
| bad | `sip-scanner` | a host asks for 10 or more extensions within a minute, or names a known scanning tool as its agent |
| bad | `register-bruteforce` | a host sends 10 or more REGISTER requests with credentials that are refused |
| warn | `low-mos`, `packet-loss`, `high-jitter` | a stream falls short of the policy's MOS, loss or jitter |
| warn | `burst-loss` | five or more losses with a burst ratio of 2 or more |
| warn | `late-packets` | more than 1% of packets arrive later than the jitter buffer allows |
| warn | `codec-mismatch` | a stream uses a payload type its receiver did not offer |
| warn | `srtp-required`, `unknown-server` | media in the clear, or a registrar not in the policy |
| warn | `no-dscp` | voice carries a mark other than the policy's |
| warn | `failed-call`, `slow-setup` | a call ends with an error other than busy or cancelled, or rings late |
| info | `plain-sip`, `missing-rtcp` | SIP over UDP in the clear, or a stream of ten seconds without RTCP |
| info | `ssrc-change`, `timestamp-jump` | a stream changes source mid-call, or its clock jumps |
| info | `malformed` | SIP, SDP or RTCP that cannot be read |

`jitterbug checks` lists them with what each means and what to do.

### Codecs

PCMU, PCMA, G.722, G.729, G.723.1, GSM, iLBC, Opus, AMR, AMR-WB and Speex
are known by name with their E-model impairment and look-ahead; the
static payload types of RFC 3551 are known without SDP. DTMF events and
comfort noise are tracked in sequence but not scored. Video streams are
measured but not scored.

### Formats and links

Classic pcap (microsecond and nanosecond, both byte orders) and pcapng with
several interfaces and timestamp resolutions. Ethernet with VLAN tags,
Linux cooked (v1 and v2), BSD loopback and raw IPv4 and IPv6. IPv6
extension headers are walked; fragments are counted and skipped.

### Container

```sh
docker build -t jitterbug .
docker run --rm -p 127.0.0.1:8766:8766 -e JITTERBUG_TOKEN=change-me jitterbug
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the captures in a folder instead, read-only, against the policy
beside them, with uploads off.

## Limits

jitterbug sees what the capture saw. The score is an estimate from the
network alone: it knows nothing of echo, noise, the handset or the jitter
buffer the phone really uses, and the delay it counts is half the RTCP
round trip plus the configured buffer, packet time and codec look-ahead.
With SRTP the headers are still in the clear, so streams are measured,
but SIP over TLS (port 5061) cannot be read, and its calls show up as
media without signalling. SIP over TCP and WebRTC are not decoded. Without a policy, the networks and limits
are defaults and any registrar is accepted.

## Security note

jitterbug reads untrusted files: every length is checked before use, SIP
messages stop at 16 KiB and 96 headers, an RTCP datagram at 32 reports,
and calls, streams, endpoints and findings are all bounded, so a flood or
a fuzzer cannot exhaust memory. User agents, names and SDP come from the
network and are always shown as text. Payloads are never decoded or kept.
The panel listens on loopback by default; any other address needs
`-listen-any` and a token. Uploads are size-limited and can be turned off
with `-max-upload 0`. The demo uses only documentation addresses
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and an SDES key that says
it is not one. See [SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
