# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/jitterbug/security/advisories/new)
rather than a public issue.

## What jitterbug touches

- It is passive. It only reads capture files: the ones named on the command
  line, standard input for `audit -`, and files uploaded through the panel.
  It never opens a raw socket, never places or answers a call and never
  sends a packet. It writes nothing except the files `jitterbug demo` and
  `jitterbug learn -o` are asked to create.
- Capture files are untrusted input, and scanners, forged SIP and injected
  RTP are exactly what they record. Every length is checked before it is
  used: a record larger than 256 KiB, an IP header that claims more than
  the frame holds, a UDP length past the datagram, a SIP message over
  16 KiB or 96 headers, a Content-Length past the datagram, an RTP header
  whose CSRC list, extension or padding runs past the packet, or an RTCP
  packet whose length does not fit stops that message, never a large
  allocation or a panic. The decoders are covered by tests with cut and
  malformed messages.
- Audio is never decoded, played or kept: only RTP headers are read.
  SDES keys in SDP (`a=crypto`) are noted as present and never stored or
  shown.
- Fragments are counted and skipped, not reassembled.
- Memory is bounded per capture: at most 4 096 streams, 4 096 calls,
  4 096 endpoints, 200 messages per call and 2 048 findings. Beyond that,
  what arrives is counted, not stored, so a flood cannot exhaust memory.
- Policy files are parsed strictly; a bad line is reported with its file
  and line number and nothing is loaded. A line is at most 64 KiB.

## The panel

- A voice capture holds who called whom and when, the users of every
  phone and, without SRTP, the audio itself. The panel listens on
  `127.0.0.1:8766`. An address outside loopback needs `-listen-any`, and
  then also a token (`-token` or `$JITTERBUG_TOKEN`).
- With a token set, every API request must carry it as a bearer header or a
  `token` query parameter, compared in constant time. `/healthz` and the
  static page are the only open routes; the page asks for the token.
- Uploads are limited by `-max-upload` (256 MiB by default) and can be
  turned off with `-max-upload 0`. An upload that is not a capture is
  refused before anything is kept. Uploaded names are reduced to letters,
  digits, dot, dash and underscore. The policy check takes at most 64 KiB.
- User agents, user names, Call-IDs, reason phrases and SDP come from the
  network and may hold anything. They are shown as text, never as HTML;
  the pages are served under a strict content security policy: scripts and
  styles come from the binary itself, nothing inline, no third-party hosts.
