// Drawings of the panel: the calls timeline, the SIP ladder, the mirrored
// quality chart of a call's two directions, and small pieces. Everything
// is SVG built with DOM calls; colours come from classes in styles.css.

const NS = 'http://www.w3.org/2000/svg';

export function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

const ms = (iso) => (iso && !iso.startsWith('0001') ? Date.parse(iso) : 0);
const r1 = (n) => Math.round(n * 10) / 10;

// band names the quality of a score: good, fair or poor.
export function band(mos, min) {
  if (!(mos > 0)) return 'none';
  if (mos < 3.1) return 'poor';
  return mos < (min || 3.6) ? 'fair' : 'good';
}

// hover gives an element a native tooltip.
function hover(el, text) {
  el.prepend(s('title', {}, typeof text === 'function' ? text() : text));
  return el;
}

// --- time axis -----------------------------------------------------------------
function ticks(span) {
  for (const step of [5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600]) {
    if (span / step <= 8) return step;
  }
  return 7200;
}

const clockOf = (t) => new Date(t).toISOString().slice(11, 19);

function axis(x0, x1, start, span, y, height) {
  const step = ticks(span);
  const out = [];
  const first = Math.ceil(start / 1000 / step) * step * 1000;
  for (let t = first; t <= start + span * 1000; t += step * 1000) {
    const x = x0 + ((t - start) / 1000 / span) * (x1 - x0);
    out.push(s('line', { class: 'grid', x1: r1(x), x2: r1(x), y1: y, y2: y + height }));
    out.push(s('text', { class: 'tick', x: r1(x), y: y - 6, 'text-anchor': 'middle' }, clockOf(t).slice(0, step < 60 ? 8 : 5)));
  }
  return out;
}

// --- calls timeline ----------------------------------------------------------------
// timeline draws one row per call across the capture: the dashed setup
// from INVITE to answer, the talk time shaded by its score, and a cross
// where a call failed. Rows link to the call.
export function timeline(calls, summary, href, minMOS) {
  const W = 1000;
  const L = 210;
  const R = 70;
  const row = 30;
  const top = 26;
  const start = ms(summary.start);
  const end = ms(summary.end);
  const span = Math.max(1, (end - start) / 1000);
  const x = (t) => L + ((t - start) / 1000 / span) * (W - L - R);
  const H = top + calls.length * row + 8;
  const svg = s('svg', { class: 'timeline', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `Timeline of ${calls.length} calls` },
    axis(L, W - R, start, span, top, H - top));
  calls.forEach((c, i) => {
    const y = top + i * row + row / 2;
    const inv = ms(c.invite) || start;
    const ans = ms(c.answer);
    const fin = ms(c.end) || end;
    const g = s('a', { href: href(c), class: `trow ${c.level || 'none'}` });
    g.append(s('rect', { class: 'hit', x: 0, y: y - row / 2, width: W, height: row }));
    if (c.level) g.append(s('circle', { class: `dot ${c.level}`, cx: 8, cy: y, r: 3.5 }));
    g.append(s('text', { class: 'who', x: 20, y: y + 4 }, `${c.from} → ${c.to}`));
    if (ans) {
      g.append(s('line', { class: 'setup', x1: r1(x(inv)), x2: r1(x(ans)), y1: y, y2: y }));
      g.append(s('rect', { class: `talk ${band(c.mos, minMOS)}`, x: r1(x(ans)), y: y - 6, width: r1(Math.max(2, x(fin) - x(ans))), height: 12, rx: 2 }));
      if (c.srtp) g.append(s('rect', { class: 'srtp', x: r1(x(ans)), y: y + 7, width: r1(Math.max(2, x(fin) - x(ans))), height: 2 }));
      g.append(s('text', { class: 'mos', x: W - R + 10, y: y + 4 }, c.mos ? c.mos.toFixed(2) : '–'));
    } else {
      g.append(s('line', { class: 'setup', x1: r1(x(inv)), x2: r1(x(fin)), y1: y, y2: y }));
      const fx = x(fin);
      const cls = c.state === 'failed' ? 'end failed' : 'end';
      g.append(s('path', { class: cls, d: `M${r1(fx - 4)} ${y - 4}l8 8m0 -8l-8 8` }));
      g.append(s('text', { class: 'mos muted', x: W - R + 10, y: y + 4 }, c.status ? String(c.status) : c.state));
    }
    hover(g, () => `${c.from} → ${c.to} · ${c.state}${c.status >= 300 ? ` (${c.status} ${c.reason})` : ''}${c.codec ? ` · ${c.codec}` : ''}${c.mos ? ` · MOS ${c.mos.toFixed(2)}` : ''}${c.srtp ? ' · SRTP' : ''}`);
    svg.append(g);
  });
  return svg;
}

// activity draws SIP messages and media packets per step as a strip under
// the timeline, on the same time axis.
export function activity(act, summary) {
  const W = 1000;
  const L = 210;
  const R = 70;
  const H = 54;
  const start = ms(summary.start);
  const span = Math.max(1, (ms(summary.end) - start) / 1000);
  const t0 = ms(act.start) || start;
  const x = (i) => L + (((t0 - start) / 1000 + i * act.step) / span) * (W - L - R);
  const max = Math.max(1, ...act.rtp);
  const maxSIP = Math.max(1, ...act.sip);
  const pts = act.rtp.map((n, i) => `${r1(x(i))},${r1(H - 6 - (n / max) * (H - 14))}`);
  const svg = s('svg', { class: 'activity', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Packets over time' },
    s('text', { class: 'lbl', x: 20, y: 24 }, 'media packets'),
    s('text', { class: 'lbl sip', x: 20, y: 40 }, 'SIP messages'),
    pts.length ? s('polygon', { class: 'rtp', points: `${r1(x(0))},${H - 6} ${pts.join(' ')} ${r1(x(act.rtp.length - 1))},${H - 6}` }) : null,
    act.sip.map((n, i) => (n ? s('rect', { class: 'sip', x: r1(x(i)), y: r1(H - 6 - (n / maxSIP) * 14), width: 2, height: r1((n / maxSIP) * 14) }) : null)),
    s('line', { class: 'base', x1: L, x2: W - R, y1: H - 6, y2: H - 6 }));
  return svg;
}

// --- SIP ladder ----------------------------------------------------------------------
// ladder draws the messages of a call between its parties, in order, with
// the time since the INVITE. A long quiet stretch (the conversation) is
// folded into one line.
export function ladder(call, partyHref) {
  const parties = call.parties;
  const W = 1000;
  const left = 90;
  const colW = (W - left - 160) / Math.max(1, parties.length - 1);
  const col = (a) => left + 80 + parties.indexOf(a) * colW;
  const row = 28;
  const head = 56;
  const rows = [];
  let prev = 0;
  for (const m of call.ladder) {
    if (m.t - prev > 5 && rows.length) rows.push({ gap: m.t - prev });
    rows.push(m);
    prev = m.t;
  }
  const H = head + rows.length * row + 14;
  const svg = s('svg', { class: 'ladder', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `SIP messages of the call between ${parties.length} parties` });
  parties.forEach((p, i) => {
    const cx = col(p);
    const lab = call.labels[i] && call.labels[i] !== p ? call.labels[i] : '';
    const a = s('a', { href: partyHref(p) },
      s('text', { class: 'party', x: r1(cx), y: 20, 'text-anchor': 'middle' }, lab || p),
      lab ? s('text', { class: 'party-addr', x: r1(cx), y: 36, 'text-anchor': 'middle' }, p) : null);
    svg.append(a, s('line', { class: 'life', x1: r1(cx), x2: r1(cx), y1: head - 10, y2: H - 6 }));
  });
  rows.forEach((m, i) => {
    const y = head + i * row + row / 2 + 4;
    if (m.gap) {
      svg.append(s('text', { class: 'gap', x: W / 2, y: y + 2, 'text-anchor': 'middle' }, `${Math.round(m.gap)} s later`));
      return;
    }
    const x1 = col(m.from);
    const x2 = col(m.to);
    const dir = x2 >= x1 ? 1 : -1;
    const code = Number(m.label.split(' ')[0]);
    const cls = code >= 400 ? 'msg err' : code >= 200 ? 'msg ok' : code >= 100 ? 'msg prov' : 'msg req';
    const mid = (x1 + x2) / 2;
    const g = s('g', { class: cls },
      s('text', { class: 'at', x: 8, y: y + 4 }, `+${m.t.toFixed(2)} s`),
      s('line', { x1: r1(x1), x2: r1(x2 - dir * 7), y1: y, y2: y }),
      s('path', { d: `M${r1(x2)} ${y}l${-dir * 8} -4v8z` }),
      s('text', { class: 'lab', x: r1(mid), y: y - 5, 'text-anchor': 'middle' }, m.label));
    if (m.sdp) g.append(s('text', { class: 'sdp', x: r1(mid + (m.label.length * 3.4) + 8), y: y - 5 }, 'SDP'));
    svg.append(g);
  });
  return svg;
}

// --- quality wave ------------------------------------------------------------------
// wave draws streams as bars over time, one direction above the axis and
// the other below it. A bar is the packets that arrived in time (ink),
// the late ones (amber) and the lost ones (red); the line is the jitter.
export function wave(up, down, opts) {
  const o = opts || {};
  const W = 1000;
  const L = 8;
  const R = 8;
  const half = o.single ? 150 : 96;
  const mid = 22 + half;
  const H = o.single ? mid + 30 : mid * 2 - 22 + 8;
  const all = [...up, ...down];
  const pts = all.flatMap((st) => st.series.map((p) => ({ t: p.t, step: st.step })));
  const t0 = Math.min(...pts.map((p) => p.t));
  const t1 = Math.max(...pts.map((p) => p.t + p.step));
  const span = Math.max(1, t1 - t0);
  const x = (t) => L + ((t - t0) / span) * (W - L - R);
  const cap = Math.max(1, ...all.flatMap((st) => st.series.map((p) => p.packets + p.lost)));
  const jcap = Math.max(30, ...all.flatMap((st) => st.series.map((p) => p.jitter)));
  const svg = s('svg', { class: 'wave', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Packets, losses and jitter over time' });
  svg.append(s('line', { class: 'axis', x1: L, x2: W - R, y1: mid, y2: mid }));
  const side = (streams, sign) => {
    for (const st of streams) {
      const w = Math.max(1, (st.step / span) * (W - L - R) - 1);
      const line = [];
      for (const p of st.series) {
        const bx = r1(x(p.t));
        const ontime = p.packets - p.late;
        const hOn = (ontime / cap) * (half - 10);
        const hLate = (p.late / cap) * (half - 10);
        const hLost = (p.lost / cap) * (half - 10);
        const at = (h0, hh) => (sign > 0 ? { y: r1(mid - h0 - hh), height: r1(hh) } : { y: r1(mid + h0), height: r1(hh) });
        const g = s('g', {},
          s('rect', { class: 'on', x: bx, width: r1(w), ...at(0, hOn) }),
          hLate > 0 ? s('rect', { class: 'late', x: bx, width: r1(w), ...at(hOn, hLate) }) : null,
          hLost > 0 ? s('rect', { class: 'lost', x: bx, width: r1(w), ...at(hOn + hLate, hLost) }) : null);
        hover(g, `${st.label} · +${p.t} s: ${p.packets} packets, ${p.late} late, ${p.lost} lost, jitter ${p.jitter} ms`);
        svg.append(g);
        const jy = (p.jitter / jcap) * (half - 10);
        line.push(`${r1(x(p.t) + w / 2)},${r1(sign > 0 ? mid - jy : mid + jy)}`);
      }
      if (line.length > 1) svg.append(s('polyline', { class: 'jit', points: line.join(' ') }));
    }
  };
  side(up, 1);
  side(down, -1);
  if (up[0]) svg.append(s('text', { class: 'dir', x: L + 4, y: 14 }, up.map((st) => st.label).join(', ')));
  if (down[0]) svg.append(s('text', { class: 'dir', x: L + 4, y: H - 6 }, down.map((st) => st.label).join(', ')));
  svg.append(s('text', { class: 'tick', x: W - R - 4, y: 14, 'text-anchor': 'end' }, `${Math.round(span)} s · jitter scale ${Math.round(jcap)} ms`));
  return svg;
}

// meter is a small bar of a score from 1 to 4.5 with its number.
export function meter(mos, min) {
  const b = band(mos, min);
  const w = mos > 0 ? Math.max(2, ((Math.min(4.5, mos) - 1) / 3.5) * 60) : 0;
  return s('svg', { class: `meter ${b}`, viewBox: '0 0 100 12', width: 100, height: 12, role: 'img', 'aria-label': mos > 0 ? `MOS ${mos.toFixed(2)}` : 'no score' },
    s('rect', { class: 'track', x: 0, y: 4, width: 60, height: 4, rx: 2 }),
    w ? s('rect', { class: 'fill', x: 0, y: 4, width: r1(w), height: 4, rx: 2 }) : null,
    s('text', { x: 68, y: 10 }, mos > 0 ? mos.toFixed(2) : '–'));
}

// kindMark is a small glyph for an endpoint kind.
export function kindMark(kind) {
  const paths = {
    pbx: 'M3 4h10v8H3zM6 7h4M6 9h4',
    trunk: 'M2 8h12M5 5l-3 3 3 3M11 5l3 3-3 3',
    server: 'M3 3h10v4H3zM3 9h10v4H3z',
    phone: 'M5 2h6v12H5zM7 11h2',
    remote: 'M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM2 8h12M8 2c-2 2-2 10 0 12M8 2c2 2 2 10 0 12',
    scanner: 'M7 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM10 10l4 4',
    media: 'M2 8h2l2-4 2 8 2-6 2 2h2',
    host: 'M3 4h10v7H3zM6 13h4',
  };
  return s('svg', { class: `km ${kind}`, viewBox: '0 0 16 16', width: 14, height: 14, 'aria-hidden': 'true' }, s('path', { d: paths[kind] || paths.host }));
}
