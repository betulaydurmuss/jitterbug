// jitterbug panel: hash-routed pages over the JSON API, redrawn when the
// server says a capture changed.
import { timeline, activity, ladder, wave, meter, band, kindMark } from './charts.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');

const state = {
  token: '',
  meta: null,
  policy: null,
  captures: [],
  cid: sessionStorage.getItem('jitterbug.capture') || '',
  view: null,
  viewKey: '',
  checks: null,
  streamUI: { only: '' },
  epUI: { q: '', kind: '' },
  findUI: { level: '', open: new Set() },
  checkText: '',
  checkResult: null,
};

// --- DOM helper; text is always set as text ----------------------------------
// --- DOM helper; text is always set as text ----------------------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API -----------------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

const current = () => state.captures.find((c) => c.id === state.cid) || null;

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/captures/${c.id}`);
  state.viewKey = key;
  return state.view;
}

async function checks() {
  if (!state.checks) state.checks = await api('/api/checks');
  return state.checks;
}

const checkFor = (code) => (state.checks || []).find((c) => c.code === code) || { code, level: 'warn', title: code, why: '', fix: '' };

// --- formatting ----------------------------------------------------------------
const num = (n) => Number(n || 0).toLocaleString('en');
const plural = (n, noun, many) => `${num(n)} ${n === 1 ? noun : many || noun + 's'}`;
const clock = (iso) => (iso && !iso.startsWith('0001') ? new Date(iso).toISOString().slice(11, 19) : '–');
const mono = (t) => h('span', { class: 'mono' }, t);
const dash = (v) => (v ? v : h('span', { class: 'muted' }, '–'));

function fmtSecs(sec) {
  if (!(sec > 0)) return '0 s';
  sec = Math.round(sec);
  if (sec < 60) return `${sec} s`;
  if (sec < 3600) return `${Math.floor(sec / 60)} min ${sec % 60} s`;
  return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
}

function size(n) {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

// show replaces the page, leaving out the parts a page did not need.
function show(...kids) {
  page.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
}

// --- pieces ----------------------------------------------------------------------
function head(title, sub, ...right) {
  return h('div', { class: 'head' },
    h('div', {}, h('h1', {}, title), sub ? h('p', { class: 'sub' }, sub) : null),
    right.length ? h('div', { class: 'head-right' }, right) : null);
}

function noCapture() {
  show(head('No capture yet', 'Load one on the Captures page, or start jitterbug with a file.'),
    h('p', {}, h('a', { class: 'btn', href: '#/captures' }, 'Go to Captures')));
}

const LEVEL = { bad: 'serious', warn: 'warning', info: 'note' };
const level = (lv) => h('span', { class: `lv ${lv || 'none'}` }, LEVEL[lv] || 'fine');

const callHref = (id) => `#/call/${encodeURIComponent(id)}`;
const streamHref = (id) => `#/stream/${encodeURIComponent(id)}`;
const endpointHref = (addr) => `#/endpoint/${encodeURIComponent(addr)}`;

// addrOf takes the address out of "address:port" or "[address]:port".
function addrOf(ap) {
  if (ap.startsWith('[')) return ap.slice(1, ap.indexOf(']'));
  const i = ap.lastIndexOf(':');
  return i > 0 && ap.indexOf(':') === i ? ap.slice(0, i) : ap;
}

function party(label, ap) {
  const addr = addrOf(ap);
  const named = label && label !== addr;
  return h('a', { href: endpointHref(addr), class: 'party' }, named ? label : null, h('span', { class: named ? 'addr' : 'mono' }, ap));
}

function epCell(e) {
  const named = e.label && e.label !== e.addr;
  return h('a', { href: endpointHref(e.addr), class: 'party' }, kindMark(e.kind), named ? e.label : null,
    h('span', { class: named ? 'addr' : 'mono' }, e.addr, e.local === false ? ' · outside' : ''));
}

function chips(list, cls, limit) {
  const items = (list || []).slice(0, limit || 99);
  const more = (list || []).length - items.length;
  return h('div', { class: 'chips' }, items.map((x) => h('span', { class: `chip ${cls || ''}` }, x)), more > 0 ? h('span', { class: 'chip' }, `+${more}`) : null);
}

function table(cols, rows) {
  return h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.label)))),
    h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { colspan: cols.length, class: 'muted' }, 'Nothing here.')))));
}

function td(content, cls) { return h('td', { class: cls || '' }, content); }

function kv(list) {
  return h('dl', { class: 'kv' }, list.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
}

function stats(list) {
  return h('dl', { class: 'stats' }, list.filter(Boolean).map(([k, v, cls]) => h('div', { class: cls || '' }, h('dt', {}, k), h('dd', {}, v))));
}

function tabs(options, on, set) {
  return h('div', { class: 'seg', role: 'group' }, options.map(([k, label]) => h('button', { 'aria-pressed': String(on === k), onclick: () => set(k) }, label)));
}

function legend(items) {
  return h('div', { class: 'legend' }, items.map(([cls, label]) => h('span', {}, h('i', { class: `sw ${cls}` }), label)));
}

function findingList(fs) {
  if (!fs.length) return h('p', { class: 'muted' }, 'No findings.');
  return h('ul', { class: 'flist' }, fs.map((f) => h('li', {}, level(f.level), h('div', {}, h('strong', {}, f.title), h('div', { class: 'muted' }, f.detail)))));
}

function subjectOf(f) {
  switch (f.kind) {
    case 'call': return h('a', { href: callHref(f.subject) }, f.label);
    case 'stream': return h('a', { href: streamHref(f.subject) }, `${f.subject} · ${f.label}`);
    case 'endpoint': return h('a', { href: endpointHref(f.subject) }, f.label && f.label !== f.subject ? `${f.label} ${f.subject}` : f.subject);
    default: return h('span', {}, f.label || f.subject);
  }
}

const minMOS = () => (state.policy && state.policy.minMos) || 3.6;
const mosText = (m) => (m > 0 ? m.toFixed(2) : '–');
const pct = (n) => `${Number(n || 0).toFixed(1)}%`;
const msText = (n) => `${Number(n || 0).toFixed(1)} ms`;

function stateText(c) {
  return c.status >= 300 ? `${c.state} · ${c.status} ${c.reason}` : c.state;
}

const VERDICT = { bad: 'Calls suffer, or the phones are under attack', warn: 'Needs attention', info: 'Calls sound fine', '': 'Calls sound fine' };

function worstOf(s) {
  if (s.bad) return 'bad';
  if (s.warn) return 'warn';
  return s.info ? 'info' : '';
}

function streamTable(list) {
  const min = minMOS();
  return table([{ label: 'Stream' }, { label: 'From' }, { label: 'To' }, { label: 'Codec' }, { label: 'Packets', num: true }, { label: 'Loss', num: true },
    { label: 'Late', num: true }, { label: 'Jitter', num: true }, { label: 'Burst', num: true }, { label: 'DSCP', num: true }, { label: 'MOS' }, { label: '' }],
  list.map((x) => h('tr', {},
    td(h('a', { href: streamHref(x.id), class: 'mono' }, x.id)),
    td(party(x.srcLabel, x.src)), td(party(x.dstLabel, x.dst)),
    td([x.codec, x.encrypted ? h('span', { class: 'tag srtp' }, 'SRTP') : null]),
    td(num(x.packets), 'num'),
    td(pct(x.loss), `num ${x.loss > 1 ? 'hot' : ''}`),
    td(pct(x.latePct), `num ${x.latePct > 1 ? 'hot' : ''}`),
    td(msText(x.jitter), 'num'),
    td(x.burst.toFixed(1), `num ${x.burst >= 2 ? 'hot' : ''}`),
    td(String(x.dscp), `num ${x.dscp === 0 && x.voice ? 'hot' : ''}`),
    td(x.voice ? meter(x.mos, min) : h('span', { class: 'muted' }, 'not voice')),
    td(x.level ? level(x.level) : null))));
}

function callTable(list) {
  return table([{ label: 'From' }, { label: 'To' }, { label: 'State' }, { label: 'Setup', num: true }, { label: 'Length', num: true }, { label: 'Codec' }, { label: 'MOS' }, { label: '' }],
    list.map((c) => h('tr', {},
      td(h('a', { href: callHref(c.id) }, c.from)), td(c.to),
      td(h('span', { class: `state ${c.state}` }, stateText(c))),
      td(c.pdd ? `${c.pdd.toFixed(1)} s` : '–', 'num'),
      td(c.duration ? fmtSecs(c.duration) : '–', 'num'),
      td([c.codec || '–', c.srtp ? h('span', { class: 'tag srtp' }, 'SRTP') : null]),
      td(meter(c.mos, minMOS())),
      td(c.level ? level(c.level) : null))));
}

// --- Calls ----------------------------------------------------------------------------
async function callsPage() {
  setNav('calls');
  const v = await view();
  if (!v) return noCapture();
  const s = v.summary;
  const worst = worstOf(s);
  const c = current();
  const worstStreams = v.streams.filter((x) => x.voice && x.mos > 0).sort((a, b) => a.mos - b.mos).slice(0, 5);
  const top = v.findings.filter((f) => f.level !== 'info').slice(0, 6);
  show(
    head('Calls', `${c.name} · ${fmtSecs(s.duration)}${state.policy ? ` · policy ${state.policy.source}` : ' · no policy'}`),
    h('section', { class: `verdict ${worst || 'none'}` },
      h('p', { class: 'say' }, VERDICT[worst]),
      stats([
        ['Calls', num(s.calls)],
        ['Answered', num(s.answered)],
        ['Failed', num(s.failed), s.failed ? 'hot' : ''],
        ['Median MOS', mosText(s.mos)],
        ['Worst MOS', mosText(s.worstMos), band(s.worstMos, minMOS()) === 'poor' ? 'hot' : ''],
        ['Streams', num(s.streams)],
        ['Findings', `${num(s.bad)} / ${num(s.warn)} / ${num(s.info)}`],
      ])),
    h('section', {},
      h('div', { class: 'sec-head' }, h('h2', {}, 'Timeline'),
        legend([['good', 'good'], ['fair', 'below policy'], ['poor', 'poor'], ['srtp', 'SRTP'], ['setup', 'ringing']])),
      v.calls.length ? timeline(v.calls, s, (x) => callHref(x.id), minMOS()) : h('p', { class: 'muted' }, 'No SIP calls in this capture.'),
      v.activity.rtp.length ? activity(v.activity, s) : null),
    h('div', { class: 'cols' },
      h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Weakest streams'), h('a', { href: '#/streams' }, 'All streams')),
        worstStreams.length ? h('ol', { class: 'rank' }, worstStreams.map((x) => h('li', {},
          h('a', { href: streamHref(x.id) }, `${x.srcLabel || addrOf(x.src)} → ${x.dstLabel || addrOf(x.dst)}`),
          h('span', { class: 'muted' }, ` ${x.codec} · ${pct(x.loss)} lost · ${msText(x.jitter)}`), meter(x.mos, minMOS())))) : h('p', { class: 'muted' }, 'No voice streams.')),
      h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'What to look at'), h('a', { href: '#/findings' }, 'All findings')),
        top.length ? h('ul', { class: 'flist' }, top.map((f) => h('li', {}, level(f.level), h('div', {}, h('strong', {}, f.title), h('div', { class: 'muted' }, subjectOf(f)))))) : h('p', { class: 'muted' }, 'Nothing above a note.'))),
    h('section', {}, h('h2', {}, 'Every call'), callTable(v.calls)));
}

// sides splits a call's streams by direction: caller to callee above.
function sides(d) {
  const label = (x) => `${x.srcLabel || addrOf(x.src)} → ${x.dstLabel || addrOf(x.dst)}`;
  const callee = d.answered ? d.answered.endpoint : '';
  const caller = d.offer ? d.offer.endpoint : '';
  const up = [];
  const down = [];
  for (const m of d.media) {
    const st = { ...m, label: label(m) };
    if (m.dst === callee || (!callee && m.src === caller)) up.push(st);
    else if (m.dst === caller) down.push(st);
    else if (m.src === caller) up.push(st);
    else down.push(st);
  }
  return [up, down];
}

function sdp(m) {
  if (!m) return h('span', { class: 'muted' }, 'none');
  return h('span', {}, h('span', { class: 'mono' }, m.endpoint), ' ', m.proto, ' ', chips(m.codecs, 'mono'),
    m.direction && m.direction !== 'sendrecv' ? h('span', { class: 'tag' }, m.direction) : null,
    m.crypto ? h('span', { class: 'tag srtp' }, 'keys') : null);
}

async function callPage(id) {
  setNav('calls');
  const c = current();
  if (!c) return noCapture();
  const d = await api(`/api/captures/${c.id}/calls/${encodeURIComponent(id)}`);
  const [up, down] = sides(d);
  show(
    h('p', { class: 'crumb' }, h('a', { href: '#/calls' }, 'Calls'), ' / ', h('span', { class: 'mono' }, d.id)),
    head(`${d.from} → ${d.to}`, `${stateText(d)} · invited ${clock(d.invite)}${d.agents.length ? ` · ${d.agents.join(', ')}` : ''}`, d.level ? level(d.level) : null),
    stats([
      ['Setup', d.pdd ? `${d.pdd.toFixed(2)} s` : '–'],
      ['Length', d.duration ? fmtSecs(d.duration) : '–'],
      ['Codec', d.codec || '–'],
      ['Media', d.srtp ? 'SRTP' : d.media.length ? 'plain RTP' : 'none', d.srtp ? '' : d.media.length ? 'hot' : ''],
      ['MOS', mosText(d.mos), band(d.mos, minMOS()) === 'poor' ? 'hot' : ''],
      ['Messages', num(d.messages)],
    ]),
    h('section', {}, h('h2', {}, 'SIP ladder'), ladder(d, endpointHref)),
    d.media.length ? h('section', {},
      h('div', { class: 'sec-head' }, h('h2', {}, 'Both directions'), legend([['on', 'in time'], ['late', 'late'], ['lost', 'lost'], ['jit', 'jitter']])),
      wave(up, down), streamTable(d.media)) : h('section', {}, h('h2', {}, 'Media'), h('p', { class: 'muted' }, 'No media was seen for this call.')),
    h('section', {}, h('h2', {}, 'Session description'), kv([['Offer', sdp(d.offer)], ['Answer', sdp(d.answered)]])),
    h('section', {}, h('h2', {}, 'Findings'), findingList(d.findings)));
}

// --- Streams ----------------------------------------------------------------------------
async function streamsPage() {
  setNav('streams');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.streamUI;
  const list = v.streams.filter((x) => !ui.only || x.level);
  show(head('Streams', 'Every RTP stream, one direction each. Loss counts packets that never came; late ones came after the jitter buffer gave up on them.'),
    h('div', { class: 'toolbar' }, tabs([['', `All ${num(v.streams.length)}`], ['1', `With findings ${num(v.streams.filter((x) => x.level).length)}`]], ui.only, (k) => { ui.only = k; streamsPage(); })),
    streamTable(list));
}

async function streamPage(id) {
  setNav('streams');
  const c = current();
  if (!c) return noCapture();
  const d = await api(`/api/captures/${c.id}/streams/${encodeURIComponent(id)}`);
  const lbl = `${d.srcLabel || addrOf(d.src)} → ${d.dstLabel || addrOf(d.dst)}`;
  show(
    h('p', { class: 'crumb' }, h('a', { href: '#/streams' }, 'Streams'), ' / ', h('span', { class: 'mono' }, d.id)),
    head(lbl, `SSRC ${d.ssrc} · ${d.codec} · heard ${clock(d.first)} to ${clock(d.last)}`, d.level ? level(d.level) : null),
    stats([
      ['MOS', mosText(d.mos), band(d.mos, minMOS()) === 'poor' ? 'hot' : ''],
      ['Loss', pct(d.loss), d.loss > 1 ? 'hot' : ''],
      ['Late', pct(d.latePct), d.latePct > 1 ? 'hot' : ''],
      ['Jitter', msText(d.jitter)],
      ['Burst ratio', d.burst.toFixed(2), d.burst >= 2 ? 'hot' : ''],
      ['Mouth to ear', `${Math.round(d.delay)} ms`],
    ]),
    h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, `Over time · ${d.step} s steps`), legend([['on', 'in time'], ['late', 'late'], ['lost', 'lost'], ['jit', 'jitter']])),
      wave([{ ...d, label: lbl }], [], { single: true })),
    h('div', { class: 'cols' },
      h('section', {}, h('h2', {}, 'Details'), kv([
        ['From', party(d.srcLabel, d.src)],
        ['To', party(d.dstLabel, d.dst)],
        ['Call', d.call ? h('a', { href: callHref(d.call), class: 'mono' }, d.call) : '–'],
        ['Codec', `${d.codec} · payload type ${d.pt} · ${num(d.rate)} Hz · ${d.ptime} ms packets`],
        ['Packets', `${num(d.packets)} of ${num(d.expected)} · ${num(d.duplicates)} duplicated · ${num(d.outOfOrder)} out of order`],
        ['Jitter', `${msText(d.jitter)} mean · ${msText(d.maxJitter)} at most · longest gap ${Math.round(d.maxGap)} ms`],
        ['Score', `R ${Math.round(d.r)} · MOS ${mosText(d.mos)}`],
        ['DSCP', d.dscp === 46 ? '46 (EF)' : String(d.dscp)],
        ['Encrypted', d.encrypted ? 'SRTP' : 'no'],
      ])),
      h('section', {}, h('h2', {}, 'What the receiver said'), d.reports ? kv([
        ['Reports', num(d.reports)],
        ['Lost', pct(d.remoteLoss)],
        ['Jitter', msText(d.remoteJitter)],
        ['Round trip', d.rtt ? `${Math.round(d.rtt)} ms` : '–'],
      ]) : h('p', { class: 'muted' }, d.rtcp ? 'The sender reported, but no receiver report came back.' : 'No RTCP for this stream.'))),
    h('section', {}, h('h2', {}, 'Findings'), findingList(d.findings)));
}

// --- Endpoints --------------------------------------------------------------------------
const KINDS = ['pbx', 'trunk', 'server', 'phone', 'remote', 'media', 'scanner', 'host'];

async function endpointsPage() {
  setNav('endpoints');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.epUI;
  const present = KINDS.filter((k) => v.endpoints.some((e) => e.kind === k));
  const search = h('input', { type: 'search', placeholder: 'Address, user or agent', value: ui.q, 'aria-label': 'Filter endpoints' });
  const body = h('div');
  const draw = () => {
    const q = ui.q.trim().toLowerCase();
    const list = v.endpoints.filter((e) => (!ui.kind || e.kind === ui.kind) &&
      (!q || [e.addr, e.label, ...e.users, ...e.agents].some((x) => x.toLowerCase().includes(q))));
    body.replaceChildren(table([{ label: 'Endpoint' }, { label: 'Kind' }, { label: 'Users' }, { label: 'Agent' }, { label: 'SIP', num: true }, { label: 'Calls', num: true }, { label: 'Streams', num: true }, { label: 'MOS' }, { label: '' }],
      list.map((e) => h('tr', {}, td(epCell(e)), td(e.kind), td(e.users.length ? chips(e.users, 'mono', 3) : '–'), td(e.agents.length ? chips(e.agents, '', 1) : '–'),
        td(num(e.sip), 'num'), td(num(e.calls), 'num'), td(num(e.streams), 'num'), td(e.mos ? meter(e.mos, minMOS()) : '–'), td(e.level ? level(e.level) : null)))));
  };
  search.addEventListener('input', () => { ui.q = search.value; draw(); });
  draw();
  show(head('Endpoints', 'Everything that sent or received SIP or media: phones, the PBX, trunks, and whoever else turned up.'),
    h('div', { class: 'toolbar' }, tabs([['', 'All'], ...present.map((k) => [k, k])], ui.kind, (k) => { ui.kind = k; endpointsPage(); }), search),
    body);
}

async function endpointPage(addr) {
  setNav('endpoints');
  const c = current();
  if (!c) return noCapture();
  const d = await api(`/api/captures/${c.id}/endpoints/${encodeURIComponent(addr)}`);
  const named = d.label && d.label !== d.addr;
  const reqs = Object.entries(d.requests).sort(([a], [b]) => a.localeCompare(b)).map(([m, n]) => `${num(n)} ${m}`);
  show(
    h('p', { class: 'crumb' }, h('a', { href: '#/endpoints' }, 'Endpoints'), ' / ', h('span', { class: 'mono' }, d.addr)),
    head(named ? d.label : d.addr, `${named ? `${d.addr} · ` : ''}${d.kind} · ${d.local ? 'inside the network' : 'outside the network'}`, d.level ? level(d.level) : null),
    kv([
      ['Users', d.users.length ? chips(d.users, 'mono') : '–'],
      ['Agents', d.agents.length ? chips(d.agents) : '–'],
      ['Requests', reqs.length ? reqs.join(' · ') : '–'],
      ['SIP', `${num(d.sip)} messages`],
      ['Media sent', `${num(d.packets)} packets`],
    ]),
    d.calls.length ? h('section', {}, h('h2', {}, 'Calls'), callTable(d.calls)) : null,
    d.streams.length ? h('section', {}, h('h2', {}, 'Streams'), streamTable(d.streams)) : null,
    h('section', {}, h('h2', {}, 'Findings'), findingList(d.findings)));
}

// --- Findings ----------------------------------------------------------------------------
async function findingsPage(query) {
  setNav('findings');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const ui = state.findUI;
  const q = new URLSearchParams(query || '');
  if (q.has('level')) ui.level = q.get('level');
  const counts = { bad: 0, warn: 0, info: 0 };
  for (const f of v.findings) counts[f.level]++;
  const list = v.findings.filter((f) => !ui.level || f.level === ui.level);
  const items = list.map((f) => {
    const key = f.code + '|' + f.subject;
    const c = checkFor(f.code);
    const open = ui.open.has(key);
    return h('li', { class: `finding ${f.level}` },
      h('button', { class: 'frow', 'aria-expanded': String(open), onclick: () => { if (open) ui.open.delete(key); else ui.open.add(key); findingsPage(); } },
        level(f.level), h('span', { class: 'ftitle' }, f.title), h('span', { class: 'fsub' }, f.label),
        h('span', { class: 'fcount' }, `×${num(f.count)}`), h('span', { class: 'fwhen' }, clock(f.last))),
      open ? h('div', { class: 'fbody' },
        h('p', {}, subjectOf(f), ': ', f.detail),
        f.hosts.length ? h('p', {}, h('span', { class: 'muted' }, 'Addresses: '), f.hosts.map((x) => [h('a', { href: endpointHref(x), class: 'mono' }, x), ' '])) : null,
        h('p', { class: 'muted' }, c.why),
        h('p', {}, h('b', {}, 'What to do. '), c.fix),
        h('p', { class: 'muted small' }, `Code ${f.code} · first ${clock(f.first)}, last ${clock(f.last)}`)) : null);
  });
  show(head('Findings', 'Attacks and calls people would complain about first, then what falls short of the policy, then things worth knowing. Open one for what it means.'),
    h('div', { class: 'toolbar' }, tabs([['', `All ${num(v.findings.length)}`], ['bad', `Serious ${num(counts.bad)}`], ['warn', `Warnings ${num(counts.warn)}`], ['info', `Notes ${num(counts.info)}`]],
      ui.level, (k) => { ui.level = k; findingsPage(); })),
    items.length ? h('ul', { class: 'findings' }, items) : h('p', { class: 'muted' }, 'No findings at this level.'));
}

// --- Policy ---------------------------------------------------------------------------------
async function copyText(btn, text) {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
}

const nsMs = (ns, def) => `${Math.round((ns || def * 1e6) / 1e6)} ms`;

async function policyPage() {
  setNav('policy');
  const pv = await api('/api/policy');
  const c = current();
  const v = c ? await view() : null;
  const p = pv.policy;
  const servers = v ? v.endpoints.filter((e) => ['pbx', 'trunk', 'server'].includes(e.kind)) : [];
  const inForce = p ? h('section', {},
    h('h2', {}, `In force: ${p.source}`),
    h('div', { class: 'cols' },
      kv([
        ['Networks', p.networks.length ? chips(p.networks, 'mono') : 'taken from the capture'],
        ['SIP servers', p.sipServers.length ? chips(p.sipServers, 'mono') : 'any'],
        ['Media', p.requireSrtp ? 'SRTP required' : 'plain RTP allowed'],
        ['Voice mark', p.dscp === -1 ? 'not checked' : `DSCP ${p.dscp || 46}`],
      ]),
      kv([
        ['Lowest MOS', String(p.minMos || 3.6)],
        ['Most jitter', nsMs(p.maxJitter, 30)],
        ['Most loss', `${p.maxLoss || 1}%`],
        ['Jitter buffer', nsMs(p.jitterBuffer, 60)],
        ['Slowest setup', `${((p.maxSetup || 4e9) / 1e9).toFixed(0)} s`],
      ])),
    servers.length ? table([{ label: 'Answered SIP in this capture' }, { label: 'Kind' }, { label: 'In the policy' }],
      servers.map((e) => {
        const ok = !p.sipServers.length || p.sipServers.includes(e.addr);
        return h('tr', {}, td(epCell(e)), td(e.kind), td(h('span', { class: ok ? 'ok-text' : 'bad-text' }, ok ? 'yes' : 'no')));
      })) : null)
    : h('section', {}, h('h2', {}, 'No policy'), h('p', { class: 'muted' }, 'Without a policy jitterbug uses default limits (MOS 3.6, 30 ms jitter, 1% loss, 60 ms jitter buffer) and cannot tell a rogue registrar from the PBX. Start it with -policy, or draft one below.'));

  const area = h('textarea', { rows: 9, spellcheck: 'false', 'aria-label': 'Policy to check', placeholder: 'network 192.0.2.0/24\nsip-server 192.0.2.5\nmin-mos 3.8\nmax-jitter 20ms\nrequire srtp' });
  area.value = state.checkText;
  const out = h('p', { class: 'status-line' });
  const showResult = () => {
    const r = state.checkResult;
    if (!r) return;
    out.className = r.ok ? 'status-line ok-text' : 'status-line bad-text';
    out.textContent = r.ok ? `Reads fine: ${plural(r.policy.networks.length, 'network')}, ${plural(r.policy.sipServers.length, 'SIP server')}${r.policy.requireSrtp ? ', SRTP required' : ''}.` : r.error;
  };
  const run = async () => {
    state.checkText = area.value;
    state.checkResult = await api('/api/policy/check', { method: 'POST', body: area.value });
    showResult();
  };
  area.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  showResult();

  let draft = null;
  if (c) {
    const d = await api(`/api/captures/${c.id}/learn`);
    const copy = h('button', { class: 'btn small', onclick: () => copyText(copy, d.text) }, 'Copy');
    draft = h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, `Drafted from ${c.name}`),
      h('div', {}, copy, ' ', h('button', { class: 'btn small', onclick: () => { area.value = d.text; state.checkText = d.text; area.focus(); } }, 'Edit below'))),
    h('p', { class: 'muted' }, 'The networks of the phones, the servers they registered with and what every call already met. Check each line before you rely on it.'),
    h('pre', { class: 'code-block' }, d.text),
    d.skipped.length ? h('details', {}, h('summary', {}, `Left out ${plural(d.skipped.length, 'item')}`),
      h('ul', { class: 'plain' }, d.skipped.map((x) => h('li', {}, mono(x.subject), h('span', { class: 'muted' }, ` · ${x.reason}`))))) : null);
  }
  show(head('Policy', 'The networks of the phones, the servers they may use, and what a good call is here.'),
    inForce, draft,
    h('section', {}, h('h2', {}, 'Check a policy'), area, h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: run }, 'Check'), h('span', { class: 'muted small' }, 'Ctrl+Enter')), out));
}

// --- Captures --------------------------------------------------------------------------------
async function capturesPage() {
  setNav('captures');
  const statusLine = h('p', { class: 'status-line' });
  const input = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true });
  const drop = h('div', { class: 'drop' },
    h('strong', {}, 'Drop a pcap or pcapng here'),
    h('span', { class: 'muted' }, 'or ', h('button', { class: 'linkish', onclick: () => input.click() }, 'choose one'), '. A capture of udp port 5060 and the RTP port range is all jitterbug needs. It is read in memory; nothing leaves this machine.'));
  const upload = async (file) => {
    if (!file) return;
    statusLine.className = 'status-line';
    statusLine.textContent = `Reading ${file.name}…`;
    try {
      const info = await api(`/api/captures?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      pick(info.id);
      statusLine.textContent = `${info.name}: ${plural(info.frames, 'frame')} (${info.link}).`;
      await refreshCaptures();
      location.hash = '#/calls';
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      statusLine.className = 'status-line bad-text';
      statusLine.textContent = e.message;
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });

  const rows = state.captures.map((c) => {
    const skipped = Object.values(c.skipped || {}).reduce((a, b) => a + b, 0);
    return h('tr', {},
      td([h('a', { href: '#/calls', onclick: () => pick(c.id) }, c.name), h('div', { class: 'muted small' }, c.source)]),
      td(c.format ? `${c.format} · ${c.link}` : '–'),
      td(num(c.frames), 'num'),
      td(skipped ? h('span', { title: Object.entries(c.skipped).map(([k, n]) => `${k}: ${n}`).join(', ') }, num(skipped)) : '–', 'num'),
      td(c.live ? h('span', { class: 'ok-text' }, 'live') : c.error ? h('span', { class: 'warn-text', title: c.error }, 'stopped early') : h('span', { class: 'muted' }, 'read')),
      td(h('div', { class: 'actions' }, ['markdown', 'json', 'table'].map((f) => h('a', { class: 'btn small', href: withToken(`/api/captures/${c.id}/report?format=${f}`) }, f === 'table' ? 'text' : f)))));
  });
  show(head('Captures', 'Files this panel has read. Frames that are not SIP, RTP or RTCP are counted and skipped. Reports carry the summary, calls, streams and every finding.'),
    table([{ label: 'Name' }, { label: 'Format' }, { label: 'Frames', num: true }, { label: 'Skipped', num: true }, { label: 'State' }, { label: 'Report' }], rows),
    h('section', {}, h('h2', {}, 'Add a capture'),
      state.meta && state.meta.uploads ? [drop, input, statusLine] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.')));
}

// --- About -----------------------------------------------------------------------------------
async function aboutPage() {
  setNav('about');
  const m = state.meta || {};
  const all = await checks();
  show(head('About', `jitterbug ${m.version || ''} · ${m.mode || ''} mode`),
    h('div', { class: 'prose' },
      h('p', {}, 'jitterbug reads packet captures of voice over IP: the SIP that sets calls up and tears them down, and the RTP and RTCP that carry the audio. For every call it draws the message ladder; for every stream it measures loss, late packets, jitter and how losses bunch together, and turns them into a MOS estimate with the ITU-T G.107 E-model. It never sends a packet.'),
      h('h2', {}, 'How the score works'),
      h('p', {}, 'Each codec starts with an impairment of its own; loss adds to it, more so when losses come in bursts, and the delay from mouth to ear (half the RTCP round trip, the jitter buffer, the packet time and the codec look-ahead) takes some more. Packets that arrive after the jitter buffer gave up on them count as lost. The rating R runs to about 93; MOS 4.3 is as good as narrowband gets, and below 3.1 most listeners complain.'),
      h('h2', {}, 'Policy'),
      h('p', {}, 'A policy names the networks of the phones, the SIP servers they may talk to, the limits a good call stays within, the DSCP mark voice must carry and whether media must be encrypted. ', h('code', {}, 'jitterbug learn'), ' drafts one from a capture.'),
      h('h2', {}, 'What it checks'),
      h('table', { class: 'checks' }, h('tbody', {}, all.map((c) => h('tr', {}, h('th', {}, level(c.level)), h('td', {}, h('strong', {}, c.title), h('span', { class: 'code' }, c.code), c.policy ? h('span', { class: 'code' }, 'policy') : null, h('p', {}, c.why)))))),
      h('h2', {}, 'Privacy'),
      h('p', {}, 'A voice capture holds who called whom and when, and without SRTP the audio itself. It stays in this process; the panel listens on loopback unless started with ', h('code', {}, '-listen-any'), ', which needs a token.')));
}

// --- token prompt -----------------------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { class: 'token-form', onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('jitterbug.token', state.token); boot(); } },
    input, h('button', { class: 'btn primary', type: 'submit' }, 'Open'));
  show(head('Token needed', 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- picker and navigation ---------------------------------------------------------------------
function pick(id) {
  state.cid = id;
  sessionStorage.setItem('jitterbug.capture', id);
  renderPicker();
}

function renderPicker() {
  const sel = $('#capture-pick');
  sel.replaceChildren(...(state.captures.length
    ? state.captures.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, `${c.name}${c.live ? ' · live' : ''}`))
    : [h('option', { value: '' }, 'no capture')]));
}

$('#capture-pick').addEventListener('change', (e) => { pick(e.target.value); route(); });

function setNav(name) {
  for (const a of document.querySelectorAll('.tabs-nav a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  const [path, query] = (location.hash || '#/calls').split('?');
  const [, name, ...rest] = path.split('/');
  const arg = decodeURIComponent(rest.join('/'));
  const y = keep ? window.scrollY : 0;
  try {
    switch (name) {
      case 'call': await callPage(arg); break;
      case 'streams': await streamsPage(); break;
      case 'stream': await streamPage(arg); break;
      case 'endpoints': await endpointsPage(); break;
      case 'endpoint': await endpointPage(arg); break;
      case 'findings': await findingsPage(keep ? '' : query); break;
      case 'policy': await policyPage(); break;
      case 'captures': await capturesPage(); break;
      case 'about': await aboutPage(); break;
      default: await callsPage();
    }
    if (keep) window.scrollTo(0, y);
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else show(head('Something went wrong', e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

window.addEventListener('hashchange', () => { route(); page.focus({ preventScroll: true }); window.scrollTo(0, 0); });

async function refreshCaptures() {
  state.captures = await api('/api/captures');
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
}

let lastRefresh = 0;
let pending = null;

function onCaptures(list) {
  const before = current();
  state.captures = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderPicker();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw at most every two seconds while a capture grows, and never
  // under someone typing.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    const name = (location.hash || '').split('/')[1];
    const active = document.activeElement;
    if (name === 'about' || name === 'policy' || (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA'))) return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.className = 'conn on'; conn.title = 'connected'; onCaptures(JSON.parse(e.data)); });
  es.addEventListener('captures', (e) => onCaptures(JSON.parse(e.data)));
  es.onerror = () => { conn.className = 'conn off'; conn.title = 'reconnecting'; };
}

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('jitterbug.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('jitterbug.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
    state.policy = (await api('/api/policy')).policy;
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    show(head('Cannot reach jitterbug', e.message));
    return;
  }
  state.captures = state.meta.captures;
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
  stream();
  route();
}

boot();
