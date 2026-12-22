// Two Strangers - Cloudflare Worker + Durable Object (Hub)
// একটাই Durable Object (Hub) সব WebSocket connection, matching, chat, report, ban সামলায়।

import { DurableObject } from "cloudflare:workers";

// ====================== Tuning ======================
const ALARM_MS = 10000;              // online count broadcast + stale cleanup
const STALE_MS = 10 * 60 * 1000;      // 10 মিনিট কোনো ping/message না এলে connection বন্ধ
const RECONNECT_MS = 5 * 60 * 1000;   // chat চলাকালীন কেউ disconnect হলে এতক্ষণ chat ধরে রাখা হবে
const STALE_CHAT_MS = 70 * 1000;      // chat এ থাকা connection এ এতক্ষণ ping না এলে "away" ধরা হবে
const RC_PURGE_MS = 30 * 60 * 1000;   // শেষ হয়ে যাওয়া reconnect record মুছে ফেলার সময়
const MAX_TEXT = 500;
const EDIT_WINDOW_MS = 2 * 60 * 1000;   // message পাঠানোর পর এতক্ষণ পর্যন্ত edit করা যাবে (index.html এর সাথে মিল রাখতে হবে)
const REACTIONS = ['😂', '🤍', '😮', '😢', '😠', '👍'];   // index.html এর REACTIONS এর সাথে মিল রাখতে হবে
const REACT_GAP_MS = 150;
const HOLD_MS = 30 * 60 * 1000;       // শেষ হওয়া chat এর message সর্বোচ্চ এতক্ষণ রাখা হবে (কেউ page না ছাড়লেও)
const SWEEP_MS = 5 * 60 * 1000;       // কোনো চলমান chat এর সাথে যুক্ত নয় এমন transcript খুঁজে মুছে ফেলার বিরতি
const MIN_GAP_MS = 700;
const MAX_STRIKES = 5;                 // এতবার অশালীন শব্দ লিখলে auto ban
const DIGIT_LIMIT = 4;
const DIGIT_WINDOW_MS = 2 * 60 * 1000;
const ADMIN_TOKEN_MS = 12 * 60 * 60 * 1000;

// ====================== Auto-hide (link / phone / email) ======================
const MASK = '••••••';
const RE_EMAIL = /[\w.+-]+\s?(?:@|\(at\))\s?[\w-]+(?:\.[\w-]+)+/gi;
const RE_HANDLE = /@\w{2,}/g;
const RE_URL = /(?:https?:\/\/|www\.)\S+/gi;
const RE_DOMAIN = /\b[\w-]+(?:\.[\w-]+)*\.(?:com|net|org|xyz|bd|me|io|info|co|app|link|ly|gl|tv|site|online)\b(?:\/\S*)?/gi;
// ৪ বা তার বেশি digit, মাঝে সর্বোচ্চ ৩টি চিহ্ন/space থাকলেও ধরবে
const RE_PHONE = /\+?[0-9০-৯](?:[^\p{L}\p{N}]{0,3}[0-9০-৯]){3,}/gu;

function maskSensitive(text) {
  return String(text || '')
    .replace(RE_EMAIL, MASK)
    .replace(RE_URL, MASK)
    .replace(RE_DOMAIN, MASK)
    .replace(RE_HANDLE, MASK)
    .replace(RE_PHONE, MASK);
}
function countDigits(s) { return (String(s).match(/[0-9০-৯]/g) || []).length; }
function maskDigits(s) { return String(s).replace(/[0-9০-৯]+/g, MASK); }

// একই sender এর শেষ ২ মিনিটের message মিলিয়ে ৪+ digit হলে সব লুকাবে
function trackDigits(a, id, text) {
  const now = Date.now();
  const list = (a.dg || []).filter(e => now - e.ts < DIGIT_WINDOW_MS);
  const n = countDigits(text);
  const maskIds = [];
  if (!n) { a.dg = list; return { text, maskIds }; }
  const entry = { id, n, ts: now, h: 0 };
  list.push(entry);
  const total = list.reduce((s, e) => s + e.n, 0);
  let out = text;
  if (total >= DIGIT_LIMIT) {
    for (const e of list) {
      if (e !== entry && !e.h) { e.h = 1; maskIds.push(e.id); }
    }
    entry.h = 1;
    out = maskDigits(text);
  }
  a.dg = list.slice(-8);
  return { text: out, maskIds };
}

// ====================== Helpers ======================
function normText(s) {
  return String(s || '')
    .toLowerCase()
    .normalize('NFC')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .replace(/[^\p{L}\p{N}\s]/gu, ' ')
    .replace(/(.)\1{2,}/gu, '$1')
    .replace(/\s+/g, ' ')
    .trim();
}
function normWord(w) { return String(w || '').trim().toLowerCase().replace(/\s+/g, ' '); }
function normId(s) { return String(s || '').trim().toUpperCase().replace(/\s+/g, ''); }

async function sha256(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function hmacHex(secret, data) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function safeEq(a, b) {
  a = String(a); b = String(b);
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
// ID ঠিক ১০টি সংখ্যা, প্রথম ৪ সংখ্যা 2000..চলতি বছর
function verifyStudentIdFormat(raw) {
  const id = String(raw || '').trim();
  if (!/^\d{10}$/.test(id)) return false;
  const year = parseInt(id.slice(0, 4), 10);
  return year >= 2000 && year <= new Date().getFullYear();
}
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json' } });
}
function send(ws, obj) { try { ws.send(JSON.stringify(obj)); } catch (e) {} }
function save(ws, a) { try { ws.serializeAttachment(a); } catch (e) {} }
function rid() { return Math.random().toString(36).slice(2, 8); }
// message id = সময় + random + sender tag। tag দেখে বোঝা যায় message টা কার (storage এ কিছু রাখতে হয় না)
async function ownerTag(uid, base) { return (await sha256(uid + ':' + base)).slice(0, 8); }
async function ownsMsg(uid, id) { return id.length > 8 && (await ownerTag(uid, id.slice(0, -8))) === id.slice(-8); }
// Admin dashboard এর দৈনিক হিসাবের জন্য দিনের key (বাংলাদেশ সময়, UTC+6)
function dayKey(ts) { return new Date((ts || Date.now()) + 6 * 3600 * 1000).toISOString().slice(0, 10); }

// ====================== Durable Object ======================
export class Hub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.users = new Map();   // uid -> ws (verified)
    this.tr = new Map();      // room -> transcript cache
    this.badN = null;         // normalized bad words cache
    this.hasIds = null;
    this.pend = { u: 0, m: 0, c: 0, a: 0 };   // admin stats: জমানো গণনা (নতুন user, message, chat, active)
    this.fq = Promise.resolve();
    this.sq = new Set();      // 'search' এ থাকতে পারে এমন uid (wait queue; stale হলে matching এর সময় বাদ পড়ে)
    this.blk = new Map();     // uid -> block set cache (প্রতি search এ storage ঘাঁটতে হয় না)
    this.tdirty = new Set();  // যে room এর transcript এখনো storage এ লেখা হয়নি
    this.tTimer = null;
    this.erMaybe = true;      // 'er:' record আছে কিনা (না থাকলে disconnect এ খোঁজা লাগে না)
    this.oc = { at: 0, n: 0 };// online count cache
    this.lastN = -1; this.lastBc = 0;
    for (const ws of ctx.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a && a.ok) { this.users.set(a.uid, ws); if (a.st === 'search') this.sq.add(a.uid); }
    }
    // ping এ DO জাগে না (duration/request বাঁচে)
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  // ---------- HTTP entry ----------
  async fetch(request) {
    const url = new URL(request.url);
    const p = url.pathname;

    if (p === '/ws') {
      if (request.headers.get('Upgrade') !== 'websocket') {
        return new Response('Expected websocket', { status: 426 });
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);
      // np=1: Turnstile proof ছাড়া এসেছে (শুধু চলমান chat এ ফেরার জন্য অনুমতি)
      server.serializeAttachment({ ok: false, born: Date.now(), np: url.searchParams.get('np') === '1', ltok: url.searchParams.get('ltok') === '1' });
      await this.ensureAlarm();
      return new Response(null, { status: 101, webSocket: client });
    }
    if (p === '/feedback' && request.method === 'POST') return this.onFeedback(request);
    if (p.startsWith('/admin/')) return this.onAdmin(p.slice(7), request);
    return new Response('Not found', { status: 404 });
  }

  // একই ID দিয়ে একাধিক tab/device/refresh হলেও online এ একজনই গোনা হবে (ID অনুযায়ী unique)
  onlineCount() {
    const nowT = Date.now();
    if (nowT - this.oc.at < 1500) return this.oc.n;   // ১.৫ সেকেন্ডের মধ্যে আবার গুনতে হয় না
    const set = new Set();
    for (const [uid, w] of this.users) {
      let a = null;
      try { a = w.deserializeAttachment(); } catch (e) {}
      set.add(a && a.ih ? a.ih : 'u:' + uid);
    }
    this.oc = { at: nowT, n: set.size };
    return set.size;
  }

  async ensureAlarm() {
    const cur = await this.ctx.storage.getAlarm();
    if (cur === null) await this.ctx.storage.setAlarm(Date.now() + ALARM_MS);
  }

  // ---------- WebSocket events ----------
  async webSocketMessage(ws, message) {
    if (typeof message !== 'string' || message.length > 4000) return;
    let m;
    try { m = JSON.parse(message); } catch (e) { return; }
    if (!m || typeof m !== 'object') return;

    const a = ws.deserializeAttachment() || {};
    if (m.t === 'hello') {
      if (!a.ok) await this.onHello(ws, m, a);
      return;
    }
    if (!a.ok) return;

    switch (m.t) {
      case 'search': return this.onSearch(ws, a);
      case 'cancel':
        if (a.st === 'search') { a.st = 'idle'; save(ws, a); }
        return;
      case 'msg': return this.onMsg(ws, a, m);
      case 'react': return this.onReact(ws, a, m);
      case 'edit': return this.onEdit(ws, a, m);
      case 'unsend': return this.onUnsend(ws, a, m);
      case 'clear': {
        // user শেষ হওয়া chat এর page ছেড়ে Home / New chat এ গেছে
        const room = String(m.room || '');
        if (/^[A-Za-z0-9-]{8,64}$/.test(room)) await this.leaveRoom(room, a.uid);
        return;
      }
      case 'typing': {
        if (a.st !== 'chat') return;
        const p = this.users.get(a.peer);
        if (p) send(p, { t: 'typing', v: !!m.v });
        return;
      }
      case 'seen': {
        if (a.st !== 'chat') return;
        await this.deliver(a.peer, a.room, { t: 'seen', id: String(m.id || '').slice(0, 24) });
        return;
      }
      case 'leave':
        if (a.st === 'chat') await this.endChat(ws, a);
        return;
      case 'block': return this.onBlock(ws, a);
      case 'report': return this.onReport(ws, a);
    }
  }

  async webSocketClose(ws, code, reason, wasClean) {
    await this.cleanupSocket(ws, true);
    try { ws.close(1000, 'bye'); } catch (e) {}
  }
  async webSocketError(ws, err) {
    await this.cleanupSocket(ws, true);
  }

  // ---------- Hello / verification ----------
  async deny(ws, code) {
    send(ws, { t: 'error', code });
    try { ws.close(4001, code); } catch (e) {}
  }

  async onHello(ws, m, pre) {
    const uid = String(m.uid || '');
    const sid = String(m.sid || '').trim();
    if (!/^[A-Za-z0-9-]{16,64}$/.test(uid)) return this.deny(ws, 'bad_request');
    if (!verifyStudentIdFormat(sid)) return this.deny(ws, 'bad_id');

    const ih = await sha256(normId(sid));
    const st = this.ctx.storage;
    // Load test মোড: শুধু Worker এ সঠিক LOADTEST key দিয়ে connect হলে এবং uid 'load0000-' দিয়ে শুরু হলে।
    // এই fake user রা ID list এর বাধা পেরোয়, কিন্তু admin stats (user/message/chat count) এ ঢোকে না।
    const isLoad = !!(pre && pre.ltok) && uid.startsWith('load0000-');
    if ((await st.get('ban:u:' + uid)) || (await st.get('ban:s:' + ih))) return this.deny(ws, 'banned');
    if (!isLoad && await this.idsActive()) {
      if (!(await st.get('id:' + ih))) return this.deny(ws, 'not_allowed');
    }
    if (!isLoad) await this.trackUser(uid, sid, ih);   // admin panel এর জন্য (ব্যর্থ হলেও chat এ কোনো প্রভাব নেই)

    // ---- চলমান chat এ ফেরা (reconnect) ----
    const wantRoom = (typeof m.resume === 'string' && /^[A-Za-z0-9-]{8,64}$/.test(m.resume)) ? m.resume : '';
    let res = null;    // ফিরে পাওয়া chat এর অবস্থা
    let gone = null;   // ফিরতে চেয়েছে কিন্তু chat আর নেই

    // একই uid দিয়ে আগের connection (এখনো open ধরা আছে) থাকলে
    const old = this.users.get(uid);
    if (old && old !== ws) {
      const oa = old.deserializeAttachment();
      if (wantRoom && oa && oa.ok && oa.st === 'chat' && oa.room === wantRoom) {
        // network পড়ে গিয়েছিল, server এখনো পুরনো socket ধরে রেখেছে: chat শেষ না করে নতুন socket এ নিয়ে আসা
        res = { room: oa.room, peer: oa.peer, lastPartner: oa.lastPartner || null, dg: oa.dg || [], last: oa.last || 0, q: [] };
        save(old, { ok: false, born: Date.now(), replaced: true });
        this.users.delete(uid);
        try { old.close(4002, 'replaced'); } catch (e) {}
      } else {
        // নতুন page / অন্য tab: পুরনো chat শেষ
        send(old, { t: 'error', code: 'replaced' });
        await this.cleanupSocket(old);
        try { old.close(4002, 'replaced'); } catch (e) {}
      }
    }

    // disconnect হয়ে "grace" এ থাকা chat
    const rc = await st.get('rc:' + uid);
    if (rc) {
      if (!res && wantRoom && rc.room === wantRoom) {
        if (rc.ended) gone = rc.ended;
        else if (Date.now() >= rc.until) { await this.endGrace(uid, rc, true); gone = 'expired'; }
        else res = { room: rc.room, peer: rc.peer, lastPartner: rc.lastPartner || null, dg: rc.dg || [], last: rc.last || 0, q: rc.q || [] };
        await st.delete('rc:' + uid);
      } else if (!res) {
        // page refresh / নতুন session: আগের chat শেষ
        if (rc.ended) await st.delete('rc:' + uid);
        else await this.endGrace(uid, rc, false);
      } else {
        await st.delete('rc:' + uid);
      }
    }
    if (res && !(await this.peerInRoom(res.room, res.peer))) { res = null; gone = 'partner_left'; }
    if (wantRoom && !res && !gone) gone = 'partner_left';

    // Turnstile proof ছাড়া connection শুধু চলমান chat এ ফেরার জন্য
    if (pre && pre.np && !res) {
      send(ws, { t: 'hello', online: this.onlineCount(), resumed: false, gone: gone || 'partner_left' });
      try { ws.close(1000, 'no_session'); } catch (e) {}
      return;
    }

    const a = {
      ok: true, uid, ih,
      st: 'idle', room: null, peer: null,
      last: 0, lastPartner: null, dg: [],
      born: Date.now(), lt: isLoad || undefined
    };
    if (res) {
      a.st = 'chat'; a.room = res.room; a.peer = res.peer;
      a.lastPartner = res.lastPartner; a.dg = res.dg; a.last = res.last;
    }
    save(ws, a);
    this.users.set(uid, ws);
    const pws = res ? this.users.get(res.peer) : null;
    send(ws, {
      t: 'hello', online: this.onlineCount(),
      resumed: !!res, gone: gone || undefined,
      partnerAway: res ? !pws : undefined
    });
    if (res) {
      for (const ev of res.q) send(ws, ev);          // অনুপস্থিত থাকার সময় আসা message / seen
      if (pws) send(pws, { t: 'partner_back' });
    }
    await this.ensureAlarm();
  }

  async peerInRoom(room, peerUid) {
    const pws = this.users.get(peerUid);
    if (pws) {
      const b = pws.deserializeAttachment();
      return !!(b && b.ok && b.st === 'chat' && b.room === room);
    }
    const prc = await this.ctx.storage.get('rc:' + peerUid);
    return !!(prc && prc.room === room && !prc.ended);
  }

  // user অনলাইনে থাকলে সঙ্গে সঙ্গে, না থাকলে (reconnect grace এ) জমিয়ে রাখা
  async deliver(uid, room, ev) {
    const ws = this.users.get(uid);
    if (ws) { send(ws, ev); return; }
    const key = 'rc:' + uid;
    const rc = await this.ctx.storage.get(key);
    if (rc && rc.room === room && !rc.ended) {
      rc.q = rc.q || [];
      rc.q.push({ ...ev, ts: Date.now() });
      if (rc.q.length > 200) rc.q.splice(0, rc.q.length - 200);
      await this.ctx.storage.put(key, rc);
    }
  }

  async idsActive() {
    if (this.hasIds === true) return true;
    const r = await this.ctx.storage.list({ prefix: 'id:', limit: 1 });
    this.hasIds = r.size > 0;
    return this.hasIds;
  }

  // ---------- Matching ----------
  async loadBlocks(uid) {
    const c = this.blk.get(uid);
    if (c) return c;
    const prefix = 'blk:' + uid + ':';
    const r = await this.ctx.storage.list({ prefix });
    const set = new Set([...r.keys()].map(k => k.slice(prefix.length)));
    if (this.blk.size > 5000) this.blk.clear();
    this.blk.set(uid, set);
    return set;
  }

  async onSearch(ws, a) {
    if (a.st === 'chat') return;
    a.st = 'search';
    save(ws, a);
    this.sq.add(a.uid);
    send(ws, { t: 'searching' });
    await this.tryMatch(ws);
  }

  async tryMatch(ws) {
    let a = ws.deserializeAttachment();
    if (!a || a.st !== 'search') return;
    const blocks = await this.loadBlocks(a.uid);

    // await এর পর আবার state দেখা
    a = ws.deserializeAttachment();
    if (!a || a.st !== 'search') return;

    // শুধু wait queue ঘাঁটা হয় (সব user না)
    const cands = [];
    for (const quid of [...this.sq]) {
      const w = this.users.get(quid);
      if (!w) { this.sq.delete(quid); continue; }
      if (w === ws) continue;
      const b = w.deserializeAttachment();
      if (!b || b.st !== 'search') { this.sq.delete(quid); continue; }
      if (blocks.has(b.uid)) continue;
      cands.push({ w, b });
    }
    if (!cands.length) return;

    const notLast = cands.filter(c => c.b.uid !== a.lastPartner);
    const pool = notLast.length ? notLast : cands;
    const pick = pool[Math.floor(Math.random() * pool.length)];

    const room = crypto.randomUUID();
    a.st = 'chat'; a.room = room; a.peer = pick.b.uid; a.dg = [];
    pick.b.st = 'chat'; pick.b.room = room; pick.b.peer = a.uid; pick.b.dg = [];
    save(ws, a);
    save(pick.w, pick.b);
    this.sq.delete(a.uid); this.sq.delete(pick.b.uid);
    send(ws, { t: 'matched', room });
    send(pick.w, { t: 'matched', room });
    if (!a.lt) { this.pend.c++; await this.flushStats(); }   // সাথে সাথে storage এ (DO ঘুমিয়ে গেলেও count হারাবে না)
  }

  // ---------- Auto ban (অশালীন শব্দ) ----------
  // সতর্কতা Student ID (hash) অনুযায়ী server এ জমা থাকে, তাই browser data মুছলেও গোনা হারায় না
  async addStrike(ih) {
    const k = 'wn:' + ih;
    const cur = (await this.ctx.storage.get(k)) || { n: 0 };
    cur.n = (cur.n || 0) + 1;
    cur.at = Date.now();
    await this.ctx.storage.put(k, cur);
    return cur.n;
  }
  async autoBan(ws, a) {
    const st = this.ctx.storage;
    const at = Date.now();
    const sKey = 'ban:s:' + a.ih;
    const uOk = /^[A-Za-z0-9-]{16,64}$/.test(a.uid || '');
    const uKey = 'ban:u:' + a.uid;
    const puts = {};
    puts[sKey] = { at, auto: true, why: 'badword', pair: uOk ? uKey : undefined };
    if (uOk) puts[uKey] = { at, auto: true, why: 'badword', pair: sKey, ih: a.ih };
    await st.put(puts);   // এই browser (device) + Student ID দুটোই ban: admin unban না করলে আর ঢুকতে পারবে না
    const kick = new Set([ws]);
    for (const w of this.users.values()) {
      const b = w.deserializeAttachment();
      if (b && (b.ih === a.ih || b.uid === a.uid)) kick.add(w);
    }
    for (const w of kick) {
      send(w, { t: 'error', code: 'banned' });
      await this.cleanupSocket(w);
      try { w.close(4001, 'banned'); } catch (e) {}
    }
  }

  // ---------- Chat ----------
  // message এ যে যে অশালীন শব্দ পাওয়া গেছে তার তালিকা (সর্বোচ্চ ৩টি); না পেলে খালি array
  async findBadWords(text) {
    if (this.badN === null) {
      const arr = (await this.ctx.storage.get('bad')) || [];
      this.badN = []; this.badOrig = [];
      for (const w of arr) {
        const nn = normText(w);
        if (nn) { this.badN.push(nn); this.badOrig.push(String(w).trim()); }   // দেখানোর জন্য মূল বানানটাই রাখা হয়
      }
    }
    const n = normText(text);
    if (!n || !this.badN.length) return [];
    const padded = ' ' + n + ' ';
    const squash = n.replace(/\s/g, '');
    const hits = [];
    for (let i = 0; i < this.badN.length; i++) {
      const w = this.badN[i];
      let hit = padded.includes(' ' + w + ' ');
      if (!hit) { const ws = w.replace(/\s/g, ''); hit = ws.length >= 4 && squash.includes(ws); }
      if (hit && !hits.includes(this.badOrig[i])) { hits.push(this.badOrig[i]); if (hits.length >= 3) break; }
    }
    return hits;
  }
  async containsBadWord(text) {
    return (await this.findBadWords(text)).length > 0;
  }

  async onMsg(ws, a, m) {
    if (a.st !== 'chat' || !a.peer) return;
    const raw = String(m.text || '').trim();
    if (!raw) return;
    if (raw.length > MAX_TEXT) return send(ws, { t: 'rejected', reason: 'long' });
    const now = Date.now();
    if (now - (a.last || 0) < MIN_GAP_MS) return send(ws, { t: 'rejected', reason: 'slow' });

    const safe = maskSensitive(raw);
    const badHits = await this.findBadWords(safe);
    if (badHits.length) {
      if (a.lt || !a.ih) return send(ws, { t: 'rejected', reason: 'badword', words: badHits });
      const n = await this.addStrike(a.ih);
      const banned = n >= MAX_STRIKES;
      send(ws, { t: 'rejected', reason: 'badword', words: badHits, strikes: Math.min(n, MAX_STRIKES), max: MAX_STRIKES, banned });
      if (banned) await this.autoBan(ws, a);
      return;
    }

    // Reply (quote) — client থেকে আসা তথ্য যাচাই করে পরিষ্কার করা হয়
    let rp = null;
    if (m.rp && typeof m.rp === 'object') {
      const rpId = String(m.rp.id || '').slice(0, 40);
      let rpX = maskSensitive(String(m.rp.x || '').slice(0, 100));
      if (countDigits(rpX) >= DIGIT_LIMIT) rpX = maskDigits(rpX);
      if (rpX && await this.containsBadWord(rpX)) rpX = '';
      if (rpId) rp = { id: rpId, x: rpX, w: m.rp.w === 'me' ? 'me' : 'them' };
    }

    // await এর পর attachment আবার পড়ি
    const cur = ws.deserializeAttachment();
    if (!cur || cur.st !== 'chat') return;
    const base = now.toString(36) + rid().padEnd(6, '0');
    const id = base + await ownerTag(cur.uid, base);
    const r = trackDigits(cur, id, safe);
    cur.last = now;
    save(ws, cur);

    let fl = null;
    if (!cur.lt) { this.pend.m++; fl = this.flushStats(); }   // সাথে সাথে storage এ (DO ঘুমিয়ে গেলেও count হারাবে না)
    const evMine = { t: 'msg', id, mine: true, text: r.text };
    const evPeer = { t: 'msg', id, mine: false, text: r.text };
    if (rp) {
      evMine.rp = rp;
      evPeer.rp = { ...rp, w: rp.w === 'me' ? 'them' : 'me' };   // peer এর দিক থেকে উল্টে যায়
    }
    send(ws, evMine);
    await this.deliver(cur.peer, cur.room, evPeer);
    if (r.maskIds.length) {
      send(ws, { t: 'mask', ids: r.maskIds });
      await this.deliver(cur.peer, cur.room, { t: 'mask', ids: r.maskIds });
    }
    await this.appendTranscript(cur.room, { id, f: cur.uid, x: raw, ts: now });
    await fl;
  }

  // message এ react: দুইজনকেই জানায় (partner reconnect এ থাকলে জমিয়ে রাখে)। e='' মানে react সরানো
  async onReact(ws, a, m) {
    if (a.st !== 'chat' || !a.peer) return;
    const id = String(m.id || '').slice(0, 24);
    const e = typeof m.e === 'string' ? m.e : '';
    if (!id || (e && !REACTIONS.includes(e))) return;
    const now = Date.now();
    if (now - (a.lr || 0) < REACT_GAP_MS) return;
    const cur = ws.deserializeAttachment();
    if (!cur || cur.st !== 'chat') return;
    cur.lr = now;
    save(ws, cur);
    send(ws, { t: 'react', id, e, mine: true });
    await this.deliver(cur.peer, cur.room, { t: 'react', id, e, mine: false });
  }

  // নিজের message edit (শুধু পাঠানোর ২ মিনিটের মধ্যে)। নতুন text এও একই filter চলে
  async onEdit(ws, a, m) {
    if (a.st !== 'chat' || !a.peer) return;
    const id = String(m.id || '').slice(0, 24);
    const raw = String(m.text || '').trim();
    const no = (reason, extra) => send(ws, { t: 'rejected', reason, edit: id, ...extra });
    if (!raw || !(await ownsMsg(a.uid, id))) return;
    if (raw.length > MAX_TEXT) return no('long');
    const now = Date.now();
    const sentAt = parseInt(id.slice(0, -14), 36);
    if (!(now - sentAt <= EDIT_WINDOW_MS + 5000)) return no('expired');   // 5s: network দেরির জন্য ছাড়
    if (now - (a.le || 0) < MIN_GAP_MS) return no('slow');

    const safe = maskSensitive(raw);
    const badHits = await this.findBadWords(safe);
    if (badHits.length) {
      if (a.lt || !a.ih) return no('badword', { words: badHits });
      const n = await this.addStrike(a.ih);
      const banned = n >= MAX_STRIKES;
      no('badword', { words: badHits, strikes: Math.min(n, MAX_STRIKES), max: MAX_STRIKES, banned });
      if (banned) await this.autoBan(ws, a);
      return;
    }

    const cur = ws.deserializeAttachment();
    if (!cur || cur.st !== 'chat' || cur.room !== a.room) return;
    cur.dg = (cur.dg || []).filter(e => e.id !== id);   // এই message এর পুরনো digit গোনা বাদ
    const r = trackDigits(cur, id, safe);
    cur.le = now;
    save(ws, cur);

    send(ws, { t: 'edit', id, text: r.text, mine: true });
    await this.deliver(cur.peer, cur.room, { t: 'edit', id, text: r.text, mine: false });
    if (r.maskIds.length) {
      send(ws, { t: 'mask', ids: r.maskIds });
      await this.deliver(cur.peer, cur.room, { t: 'mask', ids: r.maskIds });
    }
    // report এর প্রমাণ যেন হারিয়ে না যায়: আগের লেখা রেখে নতুনটা যোগ করা হয়
    await this.noteTranscript(cur.room, id, ' [edited → ' + raw + ']');
  }

  // নিজের message unsend: দুইজনের screen থেকে সরে যায় (সময়সীমা নেই)
  async onUnsend(ws, a, m) {
    if (a.st !== 'chat' || !a.peer) return;
    const id = String(m.id || '').slice(0, 24);
    if (!(await ownsMsg(a.uid, id))) return;
    const cur = ws.deserializeAttachment();
    if (!cur || cur.st !== 'chat' || cur.room !== a.room) return;
    send(ws, { t: 'unsend', id, mine: true });
    await this.deliver(cur.peer, cur.room, { t: 'unsend', id, mine: false });
    // admin report এ যেন দেখা যায়, তাই transcript থেকে মোছা হয় না
    await this.noteTranscript(cur.room, id, ' [unsent]');
  }

  // chat শেষ হলে ওই room এর সব message সার্ভার থেকে মুছে ফেলা (report করা chat 'rep:' এ আলাদা কপি থাকে, সেটা মোছে না)
  async wipeRoom(room) {
    if (!room) return;
    this.tr.delete(room);
    this.tdirty.delete(room);
    try { await this.ctx.storage.delete('t:' + room); } catch (e) {}
  }
  // chat শেষ হলেও message সঙ্গে সঙ্গে মোছা হয় না: যতক্ষণ কেউ ওই শেষ-হওয়া chat page এ আছে (বা reconnect করে ফিরতে পারে) ততক্ষণ রাখা হয়
  async holdRoom(room, viewers) {
    if (!room) return;
    const has = this.tr.get(room) || await this.ctx.storage.get('t:' + room);
    if (!has) { this.tr.delete(room); return; }
    const keep = [];
    for (const u of new Set((viewers || []).filter(Boolean))) {
      if (this.users.has(u)) { keep.push(u); continue; }
      const r = await this.ctx.storage.get('rc:' + u);
      if (r && r.room === room) keep.push(u);
    }
    if (!keep.length) return this.wipeRoom(room);
    const k = 'er:' + room;
    this.erMaybe = true;
    const cur = await this.ctx.storage.get(k);
    await this.ctx.storage.put(k, { v: cur ? [...new Set([...cur.v, ...keep])] : keep, at: cur ? cur.at : Date.now() });
    await this.ensureAlarm();
  }
  // একজন user শেষ-হওয়া chat ছেড়েছে; সবাই ছাড়লে সব message মুছে যায়
  async leaveRoom(room, uid) {
    const k = 'er:' + room;
    const r = await this.ctx.storage.get(k);
    if (!r || !r.v.includes(uid)) return;
    r.v = r.v.filter(x => x !== uid);
    if (r.v.length) { await this.ctx.storage.put(k, r); return; }
    await this.ctx.storage.delete(k);
    await this.wipeRoom(room);
  }
  // user এর connection বন্ধ হয়েছে: শেষ-হওয়া যেসব chat সে দেখছিল সেগুলো থেকে তাকে বাদ দেওয়া
  async dropViewer(uid) {
    if (!this.erMaybe) return;
    const all = await this.ctx.storage.list({ prefix: 'er:' });
    if (!all.size) { this.erMaybe = false; return; }
    for (const [k, r] of all) {
      if (r && Array.isArray(r.v) && r.v.includes(uid)) await this.leaveRoom(k.slice(3), uid);
    }
  }
  // শেষ হয়ে যাওয়া reconnect record: শুধু "chat শেষ" জানানোর মতো তথ্য রাখে, message / partner / ID hash কিছুই না
  tomb(rc, ended) {
    return { room: rc.room, ended, until: rc.until, q: [] };
  }

  async getTranscript(room) {
    let t = this.tr.get(room);
    if (!t) {
      t = (await this.ctx.storage.get('t:' + room)) || [];
      this.tr.set(room, t);
    }
    return t;
  }
  async appendTranscript(room, item) {
    const t = await this.getTranscript(room);
    t.push(item);
    if (t.length > 100) t.splice(0, t.length - 100);
    this.markDirty(room);
  }
  async noteTranscript(room, id, note) {
    const item = (await this.getTranscript(room)).find(x => x.id === id);
    if (!item) return;
    const x = item.x + note;
    item.x = x.length > 2000 ? x.slice(0, 600) + ' … ' + x.slice(-1400) : x;   // শুরুর আসল লেখা কখনো বাদ যায় না
    this.markDirty(room);
  }
  markDirty(room) {
    // প্রতি message এ storage এ না লিখে ২ সেকেন্ড জমিয়ে একবারে লেখা হয় (timer চলা অবস্থায় DO ঘুমায় না)
    this.tdirty.add(room);
    if (!this.tTimer) {
      this.tTimer = setTimeout(() => { this.tTimer = null; this.flushTranscripts().catch(() => {}); }, 2000);
    }
  }
  async flushTranscripts() {
    if (!this.tdirty.size) return;
    const rooms = [...this.tdirty];
    this.tdirty.clear();
    const keys = [];
    for (const r of rooms) if (this.tr.has(r)) keys.push(r);
    for (let i = 0; i < keys.length; i += 128) {
      const part = {};
      for (const r of keys.slice(i, i + 128)) part['t:' + r] = this.tr.get(r);
      try { await this.ctx.storage.put(part); }
      catch (e) { for (const r of keys.slice(i, i + 128)) this.tdirty.add(r); }
    }
  }

  // chat শেষ: দুইজনকেই idle করে, partner কে জানায়
  async endChat(ws, a) {
    const room = a.room;
    const peerUid = a.peer;
    const peer = this.users.get(peerUid);
    a.lastPartner = peerUid;
    a.st = 'idle'; a.room = null; a.peer = null;
    save(ws, a);
    if (peer) {
      const b = peer.deserializeAttachment();
      if (b && b.room === room) {
        b.lastPartner = a.uid;
        b.st = 'idle'; b.room = null; b.peer = null;
        save(peer, b);
        send(peer, { t: 'partner_left' });
      }
    } else if (peerUid) {
      // partner এখন reconnect grace এ: ফিরে এসে যেন জানতে পারে chat শেষ
      const prc = await this.ctx.storage.get('rc:' + peerUid);
      if (prc && prc.room === room && !prc.ended) {
        await this.ctx.storage.put('rc:' + peerUid, this.tomb(prc, 'partner_left'));
      }
    }
    await this.holdRoom(room, [a.uid, peerUid]);
  }

  // soft=true: connection হারিয়েছে (network / background) -> chat সঙ্গে সঙ্গে শেষ না করে RECONNECT_MS পর্যন্ত অপেক্ষা
  async cleanupSocket(ws, soft) {
    const a = ws.deserializeAttachment();
    if (!a || !a.ok) return;
    if (a.st === 'chat') {
      if (soft) await this.startGrace(ws, a);
      else await this.endChat(ws, a);
    }
    if (this.users.get(a.uid) === ws) this.users.delete(a.uid);
    await this.dropViewer(a.uid);
  }

  async startGrace(ws, a) {
    save(ws, { ok: false, born: Date.now(), away: true });   // এই socket এ আর কিছু হবে না
    if (!a.room || !a.peer) return;
    await this.ctx.storage.put('rc:' + a.uid, {
      room: a.room, peer: a.peer, ih: a.ih,
      lastPartner: a.lastPartner || null, dg: a.dg || [], last: a.last || 0,
      until: Date.now() + RECONNECT_MS, q: [], ended: null
    });
    const pws = this.users.get(a.peer);
    if (pws) {
      const b = pws.deserializeAttachment();
      if (b && b.room === a.room) send(pws, { t: 'partner_away' });
    }
    await this.ensureAlarm();
  }

  // grace এ থাকা user এর chat শেষ। keep=true: সময় শেষ (record রেখে দেওয়া হয়, ফিরলে জানানোর জন্য)
  async endGrace(uid, rc, keep) {
    const st = this.ctx.storage;
    if (keep) await st.put('rc:' + uid, this.tomb(rc, 'expired'));
    else await st.delete('rc:' + uid);
    const pws = this.users.get(rc.peer);
    if (pws) {
      const b = pws.deserializeAttachment();
      if (b && b.room === rc.room) {
        b.lastPartner = uid;
        b.st = 'idle'; b.room = null; b.peer = null;
        save(pws, b);
        send(pws, { t: 'partner_left', reason: keep ? 'timeout' : undefined });
      }
    } else {
      const prc = await st.get('rc:' + rc.peer);
      if (prc && prc.room === rc.room && !prc.ended) {
        await st.put('rc:' + rc.peer, this.tomb(prc, keep ? 'partner_timeout' : 'partner_left'));
      }
    }
    await this.holdRoom(rc.room, [rc.peer]);
  }

  async onBlock(ws, a) {
    if (a.st !== 'chat' || !a.peer) return;
    const st = this.ctx.storage;
    await st.put({
      ['blk:' + a.uid + ':' + a.peer]: 1,
      ['blk:' + a.peer + ':' + a.uid]: 1
    });
    this.blk.delete(a.uid); this.blk.delete(a.peer);
    await this.endChat(ws, a);
  }

  async onReport(ws, a) {
    if (a.st !== 'chat' || !a.peer) return;
    const peerWs = this.users.get(a.peer);
    let pa = peerWs ? peerWs.deserializeAttachment() : null;
    if (!pa) { const prc = await this.ctx.storage.get('rc:' + a.peer); if (prc) pa = { ih: prc.ih }; }
    const tr = await this.getTranscript(a.room);
    const ts = Date.now();
    const key = 'rep:' + String(ts).padStart(13, '0') + '-' + rid();
    await this.ctx.storage.put(key, {
      reporter: a.uid,
      reported: a.peer,
      reportedIh: pa ? pa.ih : null,
      room: a.room,
      ts,
      messages: tr.map(x => ({ who: x.f === a.uid ? 'reporter' : 'reported', text: x.x, ts: x.ts }))
    });
    send(ws, { t: 'reported' });
    await this.endChat(ws, a);
  }

  // ---------- Alarm: online count + stale cleanup ----------
  async alarm() {
    const now = Date.now();
    await this.flushStats();
    const socks = this.ctx.getWebSockets();
    for (const ws of socks) {
      const a = ws.deserializeAttachment();
      if (!a) continue;
      if (!a.ok) {
        if (now - (a.born || 0) > 30000) { try { ws.close(4003, 'unverified'); } catch (e) {} }
        continue;
      }
      const ts = this.ctx.getWebSocketAutoResponseTimestamp(ws);
      const lastSeen = Math.max(ts ? ts.getTime() : 0, a.born || 0, a.last || 0);
      const age = now - lastSeen;
      if (a.st === 'chat' && age > STALE_CHAT_MS) {
        // ping আসছে না (background / network নেই): chat শেষ না করে "reconnecting" অবস্থায় রাখা
        await this.cleanupSocket(ws, true);
        try { ws.close(4004, 'away'); } catch (e) {}
      } else if (age > STALE_MS) {
        await this.cleanupSocket(ws);
        try { ws.close(4003, 'stale'); } catch (e) {}
      }
    }
    // reconnect এর সময় (৫ মিনিট) পার হলে chat শেষ
    const rcs = await this.ctx.storage.list({ prefix: 'rc:' });
    for (const [k, rc] of rcs) {
      if (now > rc.until + RC_PURGE_MS) { await this.ctx.storage.delete(k); continue; }
      if (!rc.ended && now >= rc.until) await this.endGrace(k.slice(3), rc, true);
    }
    // নিরাপত্তা জাল: কোনো চলমান chat এর সাথে যুক্ত নয় এমন পড়ে থাকা transcript মুছে ফেলা
    if (now - (this.lastSweep || 0) > SWEEP_MS) {
      this.lastSweep = now;
      await this.sweepTranscripts(rcs);
    }
    await this.flushTranscripts();
    this.oc.at = 0;   // alarm এ সবসময় নতুন করে গোনা
    const n = this.onlineCount();
    // সংখ্যা বদলালে অথবা ৬০ সেকেন্ডে একবার পাঠানো হয় (আগে প্রতি ১০ সেকেন্ডে সবাইকে)
    if (n !== this.lastN || now - this.lastBc >= 60000) {
      this.lastN = n; this.lastBc = now;
      for (const ws of this.users.values()) send(ws, { t: 'online', n });
    }
    const holding = (await this.ctx.storage.list({ prefix: 'er:', limit: 1 })).size > 0;
    if (this.ctx.getWebSockets().length > 0 || rcs.size > 0 || holding) {
      await this.ctx.storage.setAlarm(Date.now() + ALARM_MS);
    }
  }

  async sweepTranscripts(rcs) {
    const now = Date.now();
    const live = new Set();
    for (const ws of this.users.values()) {
      const a = ws.deserializeAttachment();
      if (a && a.st === 'chat' && a.room) live.add(a.room);
    }
    for (const [, rc] of rcs) { if (!rc.ended && rc.room) live.add(rc.room); }
    // শেষ হওয়া chat যেগুলো এখনো কেউ দেখছে (সময়সীমার ভেতরে)
    const ers = await this.ctx.storage.list({ prefix: 'er:' });
    for (const [k, r] of ers) {
      if (!r || !Array.isArray(r.v) || !r.v.length || now - (r.at || 0) > HOLD_MS) { await this.ctx.storage.delete(k); continue; }
      live.add(k.slice(3));
    }
    const all = await this.ctx.storage.list({ prefix: 't:' });
    const dead = [];
    for (const k of all.keys()) { if (!live.has(k.slice(2))) dead.push(k); }
    for (let i = 0; i < dead.length; i += 128) await this.ctx.storage.delete(dead.slice(i, i + 128));
    for (const k of dead) { this.tr.delete(k.slice(2)); this.tdirty.delete(k.slice(2)); }
  }

  // ---------- Feedback ----------
  async onFeedback(request) {
    const b = await request.json().catch(() => null);
    if (!b) return json({ error: 'bad_request' }, 400);
    const sid = String(b.sid || '').trim();
    const text = String(b.text || '').trim();
    const uid = String(b.uid || '').slice(0, 64);
    if (!verifyStudentIdFormat(sid)) return json({ error: 'bad_id' }, 400);
    if (text.length < 5) return json({ error: 'short' }, 400);
    const st = this.ctx.storage;
    const rk = 'fbr:' + sid;
    const lastAt = (await st.get(rk)) || 0;
    if (Date.now() - lastAt < 20000) return json({ error: 'slow' }, 429);
    await st.put(rk, Date.now());
    const ts = Date.now();
    await st.put('fb:' + String(ts).padStart(13, '0') + '-' + rid(), {
      uid, studentId: sid, text: text.slice(0, 1000), ts
    });
    return json({ ok: true });
  }

  // ---------- Admin ----------
  async onAdmin(path, request) {
    const st = this.ctx.storage;

    if (path === 'data' && request.method === 'GET') {
      const reps = await st.list({ prefix: 'rep:', reverse: true, limit: 200 });
      const fbs = await st.list({ prefix: 'fb:', reverse: true, limit: 200 });
      const bans = await st.list({ prefix: 'ban:', limit: 200 });
      return json({
        words: (await st.get('bad')) || [],
        reports: [...reps].map(([k, v]) => ({ id: k, ...v })),
        feedback: [...fbs].map(([k, v]) => ({ id: k, ...v })),
        bans: [...bans].map(([k, v]) => ({ id: k, ...(typeof v === 'object' ? v : {}) })),
        idsActive: await this.idsActive(),
        online: this.onlineCount()
      });
    }

    const body = await request.json().catch(() => ({}));

    if (path === 'words/add') {
      const incoming = (Array.isArray(body.words) ? body.words : [])
        .map(normWord).filter(w => w.length > 0 && w.length <= 50);
      const have = (await st.get('bad')) || [];
      const set = new Set(have.map(normWord));
      const fresh = [...new Set(incoming)].filter(w => !set.has(w));
      if (fresh.length) {
        await st.put('bad', [...have, ...fresh]);
        this.badN = null;
      }
      return json({ added: fresh.length, dup: incoming.length - fresh.length });
    }

    if (path === 'words/del') {
      const w = normWord(body.word);
      const have = (await st.get('bad')) || [];
      await st.put('bad', have.filter(x => normWord(x) !== w));
      this.badN = null;
      return json({ ok: true });
    }

    if (path === 'ids') {
      const hashes = (Array.isArray(body.hashes) ? body.hashes : [])
        .map(h => String(h)).filter(h => /^[0-9a-f]{64}$/.test(h));
      for (let i = 0; i < hashes.length; i += 100) {
        const obj = {};
        for (const h of hashes.slice(i, i + 100)) obj['id:' + h] = 1;
        await st.put(obj);
      }
      if (hashes.length) this.hasIds = true;
      return json({ added: hashes.length });
    }

    if (path === 'ban') {
      const uid = String(body.uid || '');
      const ih = String(body.ih || '');
      let n = 0;
      if (/^[A-Za-z0-9-]{16,64}$/.test(uid)) { await st.put('ban:u:' + uid, { at: Date.now() }); n++; }
      if (/^[0-9a-f]{64}$/.test(ih)) { await st.put('ban:s:' + ih, { at: Date.now() }); n++; }
      if (!n) return json({ error: 'no_target' }, 400);
      const kick = new Set();
      const live = this.users.get(uid);
      if (live) kick.add(live);
      if (/^[0-9a-f]{64}$/.test(ih)) {
        for (const w of this.users.values()) {
          const a = w.deserializeAttachment();
          if (a && a.ih === ih) kick.add(w);
        }
      }
      for (const w of kick) {
        send(w, { t: 'error', code: 'banned' });
        await this.cleanupSocket(w);
        try { w.close(4001, 'banned'); } catch (e) {}
      }
      return json({ ok: true });
    }

    if (path === 'unban') {
      const id = String(body.id || '');
      if (!id.startsWith('ban:')) return json({ error: 'bad_id' }, 400);
      const rec = await st.get(id);
      const del = [id];
      if (rec && typeof rec === 'object' && rec.auto) {
        // auto ban এর জোড়া (Student ID + Device) দুটোই একসাথে উঠে যায়, সতর্কতার গোনাও শূন্য হয়
        if (rec.pair) del.push(rec.pair);
        const ih0 = id.startsWith('ban:s:') ? id.slice(6) : rec.ih;
        if (ih0) del.push('wn:' + ih0);
      } else if (id.startsWith('ban:s:')) {
        del.push('wn:' + id.slice(6));
      }
      await st.delete(del);
      return json({ ok: true });
    }

    if (path === 'delete') {
      const id = String(body.id || '');
      if (!(id.startsWith('rep:') || id.startsWith('fb:'))) return json({ error: 'bad_id' }, 400);
      await st.delete(id);
      return json({ ok: true });
    }

    // ===== নতুন Admin routes (dashboard / ID / user management) =====
    if (path === 'stats') return this.adminStats();
    if (path === 'ids/list') return this.adminIdList();
    if (path === 'users') return this.adminUsers();

    if (path === 'ids/add') {
      const raw = (Array.isArray(body.ids) ? body.ids : []).map(normId).filter(Boolean).slice(0, 2000);
      const invalid = [];
      const okIds = [];
      for (const s of new Set(raw)) { (verifyStudentIdFormat(s) ? okIds : invalid).push(s); }
      let added = 0, dup = 0;
      const now = Date.now();
      for (let i = 0; i < okIds.length; i += 50) {
        const part = okIds.slice(i, i + 50);
        const hs = await Promise.all(part.map(sha256));
        const keys = [];
        for (const h of hs) { keys.push('id:' + h, 'idm:' + h); }
        const have = await Promise.all(keys.map(k => st.get(k)));
        const obj = {};
        hs.forEach((h, j) => {
          const hasId = have[j * 2], meta = have[j * 2 + 1];
          if (hasId && meta) { dup++; return; }
          if (hasId && !meta) { obj['idm:' + h] = { sid: part[j], at: null }; dup++; return; }   // আগের hash-only ID: শুধু নম্বর জুড়ে দেওয়া
          obj['id:' + h] = 1;
          obj['idm:' + h] = { sid: part[j], at: now };
          added++;
        });
        if (Object.keys(obj).length) await st.put(obj);
      }
      if (added) this.hasIds = true;
      return json({ added, dup, invalid });
    }

    if (path === 'ids/edit') {
      const h = String(body.h || '');
      const sid = normId(body.sid);
      if (!/^[0-9a-f]{64}$/.test(h)) return json({ error: 'bad_id' }, 400);
      if (!verifyStudentIdFormat(sid)) return json({ error: 'bad_format' }, 400);
      if (!(await st.get('id:' + h))) return json({ error: 'not_found' }, 404);
      const nh = await sha256(sid);
      if (nh === h) {
        const m = (await st.get('idm:' + h)) || {};
        await st.put('idm:' + h, { sid, at: m.at || null });
        return json({ ok: true });
      }
      if (await st.get('id:' + nh)) return json({ error: 'exists' }, 409);
      const m = (await st.get('idm:' + h)) || {};
      const ban = await st.get('ban:s:' + h);
      const put = { ['id:' + nh]: 1, ['idm:' + nh]: { sid, at: m.at || null } };
      if (ban) put['ban:s:' + nh] = ban;
      await st.put(put);
      await st.delete(['id:' + h, 'idm:' + h, 'ban:s:' + h]);
      return json({ ok: true });
    }

    if (path === 'ids/del') {
      const h = String(body.h || '');
      if (!/^[0-9a-f]{64}$/.test(h)) return json({ error: 'bad_id' }, 400);
      await st.delete(['id:' + h, 'idm:' + h]);
      this.hasIds = null;     // শেষ ID মুছলে যাচাই বন্ধ হয়ে যায়: আবার হিসাব করা
      return json({ ok: true, idsActive: await this.idsActive() });
    }

    if (path === 'users/unban') {
      const ih = String(body.ih || '');
      const uid = String(body.uid || '');
      const del = [];
      if (/^[0-9a-f]{64}$/.test(ih)) del.push('ban:s:' + ih, 'wn:' + ih);
      if (/^[A-Za-z0-9-]{16,64}$/.test(uid)) del.push('ban:u:' + uid);
      if (!del.length) return json({ error: 'no_target' }, 400);
      await st.delete(del);
      return json({ ok: true });
    }

    if (path === 'ban/id') {
      // Student ID নম্বর দিয়ে সরাসরি ban
      const sid = normId(body.sid);
      if (!verifyStudentIdFormat(sid)) return json({ error: 'bad_format' }, 400);
      const ih = await sha256(sid);
      await st.put('ban:s:' + ih, { at: Date.now() });
      const m = await st.get('idm:' + ih);
      if (!m && (await st.get('id:' + ih))) await st.put('idm:' + ih, { sid, at: null });
      for (const w of [...this.users.values()]) {
        const a = w.deserializeAttachment();
        if (a && a.ih === ih) {
          send(w, { t: 'error', code: 'banned' });
          await this.cleanupSocket(w);
          try { w.close(4001, 'banned'); } catch (e) {}
        }
      }
      return json({ ok: true, ih });
    }

    return json({ error: 'not_found' }, 404);
  }

  // ---------- Admin: stats / lists ----------
  // user এর শেষ দেখা ও প্রথম দেখা রাখে (Manage Users + dashboard এর জন্য)। সর্বোচ্চ ৫ মিনিটে একবার লেখে।
  async trackUser(uid, sid, ih) {
    try {
      const st = this.ctx.storage;
      const now = Date.now();
      const day = dayKey(now);
      const key = 'usr:' + ih;
      if (!this.seen) this.seen = new Set();
      const cur = await st.get(key);
      if (!cur) {
        // একই ID দিয়ে একসাথে একাধিক hello এলে (refresh / double connect) শুধু একবার "নতুন" ধরা হবে
        if (this.seen.has(ih)) return;
        this.seen.add(ih);
        await st.put(key, { sid: normId(sid), uid, f: now, l: now, ld: day });
        this.pend.u++; this.pend.a++;
        await this.flushStats();
      } else {
        this.seen.add(ih);
        if (now - (cur.l || 0) > 5 * 60 * 1000 || cur.ld !== day || cur.uid !== uid) {
          const newDay = cur.ld !== day;
          if (newDay) this.pend.a++;
          await st.put(key, { ...cur, sid: normId(sid), uid, l: now, ld: day });
          if (newDay) await this.flushStats();
        }
      }
    } catch (e) {}
  }

  flushStats() {
    const p = this.pend;
    if (!(p.u || p.m || p.c || p.a)) return this.fq;
    this.pend = { u: 0, m: 0, c: 0, a: 0 };
    const day = 'stat:d:' + dayKey();
    this.fq = this.fq.then(async () => {
      try {
        const st = this.ctx.storage;
        const [d, all] = await Promise.all([st.get(day), st.get('stat:all')]);
        const add = (o) => {
          const x = o || {};
          return { u: (x.u || 0) + p.u, m: (x.m || 0) + p.m, c: (x.c || 0) + p.c, a: (x.a || 0) + p.a };
        };
        await st.put({ [day]: add(d), 'stat:all': add(all) });
      } catch (e) {
        for (const k of ['u', 'm', 'c', 'a']) this.pend[k] += p[k];
      }
    });
    return this.fq;
  }

  async adminStats() {
    await this.flushStats();
    const st = this.ctx.storage;
    const days = [];
    const keys = [];
    for (let i = 6; i >= 0; i--) { const d = dayKey(Date.now() - i * 86400000); days.push(d); keys.push('stat:d:' + d); }
    const got = await st.get(keys);
    // নতুন user = প্রতিটি ID এর প্রথম দেখা (usr: record) — counter নয়, তাই কখনো বেশি গোনা হবে না
    let firstDay, totalU;
    const ca = this.uAgg;
    if (ca && Date.now() - ca.at < 30000 && ca.day === days[6]) { firstDay = ca.firstDay; totalU = ca.totalU; }
    else {
      firstDay = {}; totalU = 0;
      const us = await st.list({ prefix: 'usr:', limit: 50000 });
      for (const v of us.values()) { totalU++; if (v && v.f) { const d = dayKey(v.f); firstDay[d] = (firstDay[d] || 0) + 1; } }
      this.uAgg = { at: Date.now(), day: days[6], firstDay, totalU };
    }
    const out = days.map(d => { const v = got.get('stat:d:' + d) || {}; return { d, u: firstDay[d] || 0, m: v.m || 0, c: v.c || 0, a: v.a || 0 }; });
    let inChat = 0, searching = 0;
    for (const w of this.users.values()) {
      const a = w.deserializeAttachment();
      if (!a) continue;
      if (a.st === 'chat') inChat++; else if (a.st === 'search') searching++;
    }
    return json({
      online: this.onlineCount(), inChat, searching,
      total: { ...((await st.get('stat:all')) || { m: 0, c: 0, a: 0 }), u: totalU },
      days: out
    });
  }

  async adminIdList() {
    const st = this.ctx.storage;
    const ids = await st.list({ prefix: 'id:' });
    const metas = await st.list({ prefix: 'idm:' });
    const bans = await st.list({ prefix: 'ban:s:' });
    const items = [];
    for (const k of ids.keys()) {
      const h = k.slice(3);
      const m = metas.get('idm:' + h) || {};
      const b = bans.get('ban:s:' + h);
      items.push({ h, sid: m.sid || null, at: m.at || null, blocked: !!b });
    }
    return json({ items, idsActive: items.length > 0 });
  }

  async adminUsers() {
    const st = this.ctx.storage;
    const us = await st.list({ prefix: 'usr:', limit: 5000 });
    const bs = await st.list({ prefix: 'ban:s:' });
    const bu = await st.list({ prefix: 'ban:u:' });
    const reps = await st.list({ prefix: 'rep:', limit: 500 });
    const rc = {};
    for (const v of reps.values()) { if (v && v.reportedIh) rc[v.reportedIh] = (rc[v.reportedIh] || 0) + 1; }
    const onl = new Set();
    for (const w of this.users.values()) { const a = w.deserializeAttachment(); if (a && a.ih) onl.add(a.ih); }
    const users = [...us].map(([k, v]) => {
      const ih = k.slice(4);
      return { ih, sid: v.sid || null, uid: v.uid || null, f: v.f || 0, l: v.l || 0, online: onl.has(ih), reports: rc[ih] || 0 };
    });
    return json({
      users,
      bannedS: [...bs.keys()].map(k => k.slice(6)),
      bannedU: [...bu.keys()].map(k => k.slice(6))
    });
  }
}

// ====================== CORS / origin ======================
// ALLOWED_ORIGINS (wrangler.jsonc এর vars) এ Pages site এর address থাকে, কমা দিয়ে একাধিক দেওয়া যায়
function allowedOrigins(env) {
  return String(env.ALLOWED_ORIGINS || '').split(',')
    .map(s => s.trim().replace(/\/$/, '')).filter(Boolean);
}
function originAllowed(request, env, url) {
  const o = request.headers.get('Origin');
  if (!o) return true;                       // browser ছাড়া client
  let oh = '';
  try { oh = new URL(o).host; } catch (e) { return false; }
  return oh === url.host || allowedOrigins(env).includes(o.replace(/\/$/, ''));
}
function corsHeaders(request, env) {
  const o = request.headers.get('Origin');
  if (o && allowedOrigins(env).includes(o.replace(/\/$/, ''))) {
    return {
      'Access-Control-Allow-Origin': o,
      'Vary': 'Origin',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Max-Age': '86400'
    };
  }
  return {};
}
function withCors(res, cors) {
  const h = new Headers(res.headers);
  for (const k in cors) h.set(k, cors[k]);
  return new Response(res.body, { status: res.status, headers: h });
}

// Turnstile proof: short-lived signed ticket issued only after Siteverify succeeds.
async function turnstileProofSig(secret, exp) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(String(exp))));
  return Array.from(sig, b => b.toString(16).padStart(2, '0')).join('');
}
async function validTurnstileProof(proof, secret) {
  if (!secret) return false;
  const [expText, sig] = String(proof || '').split('.');
  const exp = Number(expText);
  if (!Number.isSafeInteger(exp) || exp < Date.now() || exp > Date.now() + 30 * 60 * 1000 || !sig) return false;
  return safeEq(sig, await turnstileProofSig(secret, expText));
}

// ====================== Worker entry ======================
async function makeToken(env) {
  const exp = Date.now() + ADMIN_TOKEN_MS;
  return exp + '.' + await hmacHex(env.ADMIN_PASSWORD, String(exp));
}
async function checkToken(env, tok) {
  if (!env.ADMIN_PASSWORD) return false;
  const [exp, sig] = String(tok || '').split('.');
  if (!exp || !sig || !(Number(exp) > Date.now())) return false;
  return safeEq(sig, await hmacHex(env.ADMIN_PASSWORD, exp));
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const p = url.pathname;
    const hub = () => env.HUB.get(env.HUB.idFromName('main'));
    const cors = corsHeaders(request, env);

    // WebSocket
    if (p === '/ws') {
      if (!originAllowed(request, env, url)) return new Response('Forbidden', { status: 403 });
      const proofOk = await validTurnstileProof(url.searchParams.get('proof'), env.TURNSTILE_SECRET_KEY);
      // Load test: LOADTEST এ গোপন key বসানো থাকলে ("0" বা খালি = বন্ধ) এবং URL এর lt= মিললে Turnstile লাগে না
      const ltKey = String(env.LOADTEST || '');
      const ltOk = !!ltKey && ltKey !== '0' && url.searchParams.get('lt') === ltKey;
      // চলমান chat এ ফিরতে (resume=1) নতুন proof লাগে না; hub শুধু বৈধ chat এ ফেরার অনুমতি দেয়
      if (!proofOk && !ltOk && url.searchParams.get('resume') !== '1') {
        return new Response('Bot verification required', { status: 403 });
      }
      const u2 = new URL(request.url);
      u2.searchParams.delete('lt'); u2.searchParams.delete('ltok');
      u2.searchParams.set('np', (proofOk || ltOk) ? '0' : '1');
      if (ltOk) u2.searchParams.set('ltok', '1');
      return hub().fetch(new Request(u2.toString(), request));
    }

    if (p.startsWith('/api/')) {
      // preflight
      if (request.method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: cors });
      }
      if (!originAllowed(request, env, url)) return json({ error: 'forbidden_origin' }, 403);
      return withCors(await handleApi(request, env, url, hub), cors);
    }

    // Static files (শুধু একই Worker এ assets দিলে)
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response('Two Strangers API', { status: 404 });
  }
};

async function handleApi(request, env, url, hub) {
  const p = url.pathname;

  // Cloudflare Turnstile server-side verification for Start chatting.
  if (p === '/api/turnstile/verify' && request.method === 'POST') {
    if (!env.TURNSTILE_SECRET_KEY) return json({ error: 'TURNSTILE_SECRET_KEY secret সেট করা নেই' }, 500);
    const body = await request.json().catch(() => ({}));
    const token = String(body.token || '');
    if (!token || token.length > 2048) return json({ error: 'missing_turnstile_token' }, 400);
    const form = new URLSearchParams();
    form.set('secret', env.TURNSTILE_SECRET_KEY);
    form.set('response', token);
    const ip = request.headers.get('CF-Connecting-IP');
    if (ip) form.set('remoteip', ip);
    let result;
    try {
      const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: form });
      result = await response.json();
    } catch (e) { return json({ error: 'turnstile_unavailable' }, 502); }
    if (!result.success || (result.hostname && result.hostname !== url.hostname && result.hostname !== 'rcstrangers.pages.dev')) {
      return json({ error: 'turnstile_failed' }, 403);
    }
    const exp = Date.now() + 30 * 60 * 1000;
    return json({ proof: exp + '.' + await turnstileProofSig(env.TURNSTILE_SECRET_KEY, exp) });
  }


  // Feedback
  if (p === '/api/feedback' && request.method === 'POST') {
    return hub().fetch(new Request('https://hub/feedback', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: await request.text()
    }));
  }

  // Admin login
  if (p === '/api/admin/login' && request.method === 'POST') {
    if (!env.ADMIN_PASSWORD) return json({ error: 'ADMIN_PASSWORD secret সেট করা নেই' }, 500);
    const b = await request.json().catch(() => ({}));
    const ok = safeEq(await sha256(String(b.password || '')), await sha256(env.ADMIN_PASSWORD));
    if (!ok) {
      await new Promise(r => setTimeout(r, 800));
      return json({ error: 'wrong_password' }, 401);
    }
    return json({ token: await makeToken(env) });
  }

  // Admin API
  if (p.startsWith('/api/admin/')) {
    const auth = request.headers.get('Authorization') || '';
    const tok = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (!(await checkToken(env, tok))) return json({ error: 'unauthorized' }, 401);
    const rest = p.slice('/api/admin/'.length);
    return hub().fetch(new Request('https://hub/admin/' + rest, {
      method: request.method,
      headers: { 'Content-Type': 'application/json' },
      body: request.method === 'GET' ? undefined : await request.text()
    }));
  }

  return json({ error: 'not_found' }, 404);
}