// dnw - پنل ساده + پروکسی VLESS (WebSocket + TLS روی 443) در یک Worker
// ذخیره‌سازی: Durable Object (SQLite) - خودکار ساخته می‌شود، نیازی به KV نیست.
//
// Variables (همه اختیاری، در wrangler.toml):
//   ADMIN_USER / ADMIN_PASS : ورود پنل (پیش‌فرض admin / admin)
//   PROXYIP                 : آی‌پی سرور برای سایت‌های پشت خود کلودفلر
//   CLEAN_IPS               : چند آی‌پی تمیز با کاما؛ هر کانفیگ ساب یکی از آن‌ها را می‌گیرد
//
// پنل:  https://دامنه/panel      ساب:  https://دامنه/sub/<token>

import { connect } from 'cloudflare:sockets';
import { DurableObject } from 'cloudflare:workers';

const enc = new TextEncoder();
const dec = new TextDecoder();
const GB = 1073741824;

/* ---------------- دیتابیس ---------------- */

export class Store extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS users(
      id TEXT PRIMARY KEY, name TEXT, token TEXT UNIQUE,
      exp INTEGER DEFAULT 0, lim INTEGER DEFAULT 0, used INTEGER DEFAULT 0,
      enabled INTEGER DEFAULT 1, created INTEGER)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS configs(uuid TEXT PRIMARY KEY, uid TEXT, idx INTEGER)`);
  }
  rows(q, ...a) {
    return this.sql.exec(q, ...a).toArray();
  }
  listUsers() {
    const us = this.rows('SELECT * FROM users ORDER BY created DESC');
    const cs = this.rows('SELECT * FROM configs ORDER BY idx');
    return us.map((u) => ({ ...u, configs: cs.filter((c) => c.uid === u.id).map((c) => c.uuid) }));
  }
  getByToken(token) {
    const u = this.rows('SELECT * FROM users WHERE token=?', token)[0];
    if (!u) return null;
    u.configs = this.rows('SELECT uuid FROM configs WHERE uid=? ORDER BY idx', u.id).map((c) => c.uuid);
    return u;
  }
  addUsers(name, days, gb, configs, count) {
    for (let i = 0; i < count; i++) {
      const id = crypto.randomUUID();
      const nm = count > 1 ? `${name}-${i + 1}` : name;
      this.sql.exec(
        'INSERT INTO users(id,name,token,exp,lim,used,enabled,created) VALUES(?,?,?,?,?,0,1,?)',
        id, nm, crypto.randomUUID().replace(/-/g, ''),
        days ? Date.now() + days * 864e5 : 0,
        Math.round(gb * GB),
        Date.now() + i
      );
      for (let j = 0; j < configs; j++)
        this.sql.exec('INSERT INTO configs(uuid,uid,idx) VALUES(?,?,?)', crypto.randomUUID(), id, j);
    }
  }
  delUser(id) {
    this.sql.exec('DELETE FROM configs WHERE uid=?', id);
    this.sql.exec('DELETE FROM users WHERE id=?', id);
  }
  toggle(id) {
    this.sql.exec('UPDATE users SET enabled=1-enabled WHERE id=?', id);
  }
  resetUsage(id) {
    this.sql.exec('UPDATE users SET used=0 WHERE id=?', id);
  }
  allowed() {
    return this.rows(
      `SELECT c.uuid AS uuid, u.id AS uid FROM configs c JOIN users u ON u.id=c.uid
       WHERE u.enabled=1 AND (u.exp=0 OR u.exp>?) AND (u.lim=0 OR u.used<u.lim)`,
      Date.now()
    );
  }
  addUsage(map) {
    for (const [id, b] of Object.entries(map)) this.sql.exec('UPDATE users SET used=used+? WHERE id=?', b, id);
  }
}

/* حالت داشبورد: ذخیره‌سازی با KV (Binding با اسم DNW) */
let kvPend = {}, kvLast = 0;
class KVDB {
  constructor(kv) { this.kv = kv; }
  async load() { return (await this.kv.get('db', 'json')) || { users: [] }; }
  save(d) { return this.kv.put('db', JSON.stringify(d)); }
  async listUsers() { return (await this.load()).users; }
  async getByToken(t) { return (await this.load()).users.find((u) => u.token === t) || null; }
  async addUsers(name, days, gb, configs, count) {
    const d = await this.load();
    for (let i = 0; i < count; i++)
      d.users.unshift({
        id: crypto.randomUUID(),
        name: count > 1 ? `${name}-${i + 1}` : name,
        token: crypto.randomUUID().replace(/-/g, ''),
        exp: days ? Date.now() + days * 864e5 : 0,
        lim: Math.round(gb * GB), used: 0, enabled: 1, created: Date.now(),
        configs: Array.from({ length: configs }, () => crypto.randomUUID()),
      });
    await this.save(d);
  }
  async edit(id, fn) {
    const d = await this.load();
    d.users = d.users.filter((u) => (u.id === id ? fn(u) !== false : true));
    await this.save(d);
  }
  delUser(id) { return this.edit(id, () => false); }
  toggle(id) { return this.edit(id, (u) => { u.enabled = 1 - u.enabled; }); }
  resetUsage(id) { return this.edit(id, (u) => { u.used = 0; }); }
  async allowed() {
    const now = Date.now(), out = [];
    for (const u of (await this.load()).users)
      if (u.enabled && (!u.exp || u.exp > now) && (!u.lim || u.used < u.lim))
        for (const c of u.configs) out.push({ uuid: c, uid: u.id });
    return out;
  }
  async addUsage(map) {
    for (const [k, v] of Object.entries(map)) kvPend[k] = (kvPend[k] || 0) + v;
    if (Date.now() - kvLast < 120000) return;
    kvLast = Date.now();
    const d = await this.load();
    for (const u of d.users) if (kvPend[u.id]) u.used += kvPend[u.id];
    kvPend = {};
    await this.save(d);
  }
}

const store = (env) => (env.STORE ? env.STORE.get(env.STORE.idFromName('main')) : new KVDB(env.DNW));

let allow = { t: 0, m: new Map() };
async function allowed(env) {
  if (Date.now() - allow.t > 20000) {
    const rows = await store(env).allowed();
    allow = { t: Date.now(), m: new Map(rows.map((r) => [r.uuid, r.uid])) };
  }
  return allow.m;
}

let pending = {};
const addBytes = (uid, n) => { pending[uid] = (pending[uid] || 0) + n; };
async function flush(env) {
  const p = pending;
  if (!Object.keys(p).length) return;
  pending = {};
  try {
    await store(env).addUsage(p);
  } catch {
    for (const k in p) pending[k] = (pending[k] || 0) + p[k];
  }
}

/* ---------------- ابزارها ---------------- */

const page = (body, status = 200, headers = {}) =>
  new Response(body, { status, headers: { 'content-type': 'text/html;charset=utf-8', ...headers } });

const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function sha(s) {
  const d = await crypto.subtle.digest('SHA-256', enc.encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const b64u = (s) => btoa(String.fromCharCode(...enc.encode(s)));
const credToken = (env) => sha(`${env.ADMIN_USER || 'admin'}:${env.ADMIN_PASS || 'admin'}`);

async function authed(req, env) {
  const m = (req.headers.get('cookie') || '').match(/dnw=([a-f0-9]+)/);
  return !!m && m[1] === (await credToken(env));
}

const fmt = (b) => '\u2066' + (b >= GB ? (b / GB).toFixed(2) + ' GB' : (b / 1048576).toFixed(1) + ' MB') + '\u2069';

function statusOf(u) {
  if (!u.enabled) return 'غیرفعال';
  if (u.exp && u.exp <= Date.now()) return 'منقضی شده';
  if (u.lim && u.used >= u.lim) return 'حجم تمام شده';
  return 'فعال';
}

function buildLinks(env, host, u) {
  const ips = (env.CLEAN_IPS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const q = new URLSearchParams({
    encryption: 'none', security: 'tls', sni: host, fp: 'chrome', type: 'ws', host, path: '/ws',
  });
  return u.configs.map((id, i) => {
    const addr = ips.length ? ips[i % ips.length] : host;
    const name = u.configs.length > 1 ? `${u.name}-${i + 1}` : u.name;
    return `vless://${id}@${addr}:443?${q}#${encodeURIComponent(name)}`;
  });
}

/* ---------------- پروکسی VLESS ---------------- */

const concat = (a, b) => {
  const r = new Uint8Array(a.length + b.length);
  r.set(a, 0);
  r.set(b, a.length);
  return r;
};

function uuidOf(b) {
  const h = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function handleWS(env, ctx) {
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();

  let writer = null, udp = false, ready = false, resHeader = null, retried = false;
  let userId = null, userUuid = null, timer = null;
  let chain = Promise.resolve();

  const close = () => {
    clearInterval(timer);
    try { server.close(); } catch {}
    ctx.waitUntil(flush(env));
  };

  const send = (data) => {
    if (userId) addBytes(userId, data.length);
    server.send(ready ? data : (ready = true, concat(resHeader, data)));
  };

  const udpChunk = async (buf) => {
    let o = 0;
    while (o + 2 <= buf.length) {
      const len = (buf[o] << 8) | buf[o + 1];
      const q = buf.subarray(o + 2, o + 2 + len);
      o += 2 + len;
      if (!q.length) continue;
      const r = await fetch('https://1.1.1.1/dns-query', {
        method: 'POST', headers: { 'content-type': 'application/dns-message' }, body: q,
      });
      const a = new Uint8Array(await r.arrayBuffer());
      send(concat(new Uint8Array([a.length >> 8, a.length & 255]), a));
    }
  };

  const tcp = async (host, port, payload) => {
    let gotData = false;
    const open = async (h) => {
      let fin = false;
      const end = () => {
        if (fin) return;
        fin = true;
        if (!gotData && !retried && env.PROXYIP && h !== env.PROXYIP) {
          retried = true;
          open(env.PROXYIP).catch(close);
        } else close();
      };
      try {
        const s = connect({ hostname: h, port });
        const w = s.writable.getWriter();
        if (payload.length) await w.write(payload);
        writer = w;
        s.readable
          .pipeTo(new WritableStream({ write(c) { gotData = true; send(c); }, close: end, abort: end }))
          .catch(end);
      } catch {
        end();
      }
    };
    await open(host);
  };

  const onMsg = async (data) => {
    if (typeof data === 'string') return;
    const chunk = new Uint8Array(data);
    if (userId) addBytes(userId, chunk.length);
    if (udp) return udpChunk(chunk);
    if (writer) return writer.write(chunk);

    if (chunk.length < 24) return close();
    const ver = chunk[0];
    userUuid = uuidOf(chunk.subarray(1, 17));
    userId = (await allowed(env)).get(userUuid);
    if (!userId) return close();
    addBytes(userId, chunk.length);

    timer = setInterval(async () => {
      await flush(env);
      if (!(await allowed(env)).has(userUuid)) close();
    }, 30000);

    let p = 18 + chunk[17];
    const cmd = chunk[p++];
    const port = (chunk[p] << 8) | chunk[p + 1];
    p += 2;
    const t = chunk[p++];
    let host;
    if (t === 1) {
      host = chunk.subarray(p, p + 4).join('.');
      p += 4;
    } else if (t === 2) {
      const l = chunk[p++];
      host = dec.decode(chunk.subarray(p, p + l));
      p += l;
    } else if (t === 3) {
      const v = new DataView(chunk.buffer, chunk.byteOffset + p, 16);
      const parts = [];
      for (let i = 0; i < 8; i++) parts.push(v.getUint16(i * 2).toString(16));
      host = parts.join(':');
      p += 16;
    } else return close();

    resHeader = new Uint8Array([ver, 0]);
    const payload = chunk.subarray(p);

    if (cmd === 2) {
      if (port !== 53) return close();
      udp = true;
      return udpChunk(payload);
    }
    if (cmd !== 1) return close();
    await tcp(host, port, payload);
  };

  server.addEventListener('message', (e) => {
    chain = chain.then(() => onMsg(e.data)).catch(close);
  });
  server.addEventListener('close', () => { clearInterval(timer); try { writer && writer.close(); } catch {} ctx.waitUntil(flush(env)); });
  server.addEventListener('error', () => { clearInterval(timer); try { writer && writer.close(); } catch {} ctx.waitUntil(flush(env)); });

  return new Response(null, { status: 101, webSocket: client });
}

/* ---------------- ظاهر ---------------- */

const FONT = `<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;600;800&display=swap" rel="stylesheet">`;

const baseCss = `
*{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#0a0e1f;--card:rgba(255,255,255,.045);--line:rgba(255,255,255,.09);--tx:#e8ecf8;--mut:#93a0c0;--a:#6366f1;--b:#06b6d4}
html{-webkit-text-size-adjust:100%}
body{font-family:Vazirmatn,Tahoma,'Segoe UI',sans-serif;color:var(--tx);min-height:100vh;line-height:1.6;padding:18px 14px 48px;
background:radial-gradient(900px 500px at 85% -10%,rgba(99,102,241,.28),transparent 60%),radial-gradient(700px 500px at -10% 110%,rgba(6,182,212,.22),transparent 60%),var(--bg)}
.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:18px;backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px)}
button,.btn{font-family:inherit;font-size:14px;border:0;border-radius:12px;padding:10px 16px;cursor:pointer;color:#fff;background:linear-gradient(135deg,var(--a),var(--b));text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:6px;transition:transform .15s,opacity .15s}
button:active,.btn:active{transform:scale(.97)}
.ghost{background:rgba(255,255,255,.07);border:1px solid var(--line);color:var(--tx)}
.danger{background:rgba(239,68,68,.16);border:1px solid rgba(239,68,68,.4);color:#fca5a5}
input{font-family:inherit;font-size:14px;width:100%;padding:11px 13px;border-radius:12px;border:1px solid var(--line);background:rgba(0,0,0,.28);color:var(--tx);outline:0}
input:focus{border-color:var(--a)}
label{display:block;font-size:12px;color:var(--mut);margin-bottom:5px}
.badge{display:inline-flex;align-items:center;gap:5px;font-size:12px;padding:3px 11px;border-radius:99px;font-weight:600;white-space:nowrap}
.b-ok{background:rgba(34,197,94,.15);color:#4ade80}.b-bad{background:rgba(239,68,68,.15);color:#f87171}.b-off{background:rgba(147,160,192,.15);color:#93a0c0}
.bar{height:8px;border-radius:99px;background:rgba(255,255,255,.08);overflow:hidden}
.bar i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,var(--a),var(--b))}
.mut{color:var(--mut);font-size:12px}
#toast{position:fixed;bottom:24px;left:50%;transform:translateX(-50%) translateY(80px);background:#111936;border:1px solid var(--line);padding:10px 20px;border-radius:12px;font-size:14px;transition:.25s;opacity:0;z-index:99}
#toast.s{transform:translateX(-50%);opacity:1}
`;

const toastJs = `<div id="toast"></div><script>function toast(t){var e=document.getElementById('toast');e.textContent=t;e.className='s';clearTimeout(window._t);window._t=setTimeout(function(){e.className=''},1600)}function cp(t){var ok=function(){toast('کپی شد ✓')};var fb=function(){var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();try{document.execCommand('copy')}catch(e){}a.remove();ok()};if(navigator.clipboard){navigator.clipboard.writeText(t).then(ok).catch(fb)}else fb()}</script>`;

const dayText = (u) => {
  if (!u.exp) return 'نامحدود';
  const d = Math.ceil((u.exp - Date.now()) / 864e5);
  return d <= 0 ? 'تمام شده' : d + ' روز';
};
const fa = (ts) => (ts ? new Date(ts).toLocaleDateString('fa-IR') : '—');
const stClass = (st) => (st === 'فعال' ? 'b-ok' : st === 'غیرفعال' ? 'b-off' : 'b-bad');

function appLinks(sub, name) {
  const e = encodeURIComponent;
  const n = e(name);
  return {
    android: [
      { n: 'v2rayNG', u: `v2rayng://install-sub?url=${e(sub)}&name=${n}`, s: 'https://play.google.com/store/apps/details?id=com.v2ray.ang' },
      { n: 'Hiddify', u: `hiddify://import/${sub}#${n}`, s: 'https://play.google.com/store/apps/details?id=app.hiddify.com' },
      { n: 'sing-box', u: `sing-box://import-remote-profile?url=${e(sub)}#${n}`, s: 'https://play.google.com/store/apps/details?id=io.nekohasekai.sfa' },
    ],
    ios: [
      { n: 'Streisand', u: `streisand://import/${sub}`, s: 'https://apps.apple.com/app/streisand/id6450534064' },
      { n: 'V2Box', u: `v2box://install-sub?url=${e(sub)}&name=${n}`, s: 'https://apps.apple.com/app/v2box-v2ray-client/id6446814690' },
      { n: 'Shadowrocket', u: `shadowrocket://add/sub://${btoa(sub)}?remark=${n}`, s: 'https://apps.apple.com/app/shadowrocket/id932747118' },
      { n: 'Hiddify', u: `hiddify://import/${sub}#${n}`, s: 'https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532' },
    ],
  };
}

/* ---------------- صفحه‌ی ساب (برای کاربر) ---------------- */

function subPage(u, links, subUrl) {
  const raw = subUrl + '?raw=1';
  const unl = !u.lim;
  const left = unl ? 0 : Math.max(0, u.lim - u.used);
  const remPct = unl ? 100 : Math.max(0, Math.min(100, Math.round((left / u.lim) * 100)));
  const col = remPct > 30 ? '#22c55e' : remPct > 10 ? '#f59e0b' : '#ef4444';
  const C = 2 * Math.PI * 54;
  const dash = ((C * remPct) / 100).toFixed(1);
  const start = u.created || (u.exp ? u.exp - 30 * 864e5 : 0);
  const tPct = u.exp ? Math.max(0, Math.min(100, Math.round(((u.exp - Date.now()) / Math.max(1, u.exp - start)) * 100))) : 100;
  const daysLeft = u.exp ? Math.ceil((u.exp - Date.now()) / 864e5) : null;
  const st = statusOf(u);
  const apps = appLinks(raw, u.name);

  let alert = '';
  if (st !== 'فعال') alert = `<div class="alert al-bad">اشتراک شما «${st}» است. برای تمدید یا افزایش حجم با پشتیبانی تماس بگیرید.</div>`;
  else if ((!unl && remPct <= 10) || (daysLeft !== null && daysLeft <= 3))
    alert = `<div class="alert al-warn">اشتراک شما رو به پایان است؛ بهتر است زودتر تمدید کنید.</div>`;

  const appRows = (list) =>
    list
      .map(
        (a) => `<div class="app"><span>${a.n}</span><div class="r"><a class="i" href="${esc(a.s)}" target="_blank" rel="noopener">نصب برنامه</a><a class="btn" href="${esc(a.u)}">افزودن</a></div></div>`
      )
      .join('');

  const cfgRows = links
    .map((l, i) => {
      const nm = u.configs.length > 1 ? `${u.name}-${i + 1}` : u.name;
      return `<div class="app"><span>${esc(nm)}</span><button class="ghost" data-c="${esc(l)}" onclick="cp(this.dataset.c)">کپی</button></div>`;
    })
    .join('');

  return `<!doctype html><html dir="rtl" lang="fa"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#0a0e1f"><title>${esc(u.name)}</title>${FONT}
<style>${baseCss}
.w{max-width:460px;margin:0 auto}
.hero{text-align:center}
.top{display:flex;align-items:center;gap:12px;text-align:right}
.av{width:48px;height:48px;border-radius:15px;background:linear-gradient(135deg,var(--a),var(--b));display:grid;place-items:center;font-size:21px;font-weight:800}
h1{font-size:19px;margin-bottom:2px}
.ring{position:relative;width:190px;height:190px;margin:18px auto 8px}
.ring svg{width:100%;height:100%}
.rc{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.rc b{font-size:27px;font-weight:800}.rc small{color:var(--mut);font-size:12px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:10px;text-align:right}
.cell{background:rgba(0,0,0,.25);border:1px solid var(--line);border-radius:14px;padding:12px}
.cell small{color:var(--mut);font-size:12px;display:block}.cell b{font-size:16px}
.sec{margin-top:14px}.sec h2{font-size:15px;margin-bottom:10px}
.tabs{display:flex;gap:8px;margin-bottom:8px}.tabs button{flex:1}
.app{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:11px 0;border-bottom:1px solid var(--line)}
.app:last-child{border:0}.app span{font-weight:600}
.app .r{display:flex;gap:12px;align-items:center}.app a.i{font-size:12px;color:var(--mut);text-decoration:none}
.alert{border-radius:14px;padding:11px 14px;margin-top:14px;font-size:14px}
.al-bad{background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.35);color:#fca5a5}
.al-warn{background:rgba(245,158,11,.12);border:1px solid rgba(245,158,11,.35);color:#fcd34d}
.row2{display:flex;gap:8px;margin-top:12px}.row2>*{flex:1}
#qm{position:fixed;inset:0;background:rgba(0,0,0,.72);display:none;align-items:center;justify-content:center;z-index:50}
#qm .q{background:#fff;padding:18px;border-radius:18px;text-align:center;color:#111;min-width:250px}
#qb{display:flex;justify-content:center;min-height:220px;align-items:center}
</style>
<div class="w">
<div class="card hero">
<div class="top"><div class="av">${esc([...u.name][0] || '?')}</div><div><h1>${esc(u.name)}</h1><span class="badge ${stClass(st)}">● ${st}</span></div></div>
<div class="ring"><svg viewBox="0 0 130 130"><circle cx="65" cy="65" r="54" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="11"/><circle cx="65" cy="65" r="54" fill="none" stroke="${col}" stroke-width="11" stroke-linecap="round" stroke-dasharray="${dash} ${C.toFixed(1)}" transform="rotate(-90 65 65)"/></svg>
<div class="rc"><b>${unl ? '∞' : fmt(left)}</b><small>حجم باقی‌مانده</small></div></div>
<div class="grid">
<div class="cell"><small>حجم کل</small><b>${unl ? 'نامحدود' : fmt(u.lim)}</b></div>
<div class="cell"><small>مصرف‌شده</small><b>${fmt(u.used)}</b></div>
<div class="cell"><small>زمان باقی‌مانده</small><b>${dayText(u)}</b><div class="bar" style="margin-top:8px"><i style="width:${tPct}%"></i></div></div>
<div class="cell"><small>تاریخ انقضا</small><b>${u.exp ? fa(u.exp) : 'نامحدود'}</b></div>
</div>${alert}</div>

<div class="card sec"><h2>افزودن خودکار به برنامه</h2>
<div class="tabs"><button id="t-android" onclick="tab('android')">اندروید</button><button id="t-ios" class="ghost" onclick="tab('ios')">آیفون / آیپد</button></div>
<div id="p-android">${appRows(apps.android)}</div>
<div id="p-ios" style="display:none">${appRows(apps.ios)}</div>
<p class="mut" style="margin-top:10px">اگر برنامه باز نشد، اول آن را نصب کنید و دوباره «افزودن» را بزنید؛ یا لینک اشتراک را کپی و داخل برنامه وارد کنید.</p>
<div class="row2"><button class="ghost" onclick="cp(SUB)">کپی لینک اشتراک</button><button class="ghost" onclick="qr()">QR کد</button></div></div>

<div class="card sec"><h2>کانفیگ‌ها (${links.length})</h2>${cfgRows}</div>
</div>
<div id="qm" onclick="this.style.display='none'"><div class="q" onclick="event.stopPropagation()"><div id="qb"></div><p style="margin-top:10px;font-size:13px">با برنامه اسکن کنید</p></div></div>
${toastJs}
<script>
var SUB=${JSON.stringify(subUrl)};
function tab(k){['android','ios'].forEach(function(x){document.getElementById('p-'+x).style.display=x===k?'':'none';document.getElementById('t-'+x).className=x===k?'':'ghost'})}
var ua=navigator.userAgent;var ios=/iphone|ipad|ipod/i.test(ua)||(/macintosh/i.test(ua)&&navigator.maxTouchPoints>1);tab(ios?'ios':'android');
function qr(){var m=document.getElementById('qm');m.style.display='flex';var b=document.getElementById('qb');if(b.dataset.d)return;function go(){new QRCode(b,{text:SUB,width:220,height:220});b.dataset.d=1}if(window.QRCode)go();else{var s=document.createElement('script');s.src='https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js';s.onload=go;s.onerror=function(){b.textContent='بارگذاری QR ناموفق بود'};document.head.appendChild(s)}}
</script></html>`;
}

/* ---------------- پنل مدیریت ---------------- */

function panel(users, origin) {
  const active = users.filter((u) => statusOf(u) === 'فعال').length;
  const total = users.reduce((s, u) => s + u.used, 0);
  const cards = users
    .map((u) => {
      const st = statusOf(u);
      const unl = !u.lim;
      const pct = unl ? 100 : Math.min(100, Math.round((u.used / u.lim) * 100));
      const sub = `${origin}/sub/${u.token}`;
      const f = (a, cls, label, extra = '') =>
        `<form method="post" action="/panel/${a}" ${extra}><input type="hidden" name="id" value="${u.id}"><button class="${cls}">${label}</button></form>`;
      return `<div class="u card" data-n="${esc(u.name.toLowerCase())}" data-s="${st === 'فعال' ? 'on' : 'off'}">
<div class="uh"><div><b>${esc(u.name)}</b><div class="mut">${u.configs.length} کانفیگ · انقضا: ${u.exp ? fa(u.exp) : 'نامحدود'}</div></div><span class="badge ${stClass(st)}">${st}</span></div>
<div class="ub"><div class="rw"><span>${fmt(u.used)} / ${unl ? 'نامحدود' : fmt(u.lim)}</span><span class="mut">${dayText(u)}</span></div><div class="bar"><i style="width:${pct}%;${unl ? 'opacity:.3' : ''}"></i></div></div>
<div class="acts"><button class="ghost" data-c="${sub}" onclick="cp(this.dataset.c)">کپی ساب</button><a class="btn ghost" href="${sub}" target="_blank">صفحه</a>${f('toggle', 'ghost', u.enabled ? 'غیرفعال' : 'فعال')}${f('reset', 'ghost', 'ریست حجم')}${f('del', 'danger', 'حذف', `onsubmit="return confirm('حذف شود؟')"`)}</div></div>`;
    })
    .join('');
  return `<!doctype html><html dir="rtl" lang="fa"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#0a0e1f"><title>پنل مدیریت</title>${FONT}
<style>${baseCss}
.w{max-width:1040px;margin:0 auto}
.hd{display:flex;align-items:center;justify-content:space-between;margin-bottom:16px}
.lgo{display:flex;align-items:center;gap:10px;font-weight:800;font-size:18px}
.lgo i{width:38px;height:38px;border-radius:12px;background:linear-gradient(135deg,var(--a),var(--b));display:grid;place-items:center;font-style:normal}
.st{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:14px}
.st .card{padding:14px}.st small{color:var(--mut);font-size:12px;display:block}.st b{font-size:22px;font-weight:800}
.nf{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;align-items:end}
h2{font-size:16px;margin-bottom:12px}
.bx{margin-bottom:14px}
.tb{display:flex;gap:10px;flex-wrap:wrap;margin:18px 0 12px}.tb input{flex:1;min-width:180px}
.ch{display:flex;gap:8px}.ch button{padding:9px 14px}.ch .on{background:linear-gradient(135deg,var(--a),var(--b));border:0;color:#fff}
.list{display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:14px}
.u{padding:16px}
.uh{display:flex;justify-content:space-between;align-items:flex-start;gap:8px;margin-bottom:12px}.uh b{font-size:16px}
.rw{display:flex;justify-content:space-between;font-size:13px;margin-bottom:6px}
.acts{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}.acts form{display:inline}.acts button,.acts .btn{padding:8px 12px;font-size:13px}
.empty{text-align:center;color:var(--mut);padding:40px 0}
</style>
<div class="w">
<div class="hd"><div class="lgo"><i>⚡</i>پنل مدیریت</div><a class="btn ghost" href="/panel/logout">خروج</a></div>
<div class="st">
<div class="card"><small>کاربران</small><b>${users.length}</b></div>
<div class="card"><small>فعال</small><b>${active}</b></div>
<div class="card"><small>غیرفعال / منقضی</small><b>${users.length - active}</b></div>
<div class="card"><small>مصرف کل</small><b>${fmt(total)}</b></div>
</div>
<div class="card bx"><h2>ساخت کاربر جدید</h2>
<form method="post" action="/panel/add" class="nf">
<div><label>نام</label><input name="name" required></div>
<div><label>حجم به گیگ (۰ = نامحدود)</label><input name="gb" type="number" min="0" step="0.1" value="10"></div>
<div><label>زمان (روز، ۰ = نامحدود)</label><input name="days" type="number" min="0" value="30"></div>
<div><label>کانفیگ در ساب</label><input name="configs" type="number" min="1" max="10" value="1"></div>
<div><label>تعداد کاربر</label><input name="count" type="number" min="1" max="100" value="1"></div>
<button>ساخت</button></form></div>
<div class="tb"><input id="q" placeholder="جستجوی کاربر..." oninput="q=this.value.toLowerCase();ap()"><div class="ch"><button class="on" onclick="fl('all',this)">همه</button><button class="ghost" onclick="fl('on',this)">فعال</button><button class="ghost" onclick="fl('off',this)">غیرفعال</button></div></div>
<div class="list">${cards || '<div class="empty">هنوز کاربری ساخته نشده</div>'}</div>
</div>
${toastJs}
<script>var q='',f='all';function ap(){document.querySelectorAll('.u').forEach(function(e){var ok=(!q||e.dataset.n.indexOf(q)>-1)&&(f==='all'||e.dataset.s===f);e.style.display=ok?'':'none'})}function fl(k,b){f=k;document.querySelectorAll('.ch button').forEach(function(x){x.className='ghost'});b.className='on';ap()}</script></html>`;
}

const loginPage = (err = '') =>
  `<!doctype html><html dir="rtl" lang="fa"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#0a0e1f"><title>ورود</title>${FONT}
<style>${baseCss}
.lw{max-width:380px;margin:12vh auto 0}
.lg{width:62px;height:62px;border-radius:19px;background:linear-gradient(135deg,var(--a),var(--b));display:grid;place-items:center;font-size:28px;margin:0 auto 14px}
h1{text-align:center;font-size:20px;margin-bottom:18px}
.er{background:rgba(239,68,68,.14);border:1px solid rgba(239,68,68,.35);color:#fca5a5;padding:9px 12px;border-radius:12px;margin-bottom:14px;font-size:13px;text-align:center}
</style>
<div class="lw card"><div class="lg">⚡</div><h1>ورود به پنل</h1>${err}
<form method="post" action="/panel/login"><label>نام کاربری</label><input name="u" required autocomplete="username"><div style="height:12px"></div><label>رمز عبور</label><input type="password" name="p" required autocomplete="current-password"><div style="height:18px"></div><button style="width:100%">ورود</button></form></div></html>`;

/* ---------------- مسیریابی ---------------- */

async function main(req, env, ctx) {
    const url = new URL(req.url);
    const path = url.pathname;

    if (path === '/ws' && req.headers.get('Upgrade') === 'websocket') return handleWS(env, ctx);

    if (path.startsWith('/sub/')) {
      const u = await store(env).getByToken(path.slice(5));
      if (!u) return new Response('Not found', { status: 404 });
      const links = buildLinks(env, url.hostname, u);
      const ua = req.headers.get('user-agent') || '';
      const isApp = /v2ray|hiddify|streisand|shadowrocket|v2box|sing-box|nekobox|clash|happ|foxray|quantumult|surge|loon|stash|karing|okhttp|cfnetwork/i.test(ua);
      const html = (req.headers.get('accept') || '').includes('text/html') && /mozilla/i.test(ua) && !isApp && !url.searchParams.has('raw');
      if (html) return page(subPage(u, links, url.origin + path));
      let info = `upload=0; download=${u.used}`;
      if (u.lim) info += `; total=${u.lim}`;
      if (u.exp) info += `; expire=${Math.floor(u.exp / 1000)}`;
      return new Response(btoa(links.join('\n')), {
        headers: {
          'content-type': 'text/plain;charset=utf-8',
          'subscription-userinfo': info,
          'profile-title': 'base64:' + b64u(u.name),
          'profile-update-interval': '6',
        },
      });
    }

    if (!path.startsWith('/panel')) return page('<!doctype html><title>Welcome</title><h1>It works!</h1>');

    if (path === '/panel/login' && req.method === 'POST') {
      const f = await req.formData();
      if (f.get('u') === (env.ADMIN_USER || 'admin') && f.get('p') === (env.ADMIN_PASS || 'admin')) {
        return new Response(null, {
          status: 302,
          headers: {
            location: '/panel',
            'set-cookie': `dnw=${await credToken(env)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=2592000`,
          },
        });
      }
      return page(loginPage('<div class="er">نام کاربری یا رمز اشتباه است</div>'), 401);
    }

    if (path === '/panel/logout')
      return new Response(null, { status: 302, headers: { location: '/panel', 'set-cookie': 'dnw=; Path=/; Max-Age=0' } });

    if (!(await authed(req, env))) return page(loginPage());

    const s = store(env);

    if (req.method === 'POST') {
      const f = await req.formData();
      if (path === '/panel/add') {
        const name = String(f.get('name') || 'user').slice(0, 40);
        const days = Math.max(0, parseInt(f.get('days')) || 0);
        const gb = Math.max(0, parseFloat(f.get('gb')) || 0);
        const configs = Math.min(10, Math.max(1, parseInt(f.get('configs')) || 1));
        const count = Math.min(100, Math.max(1, parseInt(f.get('count')) || 1));
        await s.addUsers(name, days, gb, configs, count);
      } else if (path === '/panel/del') await s.delUser(String(f.get('id')));
      else if (path === '/panel/toggle') await s.toggle(String(f.get('id')));
      else if (path === '/panel/reset') await s.resetUsage(String(f.get('id')));
      allow.t = 0;
      return new Response(null, { status: 302, headers: { location: '/panel' } });
    }

    return page(panel(await s.listUsers(), url.origin));
}

export default {
  async fetch(req, env, ctx) {
    if (!env.STORE && !env.DNW) {
      return page(
        '<!doctype html><meta charset="utf-8"><body dir="rtl" style="font-family:tahoma;padding:24px">' +
          '<h2>دیتابیس وصل نیست</h2><p>یکی از این دو کار را انجام دهید:</p><ol>' +
          '<li>تو داشبورد کلودفلر یک KV Namespace بسازید و در Worker → Settings → Bindings با نام متغیر <b>DNW</b> وصلش کنید.</li>' +
          '<li>یا پروژه را با <code>wrangler deploy</code> (یا اتصال گیت‌هاب) دیپلوی کنید تا دیتابیس خودکار ساخته شود.</li></ol>',
        500
      );
    }
    try {
      return await main(req, env, ctx);
    } catch (e) {
      return page('<pre dir="ltr" style="padding:16px">' + esc((e && e.message) || e) + '</pre>', 500);
    }
  },
};
