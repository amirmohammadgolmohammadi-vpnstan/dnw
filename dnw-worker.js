// dnw - پنل + نمایندگان + پروکسی VLESS (WebSocket + TLS روی 443) در یک Worker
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

const today = () => new Date().toISOString().slice(0, 10);

export class Store extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS users(
      id TEXT PRIMARY KEY, name TEXT, token TEXT UNIQUE,
      exp INTEGER DEFAULT 0, lim INTEGER DEFAULT 0, used INTEGER DEFAULT 0,
      enabled INTEGER DEFAULT 1, created INTEGER, owner TEXT DEFAULT '')`);
    try { this.sql.exec(`ALTER TABLE users ADD COLUMN owner TEXT DEFAULT ''`); } catch {}
    this.sql.exec(`CREATE TABLE IF NOT EXISTS configs(uuid TEXT PRIMARY KEY, uid TEXT, idx INTEGER)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS presets(id TEXT PRIMARY KEY, name TEXT, type TEXT, port INTEGER, ip TEXT, enabled INTEGER DEFAULT 1, created INTEGER)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS resellers(
      id TEXT PRIMARY KEY, name TEXT, username TEXT UNIQUE, pass TEXT,
      quota INTEGER DEFAULT 0, spent INTEGER DEFAULT 0, max_users INTEGER DEFAULT 0,
      exp INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, created INTEGER)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS daily(day TEXT PRIMARY KEY, bytes INTEGER DEFAULT 0)`);
  }
  rows(q, ...a) {
    return this.sql.exec(q, ...a).toArray();
  }
  listUsers(owner = null) {
    const us = owner === null
      ? this.rows('SELECT * FROM users ORDER BY created DESC')
      : this.rows('SELECT * FROM users WHERE owner=? ORDER BY created DESC', owner);
    const m = {};
    for (const c of this.rows('SELECT uuid, uid FROM configs ORDER BY idx')) (m[c.uid] = m[c.uid] || []).push(c.uuid);
    return us.map((u) => ({ ...u, configs: m[u.id] || [] }));
  }
  getByToken(token) {
    const u = this.rows('SELECT * FROM users WHERE token=?', token)[0];
    if (!u) return null;
    return { ...u, configs: this.rows('SELECT uuid FROM configs WHERE uid=? ORDER BY idx', u.id).map((c) => c.uuid) };
  }
  insertUsers(name, days, gb, configs, count, owner) {
    for (let i = 0; i < count; i++) {
      const id = crypto.randomUUID();
      this.sql.exec(
        'INSERT INTO users(id,name,token,exp,lim,used,enabled,created,owner) VALUES(?,?,?,?,?,0,1,?,?)',
        id, count > 1 ? `${name}-${i + 1}` : name, crypto.randomUUID().replace(/-/g, ''),
        days ? Date.now() + days * 864e5 : 0, Math.round(gb * GB), Date.now() + i, owner
      );
      for (let j = 0; j < configs; j++)
        this.sql.exec('INSERT INTO configs(uuid,uid,idx) VALUES(?,?,?)', crypto.randomUUID(), id, j);
    }
  }
  addUsers(name, days, gb, configs, count) {
    this.insertUsers(name, days, gb, configs, count, '');
  }
  createByReseller(rid, name, days, gb, configs, count) {
    const r = this.rows('SELECT * FROM resellers WHERE id=?', rid)[0];
    if (!r || !r.enabled || (r.exp && r.exp <= Date.now())) return { error: 'expired' };
    if (!(gb > 0)) return { error: 'badinput' };
    const need = Math.round(gb * GB) * count;
    if (r.quota - r.spent < need) return { error: 'quota' };
    if (r.max_users) {
      const n = this.rows('SELECT COUNT(*) AS n FROM users WHERE owner=?', rid)[0].n;
      if (n + count > r.max_users) return { error: 'maxusers' };
    }
    this.insertUsers(name, days, gb, configs, count, rid);
    this.sql.exec('UPDATE resellers SET spent=spent+? WHERE id=?', need, rid);
    return { ok: true };
  }
  own(id, owner) {
    const u = this.rows('SELECT * FROM users WHERE id=?', id)[0];
    if (!u) return null;
    if (owner !== null && u.owner !== owner) return null;
    return u;
  }
  delUser(id, owner = null) {
    const u = this.own(id, owner);
    if (!u) return;
    if (u.owner)
      this.sql.exec('UPDATE resellers SET spent=MAX(0, spent-?) WHERE id=?', Math.max(0, u.lim - u.used), u.owner);
    this.sql.exec('DELETE FROM configs WHERE uid=?', id);
    this.sql.exec('DELETE FROM users WHERE id=?', id);
  }
  toggle(id, owner = null) {
    if (this.own(id, owner)) this.sql.exec('UPDATE users SET enabled=1-enabled WHERE id=?', id);
  }
  resetUsage(id) {
    this.sql.exec('UPDATE users SET used=0 WHERE id=?', id);
  }
  listResellers() {
    return this.rows(`SELECT r.*,
      (SELECT COUNT(*) FROM users u WHERE u.owner=r.id) AS users,
      (SELECT COALESCE(SUM(u.used),0) FROM users u WHERE u.owner=r.id) AS used
      FROM resellers r ORDER BY r.created DESC`);
  }
  getReseller(id) {
    return this.rows('SELECT * FROM resellers WHERE id=?', id)[0] || null;
  }
  getResellerByUsername(un) {
    return this.rows('SELECT * FROM resellers WHERE username=?', un)[0] || null;
  }
  addReseller(name, username, passHash, gb, maxUsers, days) {
    if (this.rows('SELECT 1 FROM resellers WHERE username=?', username).length) return { error: 'exists' };
    this.sql.exec(
      'INSERT INTO resellers(id,name,username,pass,quota,spent,max_users,exp,enabled,created) VALUES(?,?,?,?,?,0,?,?,1,?)',
      crypto.randomUUID(), name, username, passHash, Math.round(gb * GB), maxUsers,
      days ? Date.now() + days * 864e5 : 0, Date.now()
    );
    return { ok: true };
  }
  editReseller(id, gb, days) {
    if (Number.isFinite(gb) && gb >= 0) this.sql.exec('UPDATE resellers SET quota=? WHERE id=?', Math.round(gb * GB), id);
    const r = this.getReseller(id);
    if (r && days > 0) this.sql.exec('UPDATE resellers SET exp=? WHERE id=?', Math.max(Date.now(), r.exp || 0) + days * 864e5, id);
  }
  setResellerPass(id, passHash) {
    this.sql.exec('UPDATE resellers SET pass=? WHERE id=?', passHash, id);
  }
  toggleReseller(id) {
    this.sql.exec('UPDATE resellers SET enabled=1-enabled WHERE id=?', id);
  }
  delReseller(id) {
    this.sql.exec(`UPDATE users SET owner='' WHERE owner=?`, id);
    this.sql.exec('DELETE FROM resellers WHERE id=?', id);
  }
  allowed() {
    return this.rows(
      `SELECT c.uuid AS uuid, u.id AS uid FROM configs c JOIN users u ON u.id=c.uid
       WHERE u.enabled=1 AND (u.exp=0 OR u.exp>?) AND (u.lim=0 OR u.used<u.lim)`,
      Date.now()
    );
  }
  addUsage(map) {
    let tot = 0;
    for (const [id, b] of Object.entries(map)) {
      this.sql.exec('UPDATE users SET used=used+? WHERE id=?', b, id);
      tot += b;
    }
    if (tot)
      this.sql.exec('INSERT INTO daily(day,bytes) VALUES(?,?) ON CONFLICT(day) DO UPDATE SET bytes=bytes+excluded.bytes', today(), tot);
  }
  getDaily() {
    return this.rows('SELECT day, bytes FROM daily ORDER BY day DESC LIMIT 14');
  }
  listPresets() { return this.rows('SELECT * FROM presets ORDER BY created DESC'); }
  addPreset(name, type, port, ip) { this.sql.exec('INSERT INTO presets(id,name,type,port,ip,enabled,created) VALUES(?,?,?,?,?,1,?)', crypto.randomUUID(), name, type, port, ip, Date.now()); }
  editPreset(id, name, type, port, ip) { this.sql.exec('UPDATE presets SET name=?,type=?,port=?,ip=? WHERE id=?', name, type, port, ip, id); }
  delPreset(id) { this.sql.exec('DELETE FROM presets WHERE id=?', id); }
}

/* حالت داشبورد: ذخیره‌سازی با KV (Binding با اسم DNW) */
let kvPend = {}, kvLast = 0, kvTot = 0;
class KVDB {
  constructor(kv) { this.kv = kv; }
  async load() {
    const d = (await this.kv.get('db', 'json')) || {};
    d.users = d.users || [];
    d.resellers = d.resellers || [];
    d.daily = d.daily || {};
    d.presets = d.presets || [];
    return d;
  }
  save(d) { return this.kv.put('db', JSON.stringify(d)); }
  async listUsers(owner = null) {
    const d = await this.load();
    return owner === null ? d.users : d.users.filter((u) => (u.owner || '') === owner);
  }
  async getByToken(t) { return (await this.load()).users.find((u) => u.token === t) || null; }
  mk(d, name, days, gb, configs, count, owner) {
    for (let i = 0; i < count; i++)
      d.users.unshift({
        id: crypto.randomUUID(),
        name: count > 1 ? `${name}-${i + 1}` : name,
        token: crypto.randomUUID().replace(/-/g, ''),
        exp: days ? Date.now() + days * 864e5 : 0,
        lim: Math.round(gb * GB), used: 0, enabled: 1, created: Date.now(), owner,
        configs: Array.from({ length: configs }, () => crypto.randomUUID()),
      });
  }
  async addUsers(name, days, gb, configs, count) {
    const d = await this.load();
    this.mk(d, name, days, gb, configs, count, '');
    await this.save(d);
  }
  async createByReseller(rid, name, days, gb, configs, count) {
    const d = await this.load();
    const r = d.resellers.find((x) => x.id === rid);
    if (!r || !r.enabled || (r.exp && r.exp <= Date.now())) return { error: 'expired' };
    if (!(gb > 0)) return { error: 'badinput' };
    const need = Math.round(gb * GB) * count;
    if (r.quota - r.spent < need) return { error: 'quota' };
    if (r.max_users && d.users.filter((u) => u.owner === rid).length + count > r.max_users) return { error: 'maxusers' };
    this.mk(d, name, days, gb, configs, count, rid);
    r.spent += need;
    await this.save(d);
    return { ok: true };
  }
  async delUser(id, owner = null) {
    const d = await this.load();
    const u = d.users.find((x) => x.id === id);
    if (!u || (owner !== null && (u.owner || '') !== owner)) return;
    if (u.owner) {
      const r = d.resellers.find((x) => x.id === u.owner);
      if (r) r.spent = Math.max(0, r.spent - Math.max(0, u.lim - u.used));
    }
    d.users = d.users.filter((x) => x.id !== id);
    await this.save(d);
  }
  async toggle(id, owner = null) {
    const d = await this.load();
    const u = d.users.find((x) => x.id === id);
    if (!u || (owner !== null && (u.owner || '') !== owner)) return;
    u.enabled = 1 - u.enabled;
    await this.save(d);
  }
  async resetUsage(id) {
    const d = await this.load();
    const u = d.users.find((x) => x.id === id);
    if (u) { u.used = 0; await this.save(d); }
  }
  async listResellers() {
    const d = await this.load();
    return d.resellers.map((r) => {
      const us = d.users.filter((u) => u.owner === r.id);
      return { ...r, users: us.length, used: us.reduce((s, u) => s + u.used, 0) };
    });
  }
  async getReseller(id) { return (await this.load()).resellers.find((r) => r.id === id) || null; }
  async getResellerByUsername(un) { return (await this.load()).resellers.find((r) => r.username === un) || null; }
  async addReseller(name, username, passHash, gb, maxUsers, days) {
    const d = await this.load();
    if (d.resellers.some((r) => r.username === username)) return { error: 'exists' };
    d.resellers.unshift({
      id: crypto.randomUUID(), name, username, pass: passHash, quota: Math.round(gb * GB), spent: 0,
      max_users: maxUsers, exp: days ? Date.now() + days * 864e5 : 0, enabled: 1, created: Date.now(),
    });
    await this.save(d);
    return { ok: true };
  }
  async editReseller(id, gb, days) {
    const d = await this.load();
    const r = d.resellers.find((x) => x.id === id);
    if (!r) return;
    if (Number.isFinite(gb) && gb >= 0) r.quota = Math.round(gb * GB);
    if (days > 0) r.exp = Math.max(Date.now(), r.exp || 0) + days * 864e5;
    await this.save(d);
  }
  async setResellerPass(id, passHash) {
    const d = await this.load();
    const r = d.resellers.find((x) => x.id === id);
    if (r) { r.pass = passHash; await this.save(d); }
  }
  async toggleReseller(id) {
    const d = await this.load();
    const r = d.resellers.find((x) => x.id === id);
    if (r) { r.enabled = 1 - r.enabled; await this.save(d); }
  }
  async delReseller(id) {
    const d = await this.load();
    for (const u of d.users) if (u.owner === id) u.owner = '';
    d.resellers = d.resellers.filter((r) => r.id !== id);
    await this.save(d);
  }
  async allowed() {
    const now = Date.now(), out = [];
    for (const u of (await this.load()).users)
      if (u.enabled && (!u.exp || u.exp > now) && (!u.lim || u.used < u.lim))
        for (const c of u.configs) out.push({ uuid: c, uid: u.id });
    return out;
  }
  async addUsage(map) {
    for (const [k, v] of Object.entries(map)) { kvPend[k] = (kvPend[k] || 0) + v; kvTot += v; }
    if (Date.now() - kvLast < 120000) return;
    kvLast = Date.now();
    const d = await this.load();
    for (const u of d.users) if (kvPend[u.id]) u.used += kvPend[u.id];
    if (kvTot) {
      const t = today();
      d.daily[t] = (d.daily[t] || 0) + kvTot;
      const ks = Object.keys(d.daily).sort();
      while (ks.length > 30) delete d.daily[ks.shift()];
    }
    kvPend = {};
    kvTot = 0;
    await this.save(d);
  }
  async getDaily() {
    const d = await this.load();
    return Object.entries(d.daily).map(([day, bytes]) => ({ day, bytes })).sort((a, b) => b.day.localeCompare(a.day)).slice(0, 14);
  }
  async listPresets() { return (await this.load()).presets; }
  async addPreset(name, type, port, ip) { const d=await this.load(); d.presets.unshift({id:crypto.randomUUID(),name,type,port,ip,enabled:1,created:Date.now()}); await this.save(d); }
  async editPreset(id, name, type, port, ip) { const d=await this.load(); const x=d.presets.find(v=>v.id===id); if(x){Object.assign(x,{name,type,port,ip}); await this.save(d);} }
  async delPreset(id) { const d=await this.load(); d.presets=d.presets.filter(v=>v.id!==id); await this.save(d); }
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
/* ---------------- ورود و نشست ---------------- */

const adminCred = (env) => `${env.ADMIN_USER || 'admin'}:${env.ADMIN_PASS_HASH || 'admin-hash'}`;
const hashPass = (username, password) => sha(`dnw:${username}:${password}`);
const sign = (env, kind, id, extra = '') => sha(`${kind}|${id}|${extra}|${adminCred(env)}`);

async function getSession(req, env) {
  const m = (req.headers.get('cookie') || '').match(/dnw=([ar])\.([\w-]*)\.([a-f0-9]+)/);
  if (!m) return null;
  const [, kind, id, sig] = m;
  if (kind === 'a') return sig === (await sign(env, 'a', '')) ? { role: 'admin' } : null;
  const r = await store(env).getReseller(id);
  if (!r || !r.enabled) return null;
  if (sig !== (await sign(env, 'r', r.id, r.pass))) return null;
  return { role: 'reseller', r };
}

const fmt = (b) => '\u2066' + (b >= GB ? (b / GB).toFixed(2) + ' GB' : (b / 1048576).toFixed(1) + ' MB') + '\u2069';

function statusOf(u) {
  if (!u.enabled) return 'غیرفعال';
  if (u.exp && u.exp <= Date.now()) return 'منقضی شده';
  if (u.lim && u.used >= u.lim) return 'حجم تمام شده';
  return 'فعال';
}

function buildLinks(env, host, u, presets = []) {
  const ips = (env.CLEAN_IPS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const active = presets.filter(x => x.enabled !== 0);
  return u.configs.map((id, i) => {
    const preset = active[i % active.length] || {name:'پیش‌فرض',type:'ws',port:443,ip:''};
    const addr = preset.ip || (ips.length ? ips[i % ips.length] : host);
    const port = Number(preset.port) || 443;
    const type = preset.type || 'ws';
    const q = new URLSearchParams({ encryption:'none', security:'tls', sni:host, fp:'chrome', type, host, path:'/ws' });
    const suffix = u.configs.length > 1 ? `-${i + 1}` : '';
    const name = `${u.name} · ${preset.name}${suffix}`;
    return `vless://${id}@${addr}:${port}?${q}#${encodeURIComponent(name)}`;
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
:root{--bg:#0a0e1f;--card:rgba(255,255,255,.045);--line:rgba(255,255,255,.09);--tx:#e8ecf8;--mut:#93a0c0;--a:#8b5cf6;--b:#22d3ee}
html{-webkit-text-size-adjust:100%}
body{font-family:Vazirmatn,Tahoma,'Segoe UI',sans-serif;color:var(--tx);min-height:100vh;line-height:1.6;padding:18px 14px 48px;
background:radial-gradient(900px 500px at 85% -10%,rgba(99,102,241,.28),transparent 60%),radial-gradient(700px 500px at -10% 110%,rgba(6,182,212,.22),transparent 60%),var(--bg)}
.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:18px;backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px)}
button,.btn{font-family:inherit;font-size:14px;border:0;border-radius:12px;padding:10px 16px;cursor:pointer;color:#fff;background:linear-gradient(135deg,var(--a),var(--b));text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:6px;transition:transform .15s,opacity .15s}
button:active,.btn:active{transform:scale(.97)}
.ghost{background:rgba(255,255,255,.07);border:1px solid var(--line);color:var(--tx)}
.danger{background:rgba(239,68,68,.16);border:1px solid rgba(239,68,68,.4);color:#fca5a5}
select{font-family:inherit;font-size:14px;width:100%;padding:11px 13px;border-radius:12px;border:1px solid var(--line);background:#111936;color:var(--tx)}
html[data-theme=light]{--bg:#f4f7fb;--card:rgba(255,255,255,.82);--line:rgba(15,23,42,.12);--tx:#15203b;--mut:#5b6780}html[data-theme=light] body{background:linear-gradient(135deg,#eef2ff,#ecfeff)}
.default-line{display:flex;gap:8px;flex-wrap:wrap;justify-content:space-between;background:rgba(99,102,241,.12);border:1px solid rgba(139,92,246,.3);padding:12px;border-radius:14px;font-size:13px}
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

<div class="card sec default-config"><h2>کانفیگ پیش‌فرض اشتراک</h2><div class="default-line"><span>👤 ${esc(u.name)}</span><span>📊 ${unl ? 'نامحدود' : fmt(left)}</span><span>⏳ ${dayText(u)}</span></div></div><div class="card sec"><h2>کانفیگ‌ها (${links.length})</h2>${cfgRows}</div>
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

const ERR = {
  quota: 'سهمیه‌ی حجم کافی نیست.',
  maxusers: 'به سقف تعداد کاربر رسیده‌اید.',
  expired: 'حساب نماینده غیرفعال یا منقضی شده است.',
  exists: 'این نام کاربری قبلاً ثبت شده است.',
  badinput: 'ورودی نامعتبر است (نام کاربری حداقل ۳ حرف انگلیسی/عدد، رمز حداقل ۴ کاراکتر، حجم بیشتر از صفر).',
};

const panelCss = `
.w{max-width:1040px;margin:0 auto}
.hd{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px}
.lgo{display:flex;align-items:center;gap:10px;font-weight:800;font-size:18px;line-height:1.3}
.lgo i{width:40px;height:40px;border-radius:13px;background:linear-gradient(135deg,var(--a),var(--b));display:grid;place-items:center;font-style:normal}
.nav{display:flex;gap:8px;margin-bottom:16px;overflow-x:auto}
.nav a{padding:9px 18px;border-radius:12px;text-decoration:none;color:var(--mut);background:rgba(255,255,255,.05);border:1px solid var(--line);font-size:14px;white-space:nowrap}
.nav a.on{color:#fff;background:linear-gradient(135deg,var(--a),var(--b));border-color:transparent}
.er{background:rgba(239,68,68,.14);border:1px solid rgba(239,68,68,.35);color:#fca5a5;padding:10px 14px;border-radius:14px;margin-bottom:14px;font-size:14px}
.wn{background:rgba(245,158,11,.12);border:1px solid rgba(245,158,11,.35);color:#fcd34d;padding:10px 14px;border-radius:14px;margin-bottom:14px;font-size:14px}
.gr{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:14px}
.sc{padding:14px}.sc small{color:var(--mut);font-size:12px;display:block}.sc b{font-size:22px;font-weight:800;display:block;line-height:1.6}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px;margin-bottom:14px}
h2{font-size:16px;margin-bottom:12px}
.bx{margin-bottom:14px}
.nf{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;align-items:end}
.li{display:flex;justify-content:space-between;gap:10px;padding:9px 0;border-bottom:1px solid var(--line);font-size:14px}.li:last-child{border:0}
.chart{display:flex;gap:8px;height:190px;align-items:stretch}
.cb{flex:1;display:flex;flex-direction:column;align-items:center;gap:4px;min-width:0}
.cb .bw{flex:1;width:100%;display:flex;align-items:flex-end;justify-content:center}
.cb i{display:block;width:100%;max-width:38px;border-radius:9px 9px 3px 3px;background:linear-gradient(180deg,var(--b),var(--a))}
.cv{font-size:10px;color:var(--mut);white-space:nowrap}.cb small{font-size:11px;color:var(--mut)}
.tb{display:flex;gap:10px;flex-wrap:wrap;margin:6px 0 12px}.tb input{flex:1;min-width:180px}
.ch{display:flex;gap:8px}.ch button{padding:9px 14px}.ch .on{background:linear-gradient(135deg,var(--a),var(--b));border:0;color:#fff}
.list{display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:14px}
.u{padding:16px}
.uh{display:flex;justify-content:space-between;align-items:flex-start;gap:8px;margin-bottom:12px}.uh b{font-size:16px}
.rw{display:flex;justify-content:space-between;font-size:13px;margin-bottom:6px;gap:8px}
.acts{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}.acts form{display:inline}.acts button,.acts .btn{padding:8px 12px;font-size:13px}
.ef{display:flex;gap:8px;margin-top:12px}.ef input{flex:1;min-width:0}.ef button{white-space:nowrap;padding:9px 14px}
.empty{text-align:center;color:var(--mut);padding:40px 0;grid-column:1/-1}
`;

const rStatus = (r) =>
  !r.enabled ? 'غیرفعال' : r.exp && r.exp <= Date.now() ? 'منقضی شده' : r.spent >= r.quota ? 'سهمیه تمام' : 'فعال';

function stats(users) {
  const now = Date.now();
  const s = { total: users.length, active: 0, expired: 0, exhausted: 0, disabled: 0, used: 0, usedLim: 0, alloc: 0, unlimited: 0 };
  for (const u of users) {
    s.used += u.used;
    if (u.lim) { s.alloc += u.lim; s.usedLim += u.used; } else s.unlimited++;
    const st = statusOf(u);
    if (st === 'فعال') s.active++;
    else if (st === 'منقضی شده') s.expired++;
    else if (st === 'حجم تمام شده') s.exhausted++;
    else s.disabled++;
  }
  const act = users.filter((u) => statusOf(u) === 'فعال');
  s.top = [...users].sort((a, b) => b.used - a.used).filter((u) => u.used > 0).slice(0, 5);
  s.near = act
    .filter((u) => (u.exp && u.exp - now <= 3 * 864e5) || (u.lim && u.used / u.lim >= 0.9))
    .sort((a, b) => (a.exp || 9e15) - (b.exp || 9e15))
    .slice(0, 5);
  return s;
}

function layout(active, sess, body, flash = '') {
  const adm = sess.role === 'admin';
  const tabs = [['', 'داشبورد'], ['users', 'کاربران'], ...(adm ? [['resellers', 'نمایندگان']] : []), ['settings', 'تنظیمات']];
  const who = adm ? 'مدیر' : `${esc(sess.r.name)} · نماینده`;
  return `<!doctype html><html dir="rtl" lang="fa"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#0a0e1f"><title>پنل مدیریت</title>${FONT}
<style>${baseCss}${panelCss}</style>
<div class="w">
<div class="hd"><div class="lgo"><i>✦</i><div>پنل پاسارگارد<span class="mut" style="display:block;font-weight:400">${who}</span></div></div><a class="btn ghost" href="/panel/logout">خروج</a></div>
<nav class="nav">${tabs.map(([k, l]) => `<a class="${active === k ? 'on' : ''}" href="/panel${k ? '/' + k : ''}">${l}</a>`).join('')}</nav>
${flash}${body}
</div>${toastJs}</html>`;
}

const sc = (l, v, sub = '') => `<div class="card sc"><small>${l}</small><b>${v}</b>${sub ? `<span class="mut">${sub}</span>` : ''}</div>`;
const li = (a, b) => `<div class="li"><span>${a}</span><span class="mut">${b}</span></div>`;

function dashBody(sess, users, rs, daily) {
  const adm = sess.role === 'admin';
  const st = stats(users);
  const nearRows = st.near
    .map((u) => {
      const d = u.exp ? Math.ceil((u.exp - Date.now()) / 864e5) : null;
      const bits = [];
      if (d !== null && d <= 3) bits.push(d <= 0 ? 'زمان تمام شده' : d + ' روز مانده');
      if (u.lim && u.used / u.lim >= 0.9) bits.push(Math.round((u.used / u.lim) * 100) + '٪ مصرف');
      return li(esc(u.name), bits.join(' · '));
    })
    .join('');
  const topRows = st.top.map((u) => li(esc(u.name), fmt(u.used))).join('');
  const lists = `<div class="two">
<div class="card"><h2>بیشترین مصرف</h2>${topRows || '<div class="mut">هنوز مصرفی ثبت نشده</div>'}</div>
<div class="card"><h2>نزدیک به اتمام</h2>${nearRows || '<div class="mut">موردی وجود ندارد</div>'}</div></div>`;

  if (!adm) {
    const r = sess.r;
    const left = Math.max(0, r.quota - r.spent);
    const pct = r.quota ? Math.min(100, Math.round((r.spent / r.quota) * 100)) : 100;
    const stt = rStatus(r);
    const warn = stt !== 'فعال' ? `<div class="wn">وضعیت حساب شما «${stt}» است${stt === 'سهمیه تمام' ? '؛ برای افزایش سهمیه با مدیر تماس بگیرید' : ''}.</div>` : '';
    return (
      warn +
      `<div class="gr">${sc('سهمیه‌ی کل', fmt(r.quota))}${sc('تخصیص‌داده‌شده', fmt(r.spent))}${sc('سهمیه‌ی باقی‌مانده', fmt(left))}${sc('کاربران', `<span dir="ltr">${st.total}${r.max_users ? ' / ' + r.max_users : ''}</span>`, `${st.active} فعال`)}${sc('مصرف کاربران', fmt(st.used))}${sc('انقضای حساب', r.exp ? dayText(r) : 'نامحدود', r.exp ? fa(r.exp) : '')}</div>
<div class="card bx"><div class="rw"><span>سهمیه‌ی تخصیص‌داده‌شده</span><b>${pct}٪</b></div><div class="bar"><i style="width:${pct}%"></i></div></div>` +
      lists
    );
  }

  const todayB = (daily.find((x) => x.day === today()) || { bytes: 0 }).bytes;
  const days = [...Array(7)].map((_, i) => {
    const d = new Date(Date.now() - (6 - i) * 864e5);
    const m = daily.find((x) => x.day === d.toISOString().slice(0, 10));
    return { b: m ? m.bytes : 0, l: d.toLocaleDateString('fa-IR', { month: 'numeric', day: 'numeric' }) };
  });
  const mx = Math.max(1, ...days.map((x) => x.b));
  const chart = `<div class="card bx"><h2>مصرف ۷ روز اخیر</h2><div class="chart">${days
    .map((x) => `<div class="cb"><span class="cv">${x.b ? fmt(x.b) : '—'}</span><div class="bw"><i style="height:${Math.max(2, Math.round((x.b / mx) * 100))}%"></i></div><small>${x.l}</small></div>`)
    .join('')}</div></div>`;
  const pct = st.alloc ? Math.min(100, Math.round((st.usedLim / st.alloc) * 100)) : 0;
  const prog = st.alloc
    ? `<div class="card bx"><div class="rw"><span>مصرف از حجم تخصیص‌یافته‌ی کاربران</span><b>${pct}٪</b></div><div class="bar"><i style="width:${pct}%"></i></div></div>`
    : '';
  const rsum = [...rs]
    .sort((a, b) => b.used - a.used)
    .slice(0, 5)
    .map((r) => li(esc(r.name), `${r.users} کاربر · مصرف ${fmt(r.used)} · باقی ${fmt(Math.max(0, r.quota - r.spent))}`))
    .join('');
  return (
    `<div class="gr">${sc('مصرف کل پنل', fmt(st.used), 'از همه‌ی کاربران')}${sc('مصرف امروز', fmt(todayB))}${sc('حجم تخصیص‌یافته', fmt(st.alloc), st.unlimited ? st.unlimited + ' کاربر نامحدود' : 'مجموع حجم کاربران')}${sc('کاربران', st.total, st.active + ' فعال')}${sc('منقضی / تمام‌شده', st.expired + st.exhausted, st.disabled + ' غیرفعال')}${sc('نمایندگان', rs.length)}</div>` +
    prog + chart + lists +
    (rs.length ? `<div class="card bx"><h2>نمایندگان</h2>${rsum}</div>` : '')
  );
}

function userCard(u, origin, sess, rmap) {
  const adm = sess.role === 'admin';
  const st = statusOf(u);
  const unl = !u.lim;
  const pct = unl ? 100 : Math.min(100, Math.round((u.used / u.lim) * 100));
  const sub = `${origin}/sub/${u.token}`;
  const f = (a, cls, label, extra = '') =>
    `<form method="post" action="/panel/${a}" ${extra}><input type="hidden" name="id" value="${u.id}"><button class="${cls}">${label}</button></form>`;
  const own = adm && u.owner && rmap[u.owner] ? ` · نماینده: ${esc(rmap[u.owner])}` : '';
  return `<div class="u card" data-n="${esc(u.name.toLowerCase())}" data-s="${st === 'فعال' ? 'on' : 'off'}">
<div class="uh"><div><b>${esc(u.name)}</b><div class="mut">${u.configs.length} کانفیگ · انقضا: ${u.exp ? fa(u.exp) : 'نامحدود'}${own}</div></div><span class="badge ${stClass(st)}">${st}</span></div>
<div class="rw"><span dir="ltr">${fmt(u.used)} / ${unl ? 'نامحدود' : fmt(u.lim)}</span><span class="mut">${dayText(u)}</span></div><div class="bar"><i style="width:${pct}%;${unl ? 'opacity:.3' : ''}"></i></div>
<div class="acts"><button class="ghost" data-c="${sub}" onclick="cp(this.dataset.c)">کپی ساب</button><a class="btn ghost" href="${sub}" target="_blank">صفحه</a>${f('toggle', 'ghost', u.enabled ? 'غیرفعال' : 'فعال')}${adm ? f('reset', 'ghost', 'ریست حجم') : ''}${f('del', 'danger', 'حذف', `onsubmit="return confirm('حذف شود؟')"`)}</div></div>`;
}

function usersBody(users, sess, origin, rs) {
  const adm = sess.role === 'admin';
  const rmap = {};
  for (const r of rs || []) rmap[r.id] = r.name;
  let form;
  if (adm) {
    form = `<div class="card bx"><h2>ساخت کاربر جدید</h2><form method="post" action="/panel/add" class="nf">
<div><label>نام</label><input name="name" required></div>
<div><label>حجم به گیگ (۰ = نامحدود)</label><input name="gb" type="number" min="0" step="0.1" value="10"></div>
<div><label>زمان (روز، ۰ = نامحدود)</label><input name="days" type="number" min="0" value="30"></div>
<div><label>کانفیگ در ساب</label><input name="configs" type="number" min="1" max="10" value="1"></div>
<div><label>تعداد کاربر</label><input name="count" type="number" min="1" max="100" value="1"></div>
<button>ساخت</button></form></div>`;
  } else {
    const left = Math.max(0, sess.r.quota - sess.r.spent);
    form = `<div class="card bx"><h2>ساخت کاربر جدید</h2><p class="mut" style="margin-bottom:12px">سهمیه‌ی باقی‌مانده: <b>${fmt(left)}</b></p><form method="post" action="/panel/add" class="nf">
<div><label>نام</label><input name="name" required></div>
<div><label>حجم به گیگ</label><input name="gb" type="number" min="0.1" step="0.1" value="5" required></div>
<div><label>زمان (روز، ۰ = نامحدود)</label><input name="days" type="number" min="0" value="30"></div>
<div><label>کانفیگ در ساب</label><input name="configs" type="number" min="1" max="10" value="1"></div>
<div><label>تعداد کاربر</label><input name="count" type="number" min="1" max="50" value="1"></div>
<button>ساخت</button></form></div>`;
  }
  return (
    form +
    `<div class="tb"><input id="q" placeholder="جستجوی کاربر..." oninput="q=this.value.toLowerCase();ap()"><div class="ch"><button class="on" onclick="fl('all',this)">همه</button><button class="ghost" onclick="fl('on',this)">فعال</button><button class="ghost" onclick="fl('off',this)">غیرفعال</button></div></div>
<div class="list">${users.map((u) => userCard(u, origin, sess, rmap)).join('') || '<div class="empty">هنوز کاربری ساخته نشده</div>'}</div>
<script>var q='',f='all';function ap(){document.querySelectorAll('.u').forEach(function(e){var ok=(!q||e.dataset.n.indexOf(q)>-1)&&(f==='all'||e.dataset.s===f);e.style.display=ok?'':'none'})}function fl(k,b){f=k;document.querySelectorAll('.ch button').forEach(function(x){x.className='ghost'});b.className='on';ap()}</script>`
  );
}

function resellersBody(rs, origin) {
  const cards = rs
    .map((r) => {
      const st = rStatus(r);
      const pct = r.quota ? Math.min(100, Math.round((r.spent / r.quota) * 100)) : 100;
      const f = (a, cls, label, extra = '') =>
        `<form method="post" action="/panel/resellers/${a}" ${extra}><input type="hidden" name="id" value="${r.id}"><button class="${cls}">${label}</button></form>`;
      return `<div class="u card">
<div class="uh"><div><b>${esc(r.name)}</b><div class="mut"><bdi dir="ltr">@${esc(r.username)}</bdi> · انقضا: ${r.exp ? fa(r.exp) : 'نامحدود'}</div></div><span class="badge ${stClass(st)}">${st}</span></div>
<div class="rw"><span>تخصیص: <bdi dir="ltr">${fmt(r.spent)} / ${fmt(r.quota)}</bdi></span><span class="mut"><bdi dir="ltr">${r.users}${r.max_users ? ' / ' + r.max_users : ''}</bdi> کاربر</span></div><div class="bar"><i style="width:${pct}%"></i></div>
<div class="mut" style="margin-top:8px">مصرف واقعی کاربران: ${fmt(r.used)}</div>
<form method="post" action="/panel/resellers/edit" class="ef"><input type="hidden" name="id" value="${r.id}"><input name="gb" type="number" min="0" step="0.1" value="${(r.quota / GB).toFixed(1)}" title="سهمیه (GB)"><input name="days" type="number" min="0" placeholder="+ روز" title="افزودن روز"><button class="ghost">ذخیره سهمیه/زمان</button></form>
<form method="post" action="/panel/resellers/pass" class="ef"><input type="hidden" name="id" value="${r.id}"><input name="p" placeholder="رمز جدید" minlength="4"><button class="ghost">تغییر رمز</button></form>
<div class="acts">${f('toggle', 'ghost', r.enabled ? 'غیرفعال' : 'فعال')}${f('del', 'danger', 'حذف', `onsubmit="return confirm('نماینده حذف شود؟ کاربران او به مدیر منتقل می‌شوند.')"`)}</div></div>`;
    })
    .join('');
  return `<div class="card bx"><h2>ساخت نماینده</h2>
<p class="mut" style="margin-bottom:12px">نماینده با همین آدرس پنل (<span dir="ltr">${esc(origin)}/panel</span>) و نام کاربری و رمز خودش وارد می‌شود و فقط در محدوده‌ی سهمیه‌اش کاربر می‌سازد.</p>
<form method="post" action="/panel/resellers/add" class="nf">
<div><label>نام نماینده</label><input name="name" required></div>
<div><label>نام کاربری (انگلیسی)</label><input name="username" required pattern="[A-Za-z0-9_.-]{3,32}" dir="ltr"></div>
<div><label>رمز (حداقل ۴)</label><input name="p" required minlength="4"></div>
<div><label>سهمیه‌ی حجم (GB)</label><input name="gb" type="number" min="1" step="1" value="100" required></div>
<div><label>سقف کاربر (۰ = نامحدود)</label><input name="max" type="number" min="0" value="0"></div>
<div><label>اعتبار حساب (روز، ۰ = نامحدود)</label><input name="days" type="number" min="0" value="0"></div>
<button>ساخت نماینده</button></form></div>
<div class="list">${cards || '<div class="empty">هنوز نماینده‌ای ساخته نشده</div>'}</div>`;
}

function settingsBody(presets, adm) {
  const rows = presets.map((x) => `<div class="u card"><div class="uh"><div><b>${esc(x.name)}</b><div class="mut"><bdi dir="ltr">${esc(x.ip || 'دامنه فعلی')} : ${x.port}</bdi> · ${esc(x.type)}</div></div><span class="badge b-ok">فعال</span></div><div class="acts">${adm ? `<button class="ghost" onclick="fillPreset(${JSON.stringify(x).replace(/"/g,'&quot;')})">ویرایش</button><form method="post" action="/panel/settings/delete" onsubmit="return confirm('حذف شود؟')"><input type="hidden" name="id" value="${x.id}"><button class="danger">حذف</button></form>` : '<span class="mut">فقط مدیر می‌تواند ویرایش کند</span>'}</div></div>`).join('');
  return `<div class="two"><div class="card"><h2>ظاهر پنل</h2><p class="mut">ظاهر شیشه‌ای و رنگ‌بندی پنل از همین‌جا قابل تنظیم است.</p><div class="acts"><button class="ghost" onclick="setTheme('dark')">تم شب</button><button class="ghost" onclick="setTheme('light')">تم روز</button><button class="ghost" onclick="setLang('fa')">فارسی</button><button class="ghost" onclick="setLang('en')">English</button></div></div><div class="card"><h2>کانفیگ پیش‌فرض اشتراک</h2><p class="mut">در صفحه‌ی هر اشتراک، نام اشتراک، حجم باقی‌مانده و زمان باقی‌مانده با ایموجی نمایش داده می‌شود.</p><div class="card preview">📦 نام اشتراک · 📊 حجم باقی‌مانده · ⏳ زمان باقی‌مانده</div></div></div>
  <div class="card bx"><h2>ساخت کانفیگ عادی</h2><p class="mut" style="margin-bottom:12px">IP و پورت را تأیید کنید، نوع و نام کانفیگ را تعیین کنید. این کانفیگ‌ها به‌صورت نام‌گذاری‌شده در اشتراک‌ها نمایش داده می‌شوند.</p><form method="post" action="/panel/settings/add" class="nf"><div><label>نام کانفیگ</label><input name="name" required placeholder="مثلاً همراه اول"></div><div><label>نوع</label><select name="type"><option value="ws">WebSocket</option><option value="grpc">gRPC</option><option value="tcp">TCP</option></select></div><div><label>IP یا دامنه</label><input name="ip" placeholder="خالی = دامنه پنل" dir="ltr"></div><div><label>پورت</label><input name="port" type="number" min="1" max="65535" value="443" required></div>${adm ? '<button>ذخیره کانفیگ</button>' : ''}</form></div>
  <div class="list">${rows || '<div class="empty">هنوز کانفیگ سفارشی ساخته نشده؛ کانفیگ پیش‌فرض فعال است.</div>'}</div>
  <script>function setTheme(v){localStorage.setItem('dnw-theme',v);document.documentElement.dataset.theme=v}function setLang(v){localStorage.setItem('dnw-lang',v);document.documentElement.lang=v;document.documentElement.dir=v==='en'?'ltr':'rtl';toast(v==='en'?'English mode enabled':'حالت فارسی فعال شد')}function fillPreset(x){var n=prompt('نام کانفیگ',x.name);if(n===null)return;var f=document.createElement('form');f.method='post';f.action='/panel/settings/edit';[['id',x.id],['name',n],['type',x.type],['ip',x.ip||''],['port',x.port]].forEach(function(a){var i=document.createElement('input');i.name=a[0];i.value=a[1];f.appendChild(i)});document.body.appendChild(f);f.submit()}(function(){var t=localStorage.getItem('dnw-theme');if(t)document.documentElement.dataset.theme=t;var l=localStorage.getItem('dnw-lang');if(l)setLang(l)})();</script>`;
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

const num = (v, d = 0) => {
  const n = parseFloat(v);
  return Number.isFinite(n) ? n : d;
};

async function main(req, env, ctx) {
  const url = new URL(req.url);
  const path = url.pathname;

  if (path === '/ws' && req.headers.get('Upgrade') === 'websocket') return handleWS(env, ctx);

  if (path.startsWith('/sub/')) {
      const u = await store(env).getByToken(path.slice(5));
      if (!u) return new Response('Not found', { status: 404 });
      const links = buildLinks(env, url.hostname, u, await store(env).listPresets());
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
    const u = String(f.get('u') || '').trim();
    const p = String(f.get('p') || '');
    let val = null;
    if (u === (env.ADMIN_USER || 'admin') && (await hashPass(u, p)) === (env.ADMIN_PASS_HASH || '')) val = 'a..' + (await sign(env, 'a', ''));
    else {
      const r = await store(env).getResellerByUsername(u.toLowerCase());
      if (r && r.enabled && r.pass === (await hashPass(r.username, p))) val = `r.${r.id}.${await sign(env, 'r', r.id, r.pass)}`;
    }
    if (val)
      return new Response(null, {
        status: 302,
        headers: { location: '/panel', 'set-cookie': `dnw=${val}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=2592000` },
      });
    return page(loginPage('<div class="er">نام کاربری یا رمز اشتباه است</div>'), 401);
  }

  if (path === '/panel/logout')
    return new Response(null, { status: 302, headers: { location: '/panel', 'set-cookie': 'dnw=; Path=/; Max-Age=0' } });

  const sess = await getSession(req, env);
  if (!sess) return page(loginPage());

  const s = store(env);
  const adm = sess.role === 'admin';
  const rid = adm ? null : sess.r.id;
  const go = (p, e = '') => new Response(null, { status: 302, headers: { location: p + (e ? '?e=' + e : '') } });

  if (req.method === 'POST') {
    const f = await req.formData();
    const id = String(f.get('id') || '');

    if (path === '/panel/add') {
      const name = String(f.get('name') || 'user').slice(0, 40);
      const days = Math.max(0, parseInt(f.get('days')) || 0);
      const gb = Math.max(0, num(f.get('gb')));
      const configs = Math.min(10, Math.max(1, parseInt(f.get('configs')) || 1));
      const count = Math.min(adm ? 100 : 50, Math.max(1, parseInt(f.get('count')) || 1));
      if (adm) await s.addUsers(name, days, gb, configs, count);
      else {
        const r = await s.createByReseller(rid, name, days, gb, configs, count);
        if (r.error) return go('/panel/users', r.error);
      }
      allow.t = 0;
      return go('/panel/users');
    }
    if (path === '/panel/del') { await s.delUser(id, rid); allow.t = 0; return go('/panel/users'); }
    if (path === '/panel/toggle') { await s.toggle(id, rid); allow.t = 0; return go('/panel/users'); }
    if (path === '/panel/reset' && adm) { await s.resetUsage(id); allow.t = 0; return go('/panel/users'); }

    if (adm && path.startsWith('/panel/settings/')) {
      const a = path.slice('/panel/settings/'.length);
      if (a === 'add' || a === 'edit') {
        const name = String(f.get('name') || 'کانفیگ').trim().slice(0, 40);
        const type = ['ws','grpc','tcp'].includes(String(f.get('type'))) ? String(f.get('type')) : 'ws';
        const port = Math.min(65535, Math.max(1, parseInt(f.get('port')) || 443));
        const ip = String(f.get('ip') || '').trim().slice(0, 120);
        if (a === 'add') await s.addPreset(name, type, port, ip); else await s.editPreset(id, name, type, port, ip);
      } else if (a === 'delete') await s.delPreset(id);
      allow.t = 0;
      return go('/panel/settings');
    }

    if (adm && path.startsWith('/panel/resellers/')) {
      const a = path.slice('/panel/resellers/'.length);
      let err = '';
      if (a === 'add') {
        const name = String(f.get('name') || '').trim().slice(0, 40) || 'نماینده';
        const username = String(f.get('username') || '').trim().toLowerCase();
        const pw = String(f.get('p') || '');
        if (!/^[a-z0-9_.-]{3,32}$/.test(username) || pw.length < 4 || username === String(env.ADMIN_USER || 'admin').toLowerCase()) err = 'badinput';
        else {
          const r = await s.addReseller(name, username, await hashPass(username, pw), Math.max(0, num(f.get('gb'))), Math.max(0, parseInt(f.get('max')) || 0), Math.max(0, parseInt(f.get('days')) || 0));
          if (r.error) err = r.error;
        }
      } else if (a === 'edit') await s.editReseller(id, num(f.get('gb'), NaN), Math.max(0, parseInt(f.get('days')) || 0));
      else if (a === 'pass') {
        const r = await s.getReseller(id);
        const pw = String(f.get('p') || '');
        if (r && pw.length >= 4) await s.setResellerPass(id, await hashPass(r.username, pw));
        else err = 'badinput';
      } else if (a === 'toggle') await s.toggleReseller(id);
      else if (a === 'del') { await s.delReseller(id); allow.t = 0; }
      return go('/panel/resellers', err);
    }
    return go('/panel');
  }

  const e = url.searchParams.get('e');
  const flash = ERR[e] ? `<div class="er">${ERR[e]}</div>` : '';
  const rs = adm ? await s.listResellers() : [];

  if (path === '/panel/users') return page(layout('users', sess, usersBody(await s.listUsers(rid), sess, url.origin, rs), flash));
  if (path === '/panel/resellers') {
    if (!adm) return go('/panel');
    return page(layout('resellers', sess, resellersBody(rs, url.origin), flash));
  }
  if (path === '/panel/settings') return page(layout('settings', sess, settingsBody(await s.listPresets(), adm), flash));
  const daily = adm ? await s.getDaily() : [];
  return page(layout('', sess, dashBody(sess, await s.listUsers(rid), rs, daily), flash));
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
