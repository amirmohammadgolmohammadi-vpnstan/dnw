// dnw - پنل + نمایندگان + پروکسی VLESS (WebSocket + TLS روی 443) در یک Worker
// ذخیره‌سازی: Durable Object (SQLite) - خودکار ساخته می‌شود، نیازی به KV نیست.
//
// Variables (همه اختیاری، در wrangler.toml):
//   ADMIN_USER / ADMIN_PASS : ورود پنل (پیش‌فرض مطابق تنظیمات پنل)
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

/* اعتبارسنجی تنظیمات لوکیشن (آدرس / پورت / اثر انگشت) */
const cleanLoc = (f) => {
  const addr = String((f && f.addr) || '').trim();
  const port = parseInt(f && f.port);
  if (addr.length > 255 || !/^[A-Za-z0-9.\-:\[\]]*$/.test(addr)) return null;
  if (!(port >= 1 && port <= 65535)) return null;
  const fp = ['chrome', 'firefox', 'safari', 'random'].includes(f && f.fp) ? f.fp : 'chrome';
  return { addr, port, fp };
};
const newCfg = (uuid) => ({ uuid, name: '', port: 443, type: 'vless', addr: '', fp: 'chrome' });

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
    for (const col of ["name TEXT DEFAULT ''", "port INTEGER DEFAULT 443", "type TEXT DEFAULT 'vless'", "addr TEXT DEFAULT ''", "fp TEXT DEFAULT 'chrome'"]) {
      try { this.sql.exec(`ALTER TABLE configs ADD COLUMN ${col}`); } catch {}
    }
    this.sql.exec(`CREATE TABLE IF NOT EXISTS locs(
      owner TEXT, idx INTEGER, addr TEXT DEFAULT '', port INTEGER DEFAULT 443, fp TEXT DEFAULT 'chrome',
      PRIMARY KEY(owner, idx))`);
    // کاربرهای قدیمی که کمتر از ۴ کانفیگ دارند کامل می‌شوند
    for (const r of this.sql.exec('SELECT u.id AS id FROM users u LEFT JOIN configs c ON c.uid=u.id GROUP BY u.id HAVING COUNT(c.uuid) < 4').toArray()) {
      const have = new Set(this.sql.exec('SELECT idx FROM configs WHERE uid=?', r.id).toArray().map((x) => x.idx));
      for (let i = 0; i < 4; i++)
        if (!have.has(i)) this.sql.exec('INSERT INTO configs(uuid,uid,idx) VALUES(?,?,?)', crypto.randomUUID(), r.id, i);
    }
    // انتقال تنظیمات قدیمی (که روی هر ردیف ذخیره می‌شد) به تنظیمات سراسری
    for (const r of this.sql.exec(`SELECT c.idx AS idx, c.addr AS addr, c.port AS port, c.fp AS fp, COUNT(*) AS n
      FROM configs c JOIN users u ON u.id=c.uid
      WHERE u.owner='' AND (c.addr<>'' OR c.port<>443 OR c.fp<>'chrome')
      GROUP BY c.idx, c.addr, c.port, c.fp ORDER BY n DESC`).toArray())
      this.sql.exec('INSERT OR IGNORE INTO locs(owner,idx,addr,port,fp) VALUES(?,?,?,?,?)', '', r.idx, r.addr || '', r.port || 443, r.fp || 'chrome');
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
    for (const c of this.rows('SELECT uuid, uid, idx, name, port, type, addr, fp FROM configs ORDER BY uid, idx')) (m[c.uid] = m[c.uid] || []).push({ uuid: c.uuid, name: c.name || '', port: c.port || 443, type: c.type || 'vless', addr: c.addr || '', fp: c.fp || 'chrome' });
    return us.map((u) => ({ ...u, configs: m[u.id] || [] }));
  }
  getByToken(token) {
    const u = this.rows('SELECT * FROM users WHERE token=?', token)[0];
    if (!u) return null;
    return { ...u, configs: this.rows('SELECT uuid, idx, name, port, type, addr, fp FROM configs WHERE uid=? ORDER BY idx', u.id).map((c) => ({ uuid: c.uuid, name: c.name || '', port: c.port || 443, type: c.type || 'vless', addr: c.addr || '', fp: c.fp || 'chrome' })) };
  }
  tx(fn) {
    const st = this.ctx && this.ctx.storage;
    return st && typeof st.transactionSync === 'function' ? st.transactionSync(fn) : fn();
  }
  insertUsers(name, days, gb, configs, count, owner) {
    this.tx(() => {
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
    });
  }
  addUsers(name, days, gb, configs, count) {
    this.insertUsers(name, days, gb, configs, count, '');
  }
  createByReseller(rid, name, days, gb, configs, count) {
    const r = this.rows('SELECT * FROM resellers WHERE id=?', rid)[0];
    if (!r || !r.enabled || (r.exp && r.exp <= Date.now())) return { error: 'expired' };
    if (!(gb > 0)) return { error: 'badinput' };
    const need = Math.round(gb * GB) * count;
    if (r.quota && r.quota - r.spent < need) return { error: 'quota' };
    if (r.max_users) {
      const n = this.rows('SELECT COUNT(*) AS n FROM users WHERE owner=?', rid)[0].n;
      if (n + count > r.max_users) return { error: 'maxusers' };
    }
    this.tx(() => {
      this.insertUsers(name, days, gb, configs, count, rid);
      this.sql.exec('UPDATE resellers SET spent=spent+? WHERE id=?', need, rid);
    });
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
  updateUser(id, owner, name, gb, days) {
    const u = this.own(id, owner);
    if (!u) return { error: 'badinput' };
    const newLim = gb === null ? u.lim : Math.round(gb * GB);
    const delta = newLim - u.lim;
    if (u.owner && delta > 0) {
      const r = this.rows('SELECT * FROM resellers WHERE id=?', u.owner)[0];
      if (r && r.quota && r.quota - r.spent < delta) return { error: 'quota' };
    }
    const newExp = days === null ? u.exp : days ? Date.now() + days * 864e5 : 0;
    this.sql.exec('UPDATE users SET name=?, lim=?, exp=? WHERE id=?', name || u.name, newLim, newExp, id);
    if (u.owner && delta) this.sql.exec('UPDATE resellers SET spent=MAX(0, spent+?) WHERE id=?', delta, u.owner);
    return { ok: true };
  }
  getLocs() {
    const o = {};
    for (const r of this.rows('SELECT owner, idx, addr, port, fp FROM locs')) {
      if (!o[r.owner]) o[r.owner] = [null, null, null, null];
      if (r.idx >= 0 && r.idx < 4) o[r.owner][r.idx] = { addr: r.addr || '', port: r.port || 443, fp: r.fp || 'chrome' };
    }
    return o;
  }
  setLoc(owner, idx, fields) {
    const l = cleanLoc(fields);
    if (!l) return { error: 'badaddr' };
    const n = Math.max(0, Math.min(3, parseInt(idx) || 0));
    this.sql.exec(
      'INSERT INTO locs(owner,idx,addr,port,fp) VALUES(?,?,?,?,?) ON CONFLICT(owner,idx) DO UPDATE SET addr=excluded.addr, port=excluded.port, fp=excluded.fp',
      owner || '', n, l.addr, l.port, l.fp
    );
    return { ok: true };
  }
  delLoc(owner, idx) {
    this.sql.exec('DELETE FROM locs WHERE owner=? AND idx=?', owner || '', Math.max(0, Math.min(3, parseInt(idx) || 0)));
    return { ok: true };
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
    d.locs = d.locs || {};
    let dirty = false;
    for (const u of d.users) {
      u.owner = u.owner || '';
      u.configs = (u.configs || []).map((c) => {
        if (typeof c === 'string') { dirty = true; return newCfg(c); }
        return c;
      });
      while (u.configs.length < 4) { u.configs.push(newCfg(crypto.randomUUID())); dirty = true; }
    }
    if (dirty) await this.save(d);
    return d;
  }
  save(d) { return this.kv.put('db', JSON.stringify(d)); }
  async listUsers(owner = null) {
    const d = await this.load();
    return owner === null ? d.users : d.users.filter((u) => u.owner === owner);
  }
  async getByToken(t) { return (await this.load()).users.find((u) => u.token === t) || null; }
  mk(d, name, days, gb, configs, count, owner) {
    for (let i = 0; i < count; i++)
      d.users.unshift({
        id: crypto.randomUUID(),
        name: count > 1 ? `${name}-${i + 1}` : name,
        token: crypto.randomUUID().replace(/-/g, ''),
        exp: days ? Date.now() + days * 864e5 : 0,
        lim: Math.round(gb * GB), used: 0, enabled: 1, created: Date.now() + i, owner,
        configs: Array.from({ length: configs }, () => newCfg(crypto.randomUUID())),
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
    if (r.quota && r.quota - r.spent < need) return { error: 'quota' };
    if (r.max_users && d.users.filter((u) => u.owner === rid).length + count > r.max_users) return { error: 'maxusers' };
    this.mk(d, name, days, gb, configs, count, rid);
    r.spent += need;
    await this.save(d);
    return { ok: true };
  }
  async delUser(id, owner = null) {
    const d = await this.load();
    const u = d.users.find((x) => x.id === id);
    if (!u || (owner !== null && u.owner !== owner)) return;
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
    if (!u || (owner !== null && u.owner !== owner)) return;
    u.enabled = 1 - u.enabled;
    await this.save(d);
  }
  async resetUsage(id) {
    const d = await this.load();
    const u = d.users.find((x) => x.id === id);
    if (u) { u.used = 0; await this.save(d); }
  }
  async updateUser(id, owner, name, gb, days) {
    const d = await this.load();
    const u = d.users.find((x) => x.id === id);
    if (!u || (owner !== null && u.owner !== owner)) return { error: 'badinput' };
    const newLim = gb === null ? u.lim : Math.round(gb * GB);
    const delta = newLim - u.lim;
    const r = u.owner ? d.resellers.find((x) => x.id === u.owner) : null;
    if (r && delta > 0 && r.quota && r.quota - r.spent < delta) return { error: 'quota' };
    u.name = name || u.name;
    u.lim = newLim;
    u.exp = days === null ? u.exp : days ? Date.now() + days * 864e5 : 0;
    if (r && delta) r.spent = Math.max(0, r.spent + delta);
    await this.save(d);
    return { ok: true };
  }
  async getLocs() { return (await this.load()).locs; }
  async setLoc(owner, idx, fields) {
    const l = cleanLoc(fields);
    if (!l) return { error: 'badaddr' };
    const d = await this.load();
    const k = owner || '';
    d.locs[k] = d.locs[k] || [null, null, null, null];
    d.locs[k][Math.max(0, Math.min(3, parseInt(idx) || 0))] = l;
    await this.save(d);
    return { ok: true };
  }
  async delLoc(owner, idx) {
    const d = await this.load();
    const k = owner || '';
    if (d.locs[k]) { d.locs[k][Math.max(0, Math.min(3, parseInt(idx) || 0))] = null; await this.save(d); }
    return { ok: true };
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
    delete d.locs[id];
    await this.save(d);
  }
  async allowed() {
    const now = Date.now(), out = [];
    for (const u of (await this.load()).users)
      if (u.enabled && (!u.exp || u.exp > now) && (!u.lim || u.used < u.lim))
        for (const c of u.configs) out.push({ uuid: c.uuid, uid: u.id });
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

const adminCred = (env) => `${env.ADMIN_USER || 'dnwsvipt'}:${env.ADMIN_PASS || '6219861455677624'}`;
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

/* ---------------- متن‌ها و اعداد ---------------- */

const fmtC = (b) => (b >= 1099511627776 ? (b / 1099511627776).toFixed(2) + ' TB' : b >= GB ? (b / GB).toFixed(2) + ' GB' : (b / 1048576).toFixed(1) + ' MB');
const vol = (b) => (b ? fmtC(b) : '∞');
const fmtS = (b) => (b >= 1099511627776 ? (b / 1099511627776).toFixed(1) + 'T' : b >= GB ? (b / GB).toFixed(1) + 'G' : b > 0 ? (b / 1048576).toFixed(0) + 'M' : '—');
const bdi = (s) => `<bdi dir="ltr">${s}</bdi>`;
const t = (fa, en) => `<span class="fa">${fa}</span><span class="en" dir="ltr">${en}</span>`;
const at = (fa, en) => `data-fa="${esc(fa)}" data-en="${esc(en)}"`;

const fmt = (b) => '\u2066' + (b >= GB ? (b / GB).toFixed(2) + ' GB' : (b / 1048576).toFixed(1) + ' MB') + '\u2069';

const dayText = (u) => {
  if (!u.exp) return '∞';
  const d = Math.ceil((u.exp - Date.now()) / 864e5);
  return d <= 0 ? '0' : String(d);
};
const dayLabel = (u) => {
  if (!u.exp) return t('نامحدود', 'Unlimited');
  const d = Math.ceil((u.exp - Date.now()) / 864e5);
  if (d <= 0) return t('تمام شده', 'Expired');
  return `${bdi(d)} ${t('روز', 'days')}`;
};
const fa = (ts) => (ts ? new Date(ts).toLocaleDateString('fa-IR') : '—');
const enDate = (ts) => (ts ? new Date(ts).toLocaleDateString('en-GB') : '—');
const dateText = (ts) => (ts ? t(fa(ts), enDate(ts)) : t('نامحدود', 'Unlimited'));

/* وضعیت: کلید داخلی + برچسب دوزبانه */
const ST = {
  active: ['فعال', 'Active'],
  disabled: ['غیرفعال', 'Disabled'],
  expired: ['منقضی شده', 'Expired'],
  exhausted: ['حجم تمام شده', 'Data used up'],
};
const statusOf = (u) => {
  if (!u.enabled) return 'disabled';
  if (u.exp && u.exp <= Date.now()) return 'expired';
  if (u.lim && u.used >= u.lim) return 'exhausted';
  return 'active';
};
const stText = (k) => t(ST[k][0], ST[k][1]);
const stClass = (k) => (k === 'active' ? 'b-ok' : k === 'disabled' ? 'b-off' : 'b-bad');
const stPlain = (k) => ST[k];

/* نام کانفیگ‌ها (۴ کانفیگ: نام اصلی + آلمان + آمریکا + ترکیه) */
const cfgSize = (b) => (b ? (b >= GB ? (b / GB).toFixed(2) + ' 𝙂𝘽' : (b / 1048576).toFixed(1) + ' 𝙈𝘽') : '∞');
const cfgDays = (u) => (u.exp ? dayText(u) + ' 𝘿' : '∞');
const CFG_FIXED = ['', '🇩🇪 𝙂𝙚𝙧𝙢𝙖𝙣𝙮', '🇺🇸 𝙐𝙎𝘼', '🇹🇷 𝙏𝙪𝙧𝙠𝙚𝙮'];
const CFG_PORTS = [443, 443, 443, 443];
const CFG_TYPES = ['vless'];
const cfgTypeLabel = (v) => 'VLESS';
const cfgOf = (c, i) => typeof c === 'string' ? { uuid: c, name: '', port: CFG_PORTS[i] || 443, type: 'vless', addr: '', fp: 'chrome' } : { uuid: c?.uuid || '', name: c?.name || '', port: Number(c?.port) || CFG_PORTS[i] || 443, type: 'vless', addr: c?.addr || '', fp: c?.fp || 'chrome' };
const cfgRemainingSize = (u) => (!u.lim ? '∞' : cfgSize(Math.max(0, u.lim - u.used)));
const cfgRemainingDays = (u) => (u.exp ? Math.max(0, Math.ceil((u.exp - Date.now()) / 864e5)) + ' 𝘿' : '∞');
const cfgName = (u, i) => {
  const c = cfgOf(u.configs[i] || {}, i);
  if (c.name) return c.name;
  if (i === 0) return `👤 𝙉𝙖𝙢𝙚: ${u.name} | 📊 𝙍𝙚𝙢𝙖𝙞𝙣: ${cfgRemainingSize(u)} | ⏳ 𝙇𝙚𝙛𝙩: ${cfgRemainingDays(u)}`;
  return CFG_FIXED[i] || `👤 ${u.name} · ${i + 1}`;
};

const LOC_NONE = [];
const cfgEff = (u, i, locs) => {
  const c = cfgOf(u.configs[i] || {}, i);
  const L = ((locs && locs[u.owner || '']) || LOC_NONE)[i] || ((locs && locs['']) || LOC_NONE)[i];
  return L ? { ...c, addr: L.addr || '', port: Number(L.port) || 443, fp: L.fp || 'chrome' } : c;
};
const cfgParts = (u, i, locs) => {
  const c = cfgEff(u, i, locs);
  if (c.name) return { t: c.name, s: `${cfgTypeLabel(c.type)} · ${c.addr || 'auto'}:${c.port}` };
  if (i === 0) return { t: `👤 ${u.name}`, s: `📊 ${cfgRemainingSize(u)}  ·  ⏳ ${cfgRemainingDays(u)}` };
  return { t: CFG_FIXED[i] || `👤 ${u.name} · ${i + 1}`, s: `${cfgTypeLabel(c.type)} · ${c.port}` };
};

function buildLinks(env, host, u, locs) {
  const ips = (env.CLEAN_IPS || '').split(',').map((s) => s.trim()).filter(Boolean);
  return u.configs.map((raw, i) => {
    const c = cfgEff(u, i, locs), id = c.uuid;
    const addr = c.addr || ips[i % ips.length] || host;
    const q = new URLSearchParams({ security: 'tls', sni: host, fp: c.fp || 'chrome', type: 'ws', host, path: '/ws' });
    const name = encodeURIComponent(cfgName(u, i));
    if (c.type === 'vmess') {
      const json = { v: '2', ps: cfgName(u, i), add: addr, port: String(c.port), id, aid: '0', scy: 'auto', net: 'ws', type: 'none', host, path: '/ws', tls: 'tls' };
      return `vmess://${b64u(JSON.stringify(json))}`;
    }
    if (c.type === 'trojan') return `trojan://${encodeURIComponent(id)}@${addr}:${c.port}?${q}#${name}`;
    if (c.type === 'shadowsocks') {
      const userinfo = b64u(`chacha20-ietf-poly1305:${id}`);
      return `ss://${userinfo}@${addr}:${c.port}?${new URLSearchParams({ plugin: 'v2ray-plugin;tls;mode=websocket;host=' + host + ';path=/ws' })}#${name}`;
    }
    q.set('encryption', 'none');
    return `vless://${id}@${addr}:${c.port}?${q}#${name}`;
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
    const tp = chunk[p++];
    let host;
    if (tp === 1) {
      host = chunk.subarray(p, p + 4).join('.');
      p += 4;
    } else if (tp === 2) {
      const l = chunk[p++];
      host = dec.decode(chunk.subarray(p, p + l));
      p += l;
    } else if (tp === 3) {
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

/* ---------------- آیکون‌ها ---------------- */

const svg = (d, s = 18) =>
  `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;

const LOGO = `<svg viewBox="0 0 96 34" width="82" height="29" fill="currentColor" aria-hidden="true"><path d="M25 9C18 5 10 3 2 4c7 2 14 4 22 7z"/><path d="M25 13C17 11 9 11 1 13c7 1 15 2 23 3z"/><path d="M25 17C19 18 12 21 6 27c7-3 13-5 19-6z"/><path d="M25 9C18 5 10 3 2 4c7 2 14 4 22 7z" transform="translate(96 0) scale(-1 1)"/><path d="M25 13C17 11 9 11 1 13c7 1 15 2 23 3z" transform="translate(96 0) scale(-1 1)"/><path d="M25 17C19 18 12 21 6 27c7-3 13-5 19-6z" transform="translate(96 0) scale(-1 1)"/><text x="48" y="25" text-anchor="middle" font-family="Inter,Arial,sans-serif" font-weight="800" font-size="23" letter-spacing=".5">dnw</text></svg>`;

const I = {
  menu: svg('<path d="M4 6h16M4 12h16M4 18h16"/>', 20),
  sun: svg('<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'),
  moon: svg('<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>'),
  globe: svg('<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>'),
  dash: svg('<rect x="3" y="3" width="7" height="9" rx="2"/><rect x="14" y="3" width="7" height="5" rx="2"/><rect x="14" y="12" width="7" height="9" rx="2"/><rect x="3" y="16" width="7" height="5" rx="2"/>'),
  users: svg('<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8"/>'),
  user: svg('<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-7 8-7s8 3 8 7"/>'),
  shield: svg('<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>'),
  traffic: svg('<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v7c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12v7c0 1.7 3.6 3 8 3s8-1.3 8-3v-7"/>'),
  volume: svg('<path d="M4 20V10M10 20V4M16 20v-7M22 20V8"/>'),
  clock: svg('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'),
  calendar: svg('<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M16 3v4M8 3v4M3 11h18"/>'),
  card: svg('<rect x="2" y="5" width="20" height="14" rx="3"/><path d="M2 10h20"/>'),
  wallet: svg('<path d="M3 7a2 2 0 0 1 2-2h12v4"/><rect x="3" y="7" width="18" height="12" rx="2"/><path d="M16 13h.01"/>'),
  alert: svg('<circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/>'),
  search: svg('<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>'),
  refresh: svg('<path d="M20 11a8 8 0 0 0-14-4.5L4 9M4 4v5h5M4 13a8 8 0 0 0 14 4.5L20 15M20 20v-5h-5"/>'),
  filter: svg('<path d="M3 5h18l-7 8v6l-4 2v-8z"/>'),
  sort: svg('<path d="M7 4v16M7 4L3 8M7 4l4 4M17 20V4M17 20l-4-4M17 20l4-4"/>'),
  plus: svg('<path d="M12 5v14M5 12h14"/>'),
  copy: svg('<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>', 16),
  link: svg('<path d="M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1"/>', 16),
  eye: svg('<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>', 16),
  power: svg('<path d="M12 3v9M6.4 6.4a8 8 0 1 0 11.2 0"/>', 16),
  trash: svg('<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>', 16),
  reset: svg('<path d="M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5"/>', 16),
  qr: svg('<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3M21 14v.01M14 21h3M21 21v-3"/>', 16),
  out: svg('<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>'),
  key: svg('<circle cx="8" cy="15" r="4"/><path d="M10.8 12.2L20 3M17 6l3 3M15 8l2 2"/>', 16),
  up: svg('<path d="M12 19V5M5 12l7-7 7 7"/>', 14),
  down: svg('<path d="M12 5v14M5 12l7 7 7-7"/>', 14),
  chev: svg('<path d="M6 9l6 6 6-6"/>', 16),
  x: svg('<path d="M6 6l12 12M18 6L6 18"/>', 18),
  android: svg('<path d="M5 16V9a7 7 0 0 1 14 0v7M5 16a2 2 0 0 0 4 0M15 16a2 2 0 0 0 4 0M9 4l-1.5-2M15 4l1.5-2"/>', 16),
  apple: svg('<path d="M16 3c-1.5 0-3 1-3 1s-1.5-1-3-1C7 3 5 6 5 10c0 5 4 11 6 11 1 0 1.5-1 2.5-1s1.5 1 2.5 1c2 0 5-5 5-5s-3-1-3-4c0-2 2-3 2-3s-1-2-4-2z"/>', 16),
  chart: svg('<path d="M3 3v18h18"/><path d="M7 15l4-5 3 3 5-7"/>'),
};

const themeButton = () => `<button class="theme-btn" ${at('تغییر تم', 'Change theme')} data-tt onclick="tgTheme()"><span class="i-moon">${I.moon}</span><span class="i-sun">${I.sun}</span><span class="theme-label"><span class="theme-dark"><span class="fa">شب</span><span class="en">Dark</span></span><span class="theme-light"><span class="fa">روز</span><span class="en">Light</span></span></span></button>`;
const langButton = () => `<button class="lang-btn lb" onclick="tgLang()">فا</button>`;

/* ---------------- استایل ---------------- */

const FONT = `<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Vazirmatn:wght@400;500;600;700;800&display=swap" rel="stylesheet">`;

const baseCss = `
*{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#121214;--card:#1c1c1f;--card2:#252529;--line:#2c2c31;--tx:#f3f3f5;--mut:#8e8e96;--a:#4f8cff;--a2:#2f6fe6;--soft:rgba(79,140,255,.14);--ok:#22c55e;--bad:#ef4444;--warn:#f59e0b;--sh:0 10px 30px rgba(0,0,0,.28);color-scheme:dark}
html[data-theme=light]{--bg:#f1f3f7;--card:#fff;--card2:#f5f6f9;--line:#e4e7ec;--tx:#10131a;--mut:#6b7280;--a:#3b6fe0;--a2:#2d5bc4;--soft:rgba(59,111,224,.11);--sh:0 10px 30px rgba(16,24,40,.06);color-scheme:light}
html{-webkit-text-size-adjust:100%}
body{font-family:Vazirmatn,Inter,'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--tx);min-height:100vh;line-height:1.6;-webkit-font-smoothing:antialiased;transition:background .25s,color .25s}
html[lang=fa] .en{display:none!important}
html[lang=en] .fa{display:none!important}
.en{font-family:Inter,Vazirmatn,sans-serif}
bdi,.ltr{direction:ltr;unicode-bidi:isolate}
.card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:16px;box-shadow:var(--sh)}
button,.btn{font-family:inherit;font-size:14px;font-weight:500;border:0;border-radius:12px;padding:10px 16px;cursor:pointer;color:#fff;background:var(--a);display:inline-flex;align-items:center;justify-content:center;gap:6px;text-decoration:none;white-space:nowrap;transition:transform .12s,filter .2s,background .2s}
button:hover,.btn:hover{filter:brightness(1.08)}
button:active,.btn:active{transform:scale(.97)}
.ghost{background:var(--card2);color:var(--tx);border:1px solid var(--line)}
.danger{background:transparent;color:var(--bad);border:1px solid rgba(239,68,68,.38)}
input{font-family:inherit;font-size:14px;width:100%;padding:11px 13px;border-radius:12px;border:1px solid var(--line);background:var(--card2);color:var(--tx);outline:0;transition:border-color .2s,box-shadow .2s}
input:focus{border-color:var(--a);box-shadow:0 0 0 3px var(--soft)}
input::placeholder{color:var(--mut)}
select{font-family:inherit;font-size:14px;width:100%;padding:11px 13px;border-radius:12px;border:1px solid var(--line);background:var(--card2);color:var(--tx);outline:0}
label{display:block;font-size:12px;color:var(--mut);margin-bottom:6px}
.badge{display:inline-flex;align-items:center;gap:6px;font-size:12px;padding:3px 10px;border-radius:99px;font-weight:600;white-space:nowrap}
.badge:before{content:'';width:7px;height:7px;border-radius:50%;background:currentColor}
.b-ok{background:rgba(34,197,94,.13);color:var(--ok)}
.b-bad{background:rgba(239,68,68,.13);color:var(--bad)}
.b-off{background:rgba(142,142,150,.16);color:var(--mut)}
.bar{height:7px;border-radius:99px;background:var(--card2);border:1px solid var(--line);overflow:hidden}
.bar i{display:block;height:100%;border-radius:99px;background:var(--a);transition:width .6s}
.mut{color:var(--mut);font-size:12px}
.ico{width:34px;height:34px;border-radius:10px;background:var(--soft);color:var(--a);display:inline-grid;place-items:center;flex:none}
.ib{width:42px;height:42px;border-radius:12px;background:var(--card);border:1px solid var(--line);color:var(--tx);display:inline-grid;place-items:center;padding:0}
.ib.sm{width:34px;height:34px;border-radius:10px;font-size:13px;font-weight:700}
.theme-btn{height:42px;min-width:78px;border-radius:12px;background:var(--card);border:1px solid var(--line);color:var(--tx);display:inline-flex;align-items:center;justify-content:center;gap:7px;padding:0 11px;font-size:12px;font-weight:600;box-shadow:none}
.theme-btn svg{width:17px;height:17px;flex:none}
.theme-btn:hover{filter:brightness(1.08)}
.theme-label{line-height:1;white-space:nowrap}
.lang-btn{height:42px;min-width:42px;border-radius:12px;background:var(--card);border:1px solid var(--line);color:var(--tx);display:inline-grid;place-items:center;padding:0 10px;font-size:12px;font-weight:700}
html[data-theme=dark] .i-sun{display:none}
html[data-theme=light] .i-moon{display:none}
html[data-theme=dark] .theme-light{display:none}
html[data-theme=light] .theme-dark{display:none}
.ring{display:block}
.rt{fill:none;stroke:var(--card2);stroke-width:7}
.rv{fill:none;stroke-width:7;stroke-linecap:round;transition:stroke-dasharray .9s ease}
.ringw{position:relative;width:66px;height:66px;flex:none}
.ringw .pc{position:absolute;inset:0;display:grid;place-items:center;font-size:12px;font-weight:700;direction:ltr}
.er{background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.3);color:var(--bad);padding:11px 14px;border-radius:14px;margin-bottom:14px;font-size:14px}
.wn{background:rgba(245,158,11,.1);border:1px solid rgba(245,158,11,.3);color:var(--warn);padding:11px 14px;border-radius:14px;margin-bottom:14px;font-size:14px}
.emp{text-align:center;color:var(--mut);padding:34px 0;font-size:14px}
#toast{position:fixed;bottom:24px;left:50%;transform:translateX(-50%) translateY(90px);background:var(--card);border:1px solid var(--line);box-shadow:var(--sh);padding:10px 20px;border-radius:12px;font-size:14px;transition:.25s;opacity:0;z-index:99;pointer-events:none}
#toast.s{transform:translateX(-50%);opacity:1}
`;

const panelCss = `
.w{max-width:1060px;margin:0 auto;padding:6px 14px 70px}
.top{display:flex;align-items:center;justify-content:space-between;gap:10px;position:sticky;top:0;z-index:20;background:var(--bg);padding:12px 0;border-bottom:1px solid var(--line)}
.tl{display:flex;gap:8px;align-items:center}
.brand{display:flex;align-items:center;gap:10px;color:var(--tx);text-decoration:none}
.brand svg{display:block}
.ph{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;padding:18px 0 16px;border-bottom:1px solid var(--line);margin-bottom:18px}
.ph h1{font-size:22px;font-weight:800;display:flex;align-items:center;gap:8px;line-height:1.4}
.ph p{color:var(--mut);font-size:13px;margin-top:2px}
.qi{width:19px;height:19px;border-radius:50%;border:1.5px solid var(--mut);color:var(--mut);font-size:11px;display:inline-grid;place-items:center;font-weight:700;flex:none}
.sg{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px;margin-bottom:14px}
.st{padding:16px;display:flex;flex-direction:column;gap:12px}
.sth{display:flex;align-items:flex-start;gap:10px;font-size:13.5px;color:var(--tx);font-weight:500;min-width:0}.sth>span:first-child{flex:1;min-width:0;line-height:1.35;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.stv{text-align:start}.stb{display:flex;align-items:flex-end;justify-content:space-between;gap:10px}
.stv{font-family:Inter,sans-serif;font-size:clamp(19px,5.2vw,26px);white-space:nowrap;font-weight:800;line-height:1.15;letter-spacing:-.3px}
.stv small{font-size:14px;font-weight:600;color:var(--mut);margin-left:4px}
.sts{display:flex;align-items:center;gap:12px;font-size:12px;color:var(--mut);flex-wrap:wrap}
.sts b{color:var(--tx);font-weight:600}
.up{color:var(--ok)}.dn{color:var(--a)}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px;margin-bottom:14px}
h2{font-size:15px;font-weight:700;margin-bottom:12px;display:flex;align-items:center;gap:8px}
.bx{margin-bottom:14px}
.nf{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;align-items:end}
.li{display:flex;justify-content:space-between;gap:10px;padding:10px 0;border-bottom:1px solid var(--line);font-size:14px}
.li:last-child{border:0}
.chart{display:flex;gap:8px;height:190px;align-items:stretch}
.cb{flex:1;display:flex;flex-direction:column;align-items:center;gap:6px;min-width:0}
.cb .bw{flex:1;width:100%;display:flex;align-items:flex-end;justify-content:center}
.cb i{display:block;width:100%;max-width:38px;border-radius:10px 10px 4px 4px;background:linear-gradient(180deg,var(--a),var(--a2));opacity:.9}
.cv{font-family:Inter,sans-serif;font-size:10px;color:var(--mut);white-space:nowrap;direction:ltr}
.cb small{font-size:11px;color:var(--mut);direction:ltr}
.tb{display:flex;gap:8px;align-items:center;margin:6px 0 14px;flex-wrap:wrap}
.sr{flex:1;min-width:180px;position:relative}
.sr input{padding-inline-start:38px}
.sr svg{position:absolute;top:50%;inset-inline-start:12px;transform:translateY(-50%);color:var(--mut);pointer-events:none}
.ch{display:flex;gap:6px}
.ch button{padding:8px 13px;font-size:13px;background:var(--card2);border:1px solid var(--line);color:var(--tx)}
.ch .on{background:var(--a);border-color:var(--a);color:#fff}
.cl{display:flex;flex-direction:column;gap:10px}
.row{background:var(--card);border:1px solid var(--line);border-radius:16px;overflow:hidden;box-shadow:var(--sh)}
.r1{display:grid;grid-template-columns:40px 1.4fr 1fr 1fr 24px;align-items:center;gap:12px;padding:14px 16px;cursor:pointer}
.av{width:40px;height:40px;border-radius:12px;background:var(--soft);color:var(--a);display:grid;place-items:center;font-weight:800;font-size:16px}
.nm{min-width:0}
.nm b{display:block;font-size:14px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.nm small{color:var(--mut);font-size:11.5px;display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.stt{display:flex;align-items:center;gap:7px;font-size:12.5px;color:var(--mut)}
.dot{width:9px;height:9px;border-radius:50%;flex:none}
.d-on{background:var(--ok);box-shadow:0 0 0 3px rgba(34,197,94,.16)}
.d-bad{background:var(--bad)}
.d-off{background:#8e8e96}
.us{font-size:13px;text-align:start}.mu{display:none}.l2{display:none;font-size:11.5px;color:var(--mut)}.cfn bdi{font-weight:700;font-size:13px}.cfn small{display:block;font-size:11.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.us small{display:block;color:var(--mut);font-size:11.5px}
.cv{color:var(--mut);transition:transform .25s;display:flex;justify-content:center}
.row.x .cv{transform:rotate(180deg)}
.xp{display:none;padding:0 16px 16px;border-top:1px solid var(--line)}
.row.x .xp{display:block}
.pg{display:grid;grid-template-columns:auto 1fr auto;gap:10px;align-items:center;font-size:12px;color:var(--mut);padding:14px 0 10px}
.cfg{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 0;border-bottom:1px dashed var(--line);font-size:13px}
.cfg:last-child{border:0}
.cfg span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cfg button{padding:6px 11px;font-size:12px}
.acts{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.acts form{display:inline}
.acts button,.acts .btn{padding:8px 13px;font-size:13px}
.ed{display:grid!important;margin:12px 0 4px;padding:12px;border:1px dashed var(--line);border-radius:14px;background:var(--card2)}
[hidden]{display:none!important}
.ef{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap}
.ef input{flex:1;min-width:110px}.ef button{white-space:nowrap;padding:9px 14px}
.ov{position:fixed;inset:0;background:rgba(0,0,0,.55);opacity:0;pointer-events:none;transition:.25s;z-index:40;backdrop-filter:blur(2px)}
.ov.o{opacity:1;pointer-events:auto}
.dr{position:fixed;top:0;bottom:0;left:0;width:282px;max-width:84vw;background:var(--card);border-inline-end:1px solid var(--line);z-index:50;transform:translateX(-110%);transition:transform .3s cubic-bezier(.2,.8,.2,1);display:flex;flex-direction:column;padding:14px;box-shadow:var(--sh)}
.dr.o{transform:none}
.drh{display:flex;align-items:center;gap:10px;padding:4px 2px 14px;border-bottom:1px solid var(--line)}
.drh svg{flex:none;height:24px;width:auto}
.drh small{display:block;color:var(--mut);font-size:11.5px}
.drh .ib{margin-inline-start:auto}
.dr nav{display:flex;flex-direction:column;gap:4px;padding:12px 0;flex:1}
.dr nav a{display:flex;align-items:center;gap:12px;padding:8px 10px;border-radius:12px;color:var(--tx);text-decoration:none;font-size:14px}
.dr nav a:hover{background:var(--card2)}
.dr nav a.on{background:var(--soft);color:var(--a);font-weight:600}
.dr nav a .ico{width:30px;height:30px}
.drt{display:flex;gap:8px;padding-top:12px;border-top:1px solid var(--line)}
.drt .ib{width:100%}
.fab{display:none}
@media (max-width:560px){
 .r1{grid-template-columns:38px 1fr auto 20px;gap:10px;padding:12px}
 .av{width:38px;height:38px}
 .us{display:none}
 .l2{display:block}
 .expd{display:none}
 .ph h1{font-size:19px}
 .ph .btn{padding:9px 13px}
 .stv{font-size:22px}
 .st{padding:14px}
}
@media (max-width:380px){ .stt span.lb{display:none} }
`;

/* ---------------- اسکریپت مشترک ---------------- */

const toastJs = `<div id="toast"></div><script>
var H=document.documentElement;
 function setLang(l){try{localStorage.setItem('dnw-lang',l)}catch(e){}H.lang=l;H.dir=l==='fa'?'rtl':'ltr';
 document.querySelectorAll('[data-ph]').forEach(function(e){e.placeholder=l==='fa'?e.dataset.fa:e.dataset.en});
 document.querySelectorAll('[data-tt]').forEach(function(e){e.title=l==='fa'?e.dataset.fa:e.dataset.en});
 var b=document.querySelectorAll('.lb');b.forEach(function(x){x.textContent=l==='fa'?'EN':'فا'});syncTheme()}
 function syncTheme(){var d=H.getAttribute('data-theme')==='dark';document.querySelectorAll('.theme-label').forEach(function(x){x.querySelectorAll('.theme-dark,.theme-light').forEach(function(y){y.style.display=(d?y.classList.contains('theme-dark'):y.classList.contains('theme-light'))?'':'none'})})}
 function setTheme(t){try{localStorage.setItem('dnw-theme',t)}catch(e){}H.setAttribute('data-theme',t);
 var m=document.getElementById('tc');if(m)m.setAttribute('content',t==='dark'?'#121214':'#f1f3f7');syncTheme()}
function tgLang(){setLang(H.lang==='fa'?'en':'fa')}
function tgTheme(){setTheme(H.getAttribute('data-theme')==='dark'?'light':'dark')}
function isFa(){return H.lang==='fa'}
function toast(t){var e=document.getElementById('toast');if(!e)return;e.textContent=t;e.className='s';clearTimeout(window._t);window._t=setTimeout(function(){e.className=''},1600)}
function cp(t){var ok=function(){toast(isFa()?'کپی شد ✓':'Copied ✓')};var fb=function(){var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();try{document.execCommand('copy')}catch(e){}a.remove();ok()};if(navigator.clipboard){navigator.clipboard.writeText(t).then(ok).catch(fb)}else fb()}
function drw(o){var d=document.getElementById('dr'),v=document.getElementById('ov');if(!d)return;d.classList.toggle('o',o);v.classList.toggle('o',o);document.body.style.overflow=o?'hidden':''}
function qr(url){var m=document.getElementById('qm');m.style.display='flex';var b=document.getElementById('qb');if(b.dataset.d)return;function go(){new QRCode(b,{text:url,width:220,height:220,colorDark:'#000',colorLight:'#fff'});b.dataset.d=1}if(window.QRCode)go();else{var s=document.createElement('script');s.src='https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js';s.onload=go;s.onerror=function(){b.textContent=isFa()?'بارگذاری QR ناموفق بود':'QR failed to load'};document.head.appendChild(s)}}
 document.addEventListener('DOMContentLoaded',function(){setLang(H.lang);syncTheme()});
</script>`;

const qrBox = `<div id="qm" style="position:fixed;inset:0;background:rgba(0,0,0,.72);display:none;align-items:center;justify-content:center;z-index:60" onclick="this.style.display='none'"><div style="background:#fff;padding:16px;border-radius:18px" onclick="event.stopPropagation()"><div id="qb" style="display:grid;place-items:center;min-height:220px;min-width:220px"></div></div></div>`;

/* ---------------- اجزای UI ---------------- */

const ring = (pct, col = 'var(--a)', label = '') => {
  const S = 66, r = (S - 12) / 2, C = 2 * Math.PI * r;
  const p = Math.max(0, Math.min(100, pct));
  return `<div class="ringw"><svg class="ring" width="${S}" height="${S}" viewBox="0 0 ${S} ${S}"><circle class="rt" cx="${S / 2}" cy="${S / 2}" r="${r}"/><circle class="rv" cx="${S / 2}" cy="${S / 2}" r="${r}" stroke="${col}" stroke-dasharray="${((C * p) / 100).toFixed(1)} ${C.toFixed(1)}" transform="rotate(-90 ${S / 2} ${S / 2})"/></svg><span class="pc" style="color:${col}">${label}</span></div>`;
};
const pctCol = (p) => (p > 30 ? 'var(--ok)' : p > 10 ? 'var(--warn)' : 'var(--bad)');

const stat = (icon, faL, enL, value, sub = '', ringHtml = '') =>
  `<div class="card st"><div class="sth"><span>${t(faL, enL)}</span><span class="ico">${icon}</span></div><div class="stb"><div class="stv">${value}</div>${ringHtml}</div>${sub ? `<div class="sts">${sub}</div>` : ''}</div>`;

const li = (a, b) => `<div class="li"><span>${a}</span><span class="mut">${b}</span></div>`;

const ERR = {
  quota: ['سهمیه‌ی حجم کافی نیست.', 'Not enough volume quota.'],
  maxusers: ['به سقف تعداد کاربر رسیده‌اید.', 'User limit reached.'],
  expired: ['حساب نماینده غیرفعال یا منقضی شده است.', 'Reseller account is disabled or expired.'],
  exists: ['این نام کاربری قبلاً ثبت شده است.', 'Username already exists.'],
  badaddr: ['آدرس یا پورت نامعتبر است (فقط حروف انگلیسی، عدد، نقطه و - ؛ پورت ۱ تا ۶۵۵۳۵).', 'Invalid address or port (letters, digits, dot and dash only; port 1-65535).'],
  badinput: ['ورودی نامعتبر است (نام کاربری حداقل ۳ حرف انگلیسی/عدد، رمز حداقل ۴ کاراکتر، حجم بیشتر از صفر).', 'Invalid input (username at least 3 letters/digits, password at least 4 chars, volume above zero).'],
};

function doc(title, inner) {
  return `<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" id="tc" content="#121214"><title>${esc(title)}</title>${FONT}<script>(function(){var h=document.documentElement;try{var l=localStorage.getItem('dnw-lang')||'fa';var t=localStorage.getItem('dnw-theme')||'dark';h.lang=l;h.dir=l==='fa'?'rtl':'ltr';h.setAttribute('data-theme',t)}catch(e){}})();</script><style>${baseCss}${panelCss}</style></head><body>${inner}${toastJs}</body></html>`;
}

function topbar(sess) {
  return `<div class="top"><a class="brand" href="/panel">${LOGO}</a><div class="tl">${themeButton()}${langButton()}<button class="ib" ${at('منو', 'Menu')} data-tt onclick="drw(true)">${I.menu}</button></div></div>`;
}

function drawer(active, sess) {
  const adm = sess.role === 'admin';
  const tabs = [['', 'داشبورد', 'Dashboard', I.dash], ['users', 'کاربران', 'Users', I.users], ['settings', 'تنظیمات کانفیگ', 'Config settings', I.key], ...(adm ? [['resellers', 'نمایندگان', 'Resellers', I.shield]] : [])];
  const who = adm ? t('مدیر ارشد', 'Administrator') : `${esc(sess.r.name)} · ${t('نماینده', 'Reseller')}`;
  return `<div class="ov" id="ov" onclick="drw(false)"></div><aside class="dr" id="dr"><div class="drh">${LOGO}<div><small>${who}</small></div><button class="ib sm" onclick="drw(false)">${I.x}</button></div><nav>${tabs
    .map(([k, f, e, ic]) => `<a class="${active === k ? 'on' : ''}" href="/panel${k ? '/' + k : ''}"><span class="ico">${ic}</span><span>${t(f, e)}</span></a>`)
    .join('')}</nav><div class="drt">${themeButton()}<button class="lang-btn" onclick="tgLang()">${I.globe}</button></div><a class="btn danger" style="margin-top:10px" href="/panel/logout">${I.out}<span>${t('خروج از حساب', 'Log out')}</span></a></aside>`;
}

function ph(faT, enT, faS, enS, action = '') {
  return `<div class="ph"><div><h1>${t(faT, enT)}<span class="qi" title="?">?</span></h1></div>${action}</div>`;
}

function layout(active, sess, body, flash = '', hd = null) {
  return doc('dnw', `<div class="w">${topbar(sess)}${drawer(active, sess)}${hd ? ph(...hd) : ''}${flash}${body}</div>`);
}

/* ---------------- داشبورد ---------------- */

function stats(users) {
  const now = Date.now();
  const s = { total: users.length, active: 0, expired: 0, exhausted: 0, disabled: 0, used: 0, usedLim: 0, alloc: 0, unlimited: 0 };
  for (const u of users) {
    s.used += u.used;
    if (u.lim) { s.alloc += u.lim; s.usedLim += u.used; } else s.unlimited++;
    const st = statusOf(u);
    if (st === 'active') s.active++;
    else if (st === 'expired') s.expired++;
    else if (st === 'exhausted') s.exhausted++;
    else s.disabled++;
  }
  const act = users.filter((u) => statusOf(u) === 'active');
  s.top = [...users].sort((a, b) => b.used - a.used).filter((u) => u.used > 0).slice(0, 5);
  s.near = act
    .filter((u) => (u.exp && u.exp - now <= 3 * 864e5) || (u.lim && u.used / u.lim >= 0.9))
    .sort((a, b) => (a.exp || 9e15) - (b.exp || 9e15))
    .slice(0, 5);
  return s;
}

function dashBody(sess, users, rs, daily) {
  const adm = sess.role === 'admin';
  const st = stats(users);
  const nearRows = st.near
    .map((u) => {
      const d = u.exp ? Math.ceil((u.exp - Date.now()) / 864e5) : null;
      const bits = [];
      if (d !== null && d <= 3) bits.push(d <= 0 ? t('زمان تمام شده', 'expired') : `${bdi(d)} ${t('روز مانده', 'days left')}`);
      if (u.lim && u.used / u.lim >= 0.9) bits.push(`${bdi(Math.round((u.used / u.lim) * 100) + '%')} ${t('مصرف', 'used')}`);
      return li(esc(u.name), bits.join(' · '));
    })
    .join('');
  const topRows = st.top.map((u) => li(esc(u.name), bdi(fmtC(u.used)))).join('');
  const lists = `<div class="two"><div class="card"><h2>${I.chart}${t('بیشترین مصرف', 'Top usage')}</h2>${topRows || `<div class="mut">${t('هنوز مصرفی ثبت نشده', 'No usage yet')}</div>`}</div><div class="card"><h2>${I.alert}${t('نزدیک به اتمام', 'About to expire')}</h2>${nearRows || `<div class="mut">${t('موردی وجود ندارد', 'Nothing here')}</div>`}</div></div>`;

  if (!adm) {
    const r = sess.r;
    const left = Math.max(0, r.quota - r.spent);
    const pct = r.quota ? Math.min(100, Math.round((r.spent / r.quota) * 100)) : 0;
    const stk = rStatus(r);
    const warn = stk !== 'active' ? `<div class="wn">${t('وضعیت حساب شما', 'Your account status:')} «${stText(stk)}»${stk === 'exhausted' ? t('؛ برای افزایش سهمیه با مدیر تماس بگیرید', '; contact admin to increase quota') : ''}</div>` : '';
    const up = r.max_users ? Math.round((st.total / r.max_users) * 100) : 0;
    return (
      warn +
      `<div class="sg">${stat(I.traffic, 'سهمیه‌ی کل', 'Total quota', bdi(vol(r.quota)), '', r.quota ? ring(pct, pctCol(100 - pct), pct + '%') : '')}${stat(I.volume, 'تخصیص‌داده‌شده', 'Allocated', bdi(fmtC(r.spent)), r.quota ? `${bdi(pct)}% ${t('از سهمیه', 'of quota')}` : '')}${stat(I.wallet, 'باقی‌مانده', 'Remaining', bdi(vol(left)))}${stat(I.users, 'کاربران', 'Users', `${bdi(st.total + (r.max_users ? ' / ' + r.max_users : ''))}`, `${bdi(st.active)} ${t('فعال', 'active')}`, r.max_users ? ring(up, up > 90 ? 'var(--bad)' : 'var(--a)', up + '%') : '')}${stat(I.chart, 'مصرف کاربران', 'User usage', bdi(fmtC(st.used)))}${stat(I.calendar, 'انقضای حساب', 'Account expiry', r.exp ? `${bdi(dayText(r))}<small>${t('روز', 'd')}</small>` : '∞', dateText(r.exp))}</div>` +
      lists
    );
  }

  const todayB = (daily.find((x) => x.day === today()) || { bytes: 0 }).bytes;
  const days = [...Array(7)].map((_, i) => {
    const d = new Date(Date.now() - (6 - i) * 864e5);
    const m = daily.find((x) => x.day === d.toISOString().slice(0, 10));
    return { b: m ? m.bytes : 0, l: `${bdi(d.getDate() + '/' + (d.getMonth() + 1))}` };
  });
  const mx = Math.max(1, ...days.map((x) => x.b));
  const chart = `<div class="card bx"><h2>${I.chart}${t('مصرف ۷ روز اخیر', 'Last 7 days usage')}</h2><div class="chart">${days
    .map((x) => `<div class="cb"><span class="cv">${bdi(fmtS(x.b))}</span><div class="bw"><i style="height:${Math.max(2, Math.round((x.b / mx) * 100))}%"></i></div><small>${x.l}</small></div>`)
    .join('')}</div></div>`;
  const pct = st.alloc ? Math.min(100, Math.round((st.usedLim / st.alloc) * 100)) : 0;
  const rsum = [...rs]
    .sort((a, b) => b.used - a.used)
    .slice(0, 5)
    .map((r) => li(esc(r.name), `${bdi(r.users + ' / ' + (r.max_users || '∞'))} ${t('کاربر', 'users')} · ${bdi(fmtC(r.used))} · ${bdi(vol(r.quota ? Math.max(0, r.quota - r.spent) : 0))}`))
    .join('');
  return (
    `<div class="sg">${stat(I.traffic, 'مصرف کل پنل', 'Total panel usage', bdi(fmtC(st.used)), `${bdi(st.total)} ${t('کاربر', 'users')}`, ring(pct, pctCol(100 - pct), pct + '%'))}${stat(I.volume, 'حجم تخصیص‌یافته', 'Allocated volume', bdi(vol(st.alloc)), st.unlimited ? `${bdi(st.unlimited)} ${t('کاربر نامحدود', 'unlimited users')}` : t('مجموع حجم کاربران', 'sum of user volumes'))}${stat(I.calendar, 'مصرف امروز', 'Today usage', bdi(fmtC(todayB)))}${stat(I.users, 'کاربران', 'Users', bdi(st.total), `${bdi(st.active)} ${t('فعال', 'active')}`)}${stat(I.alert, 'منقضی / تمام‌شده', 'Expired / used up', bdi(st.expired + st.exhausted), `${bdi(st.disabled)} ${t('غیرفعال', 'disabled')}`)}${stat(I.shield, 'نمایندگان', 'Resellers', bdi(rs.length))}</div>` +
    chart + lists +
    (rs.length ? `<div class="card bx"><h2>${I.shield}${t('نمایندگان', 'Resellers')}</h2>${rsum}</div>` : '')
  );
}

/* ---------------- کارت کاربر ---------------- */

function userCard(u, origin, sess, rmap, links, locs) {
  const adm = sess.role === 'admin';
  const stk = statusOf(u);
  const unl = !u.lim;
  const pct = unl ? 0 : Math.min(100, Math.round((u.used / u.lim) * 100));
  const sub = `${origin}/sub/${u.token}`;
  const f = (a, cls, label, extra = '') =>
    `<form method="post" action="/panel/${a}" ${extra}><input type="hidden" name="id" value="${u.id}"><button class="${cls}">${label}</button></form>`;
  const own = adm && u.owner && rmap[u.owner] ? `${t('نماینده', 'Reseller')}: ${esc(rmap[u.owner])} · ` : '';
  links = links || [];
  const cfgs = u.configs
    .map((raw, i) => {
      const c = cfgOf(raw, i), p = cfgParts(u, i, locs), real = links[i] || '', fid = `cf-${u.id}-${i}`;
      const opts = CFG_TYPES.map((v) => `<option value="${v}" ${c.type === v ? 'selected' : ''}>${cfgTypeLabel(v)}</option>`).join('');
      return `<div class="cfg"><span class="cfn"><bdi>${esc(p.t)}</bdi>${p.s ? `<small dir="ltr" class="mut">${esc(p.s)}</small>` : ''}</span><span style="display:flex;gap:6px;align-items:center">${real ? `<button class="ghost" data-c="${esc(real)}" onclick="cp(this.dataset.c)">${I.copy}${t('کپی', 'Copy')}</button>` : ''}</span></div>`
    })
    .join('');
  return `<div class="row" data-n="${esc(u.name.toLowerCase())}" data-s="${stk === 'active' ? 'on' : 'off'}" data-u="${u.used}" data-cr="${u.created}">
<div class="r1" onclick="this.parentNode.classList.toggle('x')"><div class="av">${esc([...u.name][0] || '?').toUpperCase()}</div><div class="nm"><b>${esc(u.name)}</b><small class="l1">${bdi(u.configs.length)} ${t('کانفیگ', 'configs')}${own ? ' · ' + own : ''}<span class="expd">${t('انقضا', 'exp')}: ${dateText(u.exp)}</span></small><small class="l2">${bdi(fmtC(u.used))}${unl ? ' / ∞' : ' / ' + bdi(fmtC(u.lim))} · ${dayLabel(u)}</small></div><div class="stt"><span class="dot ${stk === 'active' ? 'd-on' : stk === 'disabled' ? 'd-off' : 'd-bad'}"></span><span class="lb">${stText(stk)}</span></div><div class="us">${bdi(fmtC(u.used))}<small>${unl ? t('نامحدود', 'Unlimited') : bdi('/ ' + fmt(u.lim))} · ${dayLabel(u)}</small></div><span class="cv">${I.chev}</span></div>
<div class="xp"><div class="pg"><span>${bdi(pct + '%')}</span><div class="bar"><i style="width:${pct}%;${unl ? 'opacity:.35' : ''}"></i></div><span>${dayLabel(u)}</span></div>${cfgs}
<div class="acts"><button class="ghost" onclick="var f=this.nextElementSibling;f.hidden=!f.hidden">${I.key}${t('ویرایش اشتراک', 'Edit subscription')}</button><form method="post" action="/panel/edit" class="nf ed" hidden><input type="hidden" name="id" value="${u.id}"><div><label>${t('نام اشتراک', 'Name')}</label><input name="name" value="${esc(u.name)}" required maxlength="40"></div><div><label>${t('حجم (GB)', 'Volume (GB)')}</label><input name="gb" type="number" min="0" step="0.1" value="${(u.lim / GB).toFixed(2)}" dir="ltr"></div><div><label>${t('زمان (روز)', 'Time (days)')}</label><input name="days" type="number" min="0" value="${u.exp ? dayText(u) : 0}" dir="ltr"></div><button>${t('ذخیره', 'Save')}</button></form><button class="ghost" data-c="${sub}" onclick="cp(this.dataset.c)">${I.link}${t('کپی ساب', 'Copy sub')}</button><a class="btn ghost" href="${sub}" target="_blank">${I.eye}${t('صفحه', 'Page')}</a><button class="ghost" data-q="${sub}" onclick="qr(this.dataset.q)">${I.qr}QR</button>${f('toggle', 'ghost', `${I.power}${u.enabled ? t('غیرفعال', 'Disable') : t('فعال', 'Enable')}`)}${adm ? f('reset', 'ghost', `${I.reset}${t('ریست حجم', 'Reset usage')}`) : ''}${f('del', 'danger', `${I.trash}${t('حذف', 'Delete')}`, `data-fa="کاربر حذف شود؟" data-en="Delete this user?" onsubmit="return confirm(isFa()?this.dataset.fa:this.dataset.en)"`)}</div></div></div>`;
}

function userForm(adm, sess) {
  const lim = adm
    ? ''
    : `<p class="mut" style="margin-bottom:12px">${t('سهمیه‌ی باقی‌مانده', 'Remaining quota')}: <b>${vol(Math.max(0, sess.r.quota - sess.r.spent))}</b></p>`;
  const gb = adm ? '10' : '5';
  return `<div class="card bx" id="af"><h2>${I.plus}${t('ساخت کاربر جدید', 'Create user')}</h2>${lim}<form method="post" action="/panel/add" class="nf">
<div><label>${t('نام', 'Name')}</label><input name="name" required ${at('مثلا amir', 'e.g. amir')} data-ph></div>
<div><label>${t('حجم (GB)', 'Volume (GB)')}</label><input name="gb" type="number" min="0" step="0.1" value="${gb}" dir="ltr"></div>
<div><label>${t('زمان (روز)', 'Time (days)')}</label><input name="days" type="number" min="0" value="30" dir="ltr"></div>
<input type="hidden" name="configs" value="4">
<div><label>${t('تعداد کاربر', 'Count')}</label><input name="count" type="number" min="1" max="${adm ? 100 : 50}" value="1" dir="ltr"></div>
<button>${I.plus}${t('ساخت', 'Create')}</button></form></div>`;
}

function usersBody(users, sess, origin, rs, env, locs) {
  const adm = sess.role === 'admin';
  const rmap = {};
  for (const r of rs || []) rmap[r.id] = r.name;
  const st = stats(users);
  const sg = `<div class="sg">${stat(I.users, 'کل کاربران', 'Total users', bdi(st.total))}${stat(I.shield, 'فعال', 'Active', bdi(st.active))}${stat(I.clock, 'منقضی / تمام‌شده', 'Expired / used up', bdi(st.expired + st.exhausted))}${stat(I.power, 'غیرفعال', 'Disabled', bdi(st.disabled))}</div>`;
  const action = `<button class="btn" onclick="var a=document.getElementById('af');a.scrollIntoView({behavior:'smooth',block:'center'});var i=a.querySelector('input');if(i)setTimeout(function(){i.focus()},350)">${I.plus}${t('افزودن کاربر', 'Add user')}</button>`;
  return {
    hd: ['کاربران', 'Users', 'کنترل، بروزرسانی و ترتیب حساب‌های کاربری', 'Control, renew and sort user accounts', action],
    body:
      sg +
      `<div class="tb"><div class="sr">${I.search}<input id="q" ${at('جستجوی کاربر...', 'Search users...')} data-ph oninput="q=this.value.toLowerCase();ap()"></div><div class="ch"><button class="on" onclick="fl('all',this)">${t('همه', 'All')}</button><button onclick="fl('on',this)">${t('فعال', 'Active')}</button><button onclick="fl('off',this)">${t('غیرفعال', 'Inactive')}</button></div><button class="ib" ${at('مرتب‌سازی بر اساس مصرف', 'Sort by usage')} data-tt onclick="srt(this)">${I.sort}</button><button class="ib" ${at('بازخوانی', 'Refresh')} data-tt onclick="location.reload()">${I.refresh}</button></div>` +
      `<div class="cl">${users.map((u) => userCard(u, origin, sess, rmap, buildLinks(env, origin.replace(/^https?:\/\//, ''), u, locs), locs)).join('') || `<div class="card emp">${t('هنوز کاربری ساخته نشده', 'No users yet')}</div>`}</div>` +
      userForm(adm, sess) +
      `<script>var q='',f='all',sd=0;function ap(){document.querySelectorAll('.row').forEach(function(e){var ok=(!q||e.dataset.n.indexOf(q)>-1)&&(f==='all'||e.dataset.s===f);e.style.display=ok?'':'none'})}function fl(k,b){f=k;document.querySelectorAll('.ch button').forEach(function(x){x.className=''});b.className='on';ap()}function srt(){sd=1-sd;var l=document.querySelector('.cl');var a=[].slice.call(l.children).filter(function(x){return x.classList.contains('row')});a.sort(function(x,y){return sd?x.dataset.u-y.dataset.u:y.dataset.u-x.dataset.u});a.forEach(function(x){l.insertBefore(x,l.firstChild)})}</script>`,
  };
}

/* ---------------- تنظیمات کانفیگ ---------------- */

function settingsBody(sess, origin, env, locs) {
  const adm = sess.role === 'admin';
  const owner = adm ? '' : sess.r.id;
  const labels = ['👤 کانفیگ اصلی', '🇩🇪 Germany', '🇺🇸 USA', '🇹🇷 Turkey'];
  const fps = ['chrome', 'firefox', 'safari', 'random'];
  const forms = labels
    .map((label, i) => {
      const own = ((locs && locs[owner]) || [])[i];
      const inh = !own && !adm ? ((locs && locs['']) || [])[i] : null;
      const v = own || inh || { addr: '', port: 443, fp: 'chrome' };
      const tag = own ? '' : ` <span class="mut">(${t('پیش‌فرض', 'default')})</span>`;
      return `<form method="post" action="/panel/config-edit" class="card" style="padding:14px"><input type="hidden" name="idx" value="${i}"><h2 style="margin-bottom:10px">${label}${tag}</h2><div class="nf"><div><label>${t('IP / دامنه این لوکیشن', 'IP / host for this location')}</label><input name="addr" dir="ltr" value="${esc(v.addr)}" ${at('خالی = دامنه‌ی پنل', 'Empty = panel domain')} data-ph></div><div><label>${t('پورت این لوکیشن', 'Port for this location')}</label><input name="port" type="number" min="1" max="65535" value="${v.port}" dir="ltr" list="pl" required></div><div><label>${t('اثر انگشت', 'Fingerprint')}</label><select name="fp" dir="ltr">${fps.map((x) => `<option value="${x}" ${v.fp === x ? 'selected' : ''}>${x[0].toUpperCase() + x.slice(1)}</option>`).join('')}</select></div><button style="grid-column:1/-1">${t('ذخیره و اعمال روی همه‌ی اشتراک‌ها', 'Save and apply to all subscriptions')}</button>${own ? `<button class="ghost" style="grid-column:1/-1" formaction="/panel/config-reset" formnovalidate>${t('بازگشت به پیش‌فرض', 'Reset to default')}</button>` : ''}</div></form>`;
    })
    .join('');
  return {
    hd: ['تنظیمات کانفیگ‌ها', 'Config settings', 'هر ردیف روی همان لوکیشن در همه‌ی اشتراک‌ها (حتی کاربرهای جدید) اعمال می‌شود', 'Each row applies to that location in all subscriptions, including new users', ''],
    body: `<datalist id="pl"><option value="443"><option value="2053"><option value="2083"><option value="2087"><option value="2096"><option value="8443"></datalist><div class="card bx"><div class="wn">${t('تنظیمات هر لوکیشن جداست؛ تغییر ترکیه روی ترکیه اعمال می‌شود و روی بقیه اثری ندارد. نام لوکیشن فقط یک برچسب است. پروتکل این Worker فقط VLESS است. اگر دامنه‌ی خودتان از کلودفلر عبور می‌کند، پورت‌های HTTPS مجاز: 443، 2053، 2083، 2087، 2096، 8443.', 'Each location is configured separately; changing Turkey affects Turkey only. The location name is just a label. This Worker supports VLESS only. If your domain goes through Cloudflare, allowed HTTPS ports: 443, 2053, 2083, 2087, 2096, 8443.')}</div><div class="two" style="margin-bottom:0">${forms}</div></div>`,
  };
}

/* ---------------- نمایندگان ---------------- */

const rStatus = (r) =>
  !r.enabled ? 'disabled' : r.exp && r.exp <= Date.now() ? 'expired' : r.quota && r.spent >= r.quota ? 'exhausted' : 'active';

function resellersBody(rs, origin) {
  const act = rs.filter((r) => rStatus(r) === 'active').length;
  const sg = `<div class="sg">${stat(I.shield, 'کل نمایندگان', 'Total resellers', bdi(rs.length))}${stat(I.users, 'فعال', 'Active', bdi(act))}${stat(I.power, 'غیرفعال', 'Disabled', bdi(rs.filter((r) => !r.enabled).length))}${stat(I.alert, 'منقضی / محدود', 'Expired / limited', bdi(rs.filter((r) => r.enabled && rStatus(r) !== 'active').length))}</div>`;
  const cards = rs
    .map((r) => {
      const stk = rStatus(r);
      const pct = r.quota ? Math.min(100, Math.round((r.spent / r.quota) * 100)) : 0;
      const f = (a, cls, label, extra = '') =>
        `<form method="post" action="/panel/resellers/${a}" ${extra}><input type="hidden" name="id" value="${r.id}"><button class="${cls}">${label}</button></form>`;
      return `<div class="row" data-n="${esc(r.name.toLowerCase())}" data-s="${stk === 'active' ? 'on' : 'off'}"><div class="r1" onclick="this.parentNode.classList.toggle('x')"><div class="av">${esc([...r.name][0] || '?').toUpperCase()}</div><div class="nm"><b>${esc(r.name)}</b><small><bdi>@${esc(r.username)}</bdi> · ${t('انقضا', 'exp')}: ${dateText(r.exp)}</small></div><div class="stt"><span class="dot ${stk === 'active' ? 'd-on' : stk === 'disabled' ? 'd-off' : 'd-bad'}"></span><span class="lb">${stText(stk)}</span></div><div class="us">${bdi(fmtC(r.spent))}<small>${t('از', 'of')} ${bdi(vol(r.quota))} · ${bdi(r.users + ' / ' + (r.max_users || '∞'))} ${t('کاربر', 'users')}</small></div><span class="cv">${I.chev}</span></div>
<div class="xp"><div class="pg"><span>${bdi(pct + '%')}</span><div class="bar"><i style="width:${pct}%"></i></div><span>${t('مصرف واقعی', 'Real usage')}: ${bdi(fmt(r.used))}</span></div>
<form method="post" action="/panel/resellers/edit" class="ef"><input type="hidden" name="id" value="${r.id}"><input name="gb" type="number" min="0" step="0.1" value="${(r.quota / GB).toFixed(2)}" ${at('سهمیه (گیگ)', 'Quota (GB)')} data-tt title dir="ltr"><input name="days" type="number" min="0" placeholder="+ ${t('روز', 'days')}" dir="ltr"><button class="ghost">${t('ذخیره سهمیه / زمان', 'Save quota / time')}</button></form>
<form method="post" action="/panel/resellers/pass" class="ef"><input type="hidden" name="id" value="${r.id}"><input name="p" placeholder="${t('رمز جدید', 'New password')}" minlength="4"><button class="ghost">${I.key}${t('تغییر رمز', 'Change password')}</button></form>
<div class="acts">${f('toggle', 'ghost', `${I.power}${r.enabled ? t('غیرفعال', 'Disable') : t('فعال', 'Enable')}`)}${f('del', 'danger', `${I.trash}${t('حذف', 'Delete')}`, `data-fa="نماینده حذف شود؟ کاربران او به مدیر منتقل می‌شوند." data-en="Delete this reseller? Their users move to admin." onsubmit="return confirm(isFa()?this.dataset.fa:this.dataset.en)"`)}</div></div></div>`;
    })
    .join('');
  const action = `<button class="btn" onclick="var a=document.getElementById('af');a.scrollIntoView({behavior:'smooth',block:'center'})">${I.plus}${t('ساخت نماینده', 'New reseller')}</button>`;
  return {
    hd: ['نمایندگان', 'Resellers', 'مدیریت نمایندگان و سهمیه‌ها', 'Manage resellers and quotas', action],
    body:
      sg +
      `<div class="tb"><div class="sr">${I.search}<input ${at('جستجوی نماینده...', 'Search resellers...')} data-ph oninput="q=this.value.toLowerCase();document.querySelectorAll('.row').forEach(function(e){e.style.display=(!q||e.dataset.n.indexOf(q)>-1)?'':'none'})"></div></div>` +
      `<div class="cl">${cards || `<div class="card emp">${t('هنوز نماینده‌ای ساخته نشده', 'No resellers yet')}</div>`}</div>` +
      `<div class="card bx" id="af" style="margin-top:14px"><h2>${I.plus}${t('ساخت نماینده', 'Create reseller')}</h2><form method="post" action="/panel/resellers/add" class="nf">
<div><label>${t('نام نماینده', 'Name')}</label><input name="name" required></div>
<div><label>${t('نام کاربری', 'Username')}</label><input name="username" required pattern="[A-Za-z0-9_.-]{3,32}" dir="ltr" autocomplete="off"></div>
<div><label>${t('رمز', 'Password')}</label><input name="p" required minlength="4" dir="ltr" autocomplete="new-password"></div>
<div><label>${t('حجم (GB)', 'Volume (GB)')}</label><input name="gb" type="number" min="1" step="1" value="100" required dir="ltr"></div>
<div><label>${t('سقف کاربر', 'User limit')}</label><input name="max" type="number" min="0" value="0" dir="ltr"></div>
<div><label>${t('اعتبار (روز)', 'Validity (days)')}</label><input name="days" type="number" min="0" value="0" dir="ltr"></div>
<button>${t('ساخت نماینده', 'Create reseller')}</button></form></div>`,
  };
}

/* ---------------- صفحه‌ی ورود ---------------- */

const loginPage = (err = '') =>
  doc('dnw · Login', `<div style="max-width:390px;margin:0 auto;padding:0 16px"><div class="tl" style="justify-content:flex-end;padding:14px 0">${themeButton()}${langButton()}</div><div class="card" style="margin-top:6vh;padding:26px"><div style="display:flex;justify-content:center;margin-bottom:24px;color:var(--tx)"><div style="transform:scale(1.5)">${LOGO}</div></div>${err}<form method="post" action="/panel/login"><label>${t('نام کاربری', 'Username')}</label><input name="u" required autocomplete="username" dir="ltr"><div style="height:12px"></div><label>${t('رمز عبور', 'Password')}</label><input type="password" name="p" required autocomplete="current-password" dir="ltr"><div style="height:20px"></div><button style="width:100%;padding:12px">${t('ورود', 'Log in')}</button></form></div></div>`);

/* ---------------- صفحه‌ی ساب (برای کاربر) ---------------- */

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

function subPage(u, links, subUrl, locs) {
  const raw = subUrl + '?raw=1';
  const unl = !u.lim;
  const left = unl ? 0 : Math.max(0, u.lim - u.used);
  const remPct = unl ? 100 : Math.max(0, Math.min(100, Math.round((left / u.lim) * 100)));
  const col = pctCol(remPct);
  const C = 2 * Math.PI * 70;
  const dash = ((C * remPct) / 100).toFixed(1);
  const start = u.created || (u.exp ? u.exp - 30 * 864e5 : 0);
  const tPct = u.exp ? Math.max(0, Math.min(100, Math.round(((u.exp - Date.now()) / Math.max(1, u.exp - start)) * 100))) : 100;
  const daysLeft = u.exp ? Math.ceil((u.exp - Date.now()) / 864e5) : null;
  const stk = statusOf(u);
  const apps = appLinks(raw, u.name);

  let alert = '';
  if (stk !== 'active')
    alert = `<div class="er">${t(`اشتراک شما «${stPlain(stk)[0]}» است. برای تمدید یا افزایش حجم با پشتیبانی تماس بگیرید.`, `Your subscription is "${stPlain(stk)[1]}". Contact support to renew.`)}</div>`;
  else if ((!unl && remPct <= 10) || (daysLeft !== null && daysLeft <= 3))
    alert = `<div class="wn">${t('اشتراک شما رو به پایان است؛ بهتر است زودتر تمدید کنید.', 'Your subscription is almost over; please renew soon.')}</div>`;

  const appRows = (list) =>
    list
      .map(
        (a) => `<div class="cfg"><span><b>${a.n}</b></span><span style="display:flex;gap:10px;align-items:center"><a class="mut" href="${esc(a.s)}" target="_blank" rel="noopener" style="text-decoration:none">${t('نصب', 'Install')}</a><a class="btn" href="${esc(a.u)}">${t('افزودن', 'Add')}</a></span></div>`
      )
      .join('');
  const cfgRows = links
    .map((l, i) => `<div class="cfg"><span class="cfn"><bdi>${esc(cfgParts(u, i, locs).t)}</bdi>${cfgParts(u, i, locs).s ? `<small dir="ltr" class="mut">${esc(cfgParts(u, i, locs).s)}</small>` : ''}</span><button class="ghost" data-c="${esc(l)}" onclick="cp(this.dataset.c)">${I.copy}${t('کپی', 'Copy')}</button></div>`)
    .join('');

  const cell = (ic, faL, enL, val, bar = '') =>
    `<div class="card cell"><div class="sth" style="display:flex;align-items:center;gap:8px;font-size:12px;color:var(--mut);margin-bottom:4px"><span class="ico" style="width:28px;height:28px;border-radius:9px">${ic}</span>${t(faL, enL)}</div><b style="font-size:16px;font-weight:700">${val}</b>${bar}</div>`;

  const inner = `<div style="max-width:470px;margin:0 auto;padding:0 14px 60px">
<div class="tl" style="justify-content:flex-end;padding:14px 0">${themeButton()}${langButton()}</div>
<div class="card hero"><div class="uh"><div class="av">${esc([...u.name][0] || '?').toUpperCase()}</div><div style="min-width:0"><h1 style="font-size:19px;font-weight:800;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(u.name)}</h1><span class="badge ${stClass(stk)}">${stText(stk)}</span></div></div>
<div class="rg"><svg viewBox="0 0 160 160"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#4f8cff"/><stop offset="1" stop-color="#7aa8ff"/></linearGradient></defs><circle class="rt" cx="80" cy="80" r="70" stroke-width="12"/><circle class="rv" cx="80" cy="80" r="70" stroke-width="12" stroke="${col}" stroke-dasharray="${dash} ${C.toFixed(1)}" transform="rotate(-90 80 80)"/></svg><div class="rc"><small>${t('حجم باقی‌مانده', 'Remaining')}</small><b>${unl ? '∞' : bdi(fmtC(left))}</b><span class="mut">${bdi(remPct + '%')}</span></div></div>
<div class="g2">${cell(I.volume, 'حجم کل', 'Total volume', unl ? t('نامحدود', 'Unlimited') : bdi(fmt(u.lim)))}${cell(I.chart, 'مصرف‌شده', 'Used', bdi(fmtC(u.used)))}${cell(I.clock, 'زمان باقی‌مانده', 'Time left', dayLabel(u), `<div class="bar" style="margin-top:8px"><i style="width:${tPct}%"></i></div>`)}${cell(I.calendar, 'تاریخ انقضا', 'Expiry date', dateText(u.exp))}</div>${alert}</div>
<div class="card" style="margin-top:14px"><h2>${I.android}${t('افزودن خودکار به برنامه', 'Auto import')}</h2><div class="ch" style="margin-bottom:6px"><button id="t-android" class="on" onclick="tab('android')">${t('اندروید', 'Android')}</button><button id="t-ios" onclick="tab('ios')">${t('آیفون', 'iPhone')}</button></div><div id="p-android">${appRows(apps.android)}</div><div id="p-ios" style="display:none">${appRows(apps.ios)}</div>
<div class="acts" style="margin-top:6px"><button class="ghost" onclick="cp(SUB)">${I.link}${t('کپی لینک اشتراک', 'Copy sub link')}</button><button class="ghost" onclick="qr(SUB)">${I.qr}${t('کد QR', 'QR code')}</button></div></div>
<div class="card" style="margin-top:14px"><h2>${I.link}${t('کانفیگ‌ها', 'Configs')} (${links.length})</h2>${cfgRows}</div></div>`;

  return doc(esc(u.name), `<style>
.hero{padding:18px}
.uh{display:flex;align-items:center;gap:12px;margin-bottom:6px}
.uh .av{width:48px;height:48px;border-radius:14px;font-size:20px}
.rg{position:relative;width:200px;height:200px;margin:10px auto 12px}
.rg svg{width:100%;height:100%}
.rg .rt{stroke-width:12}
.rc{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.rc b{font-family:Inter;font-size:24px;font-weight:800}.rc small{color:var(--mut);font-size:12px}.rc .mut{direction:ltr}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.cell{padding:12px}
@media (max-width:360px){.g2{grid-template-columns:1fr}}
</style>${inner}${qrBox}<script>var SUB=${JSON.stringify(subUrl)};function tab(k){['android','ios'].forEach(function(x){document.getElementById('p-'+x).style.display=x===k?'':'none';document.getElementById('t-'+x).className=x===k?'on':'ghost'})}var ua=navigator.userAgent;var ios=/iphone|ipad|ipod/i.test(ua)||(/macintosh/i.test(ua)&&navigator.maxTouchPoints>1);tab(ios?'ios':'android');</script>`);
}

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
    const locs = await store(env).getLocs();
    const links = buildLinks(env, url.hostname, u, locs);
    const ua = req.headers.get('user-agent') || '';
    const isApp = /v2ray|hiddify|streisand|shadowrocket|v2box|sing-box|nekobox|clash|happ|foxray|quantumult|surge|loon|stash|karing|okhttp|cfnetwork/i.test(ua);
    const html = (req.headers.get('accept') || '').includes('text/html') && /mozilla/i.test(ua) && !isApp && !url.searchParams.has('raw');
    if (html) return page(subPage(u, links, url.origin + path, locs));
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
    if (u === (env.ADMIN_USER || 'dnwsvipt') && p === (env.ADMIN_PASS || '6219861455677624')) val = 'a..' + (await sign(env, 'a', ''));
    else {
      const r = await store(env).getResellerByUsername(u.toLowerCase());
      if (r && r.enabled && r.pass === (await hashPass(r.username, p))) val = `r.${r.id}.${await sign(env, 'r', r.id, r.pass)}`;
    }
    if (val)
      return new Response(null, {
        status: 302,
        headers: { location: '/panel', 'set-cookie': `dnw=${val}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=2592000` },
      });
    return page(loginPage(`<div class="er" style="text-align:center">${t('نام کاربری یا رمز اشتباه است', 'Wrong username or password')}</div>`), 401);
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
      const configs = 4;
      const count = Math.min(adm ? 100 : 50, Math.max(1, parseInt(f.get('count')) || 1));
      if (adm) await s.addUsers(name, days, gb, configs, count);
      else {
        const r = await s.createByReseller(rid, name, days, gb, configs, count);
        if (r.error) return go('/panel/users', r.error);
      }
      allow.t = 0;
      return go('/panel/users');
    }
    if (path === '/panel/edit') {
      const name = String(f.get('name') || '').trim().slice(0, 40) || null;
      const gbs = String(f.get('gb') ?? '').trim(), dss = String(f.get('days') ?? '').trim();
      const gb = gbs === '' || !Number.isFinite(parseFloat(gbs)) ? null : Math.max(0, parseFloat(gbs));
      const days = dss === '' || !Number.isFinite(parseInt(dss)) ? null : Math.max(0, parseInt(dss));
      const r = await s.updateUser(id, rid, name, gb, days);
      allow.t = 0;
      return go('/panel/users', r && r.error ? r.error : '');
    }
    if (path === '/panel/config-edit') {
      const idx = Math.max(0, Math.min(3, parseInt(f.get('idx')) || 0));
      const r = await s.setLoc(rid || '', idx, { addr: String(f.get('addr') || ''), port: f.get('port'), fp: String(f.get('fp') || 'chrome') });
      allow.t = 0;
      return go('/panel/settings', r && r.error ? r.error : '');
    }
    if (path === '/panel/config-reset') {
      await s.delLoc(rid || '', Math.max(0, Math.min(3, parseInt(f.get('idx')) || 0)));
      return go('/panel/settings');
    }
    if (path === '/panel/del') { await s.delUser(id, rid); allow.t = 0; return go('/panel/users'); }
    if (path === '/panel/toggle') { await s.toggle(id, rid); allow.t = 0; return go('/panel/users'); }
    if (path === '/panel/reset' && adm) { await s.resetUsage(id); allow.t = 0; return go('/panel/users'); }

    if (adm && path.startsWith('/panel/resellers/')) {
      const a = path.slice('/panel/resellers/'.length);
      let err = '';
      if (a === 'add') {
        const name = String(f.get('name') || '').trim().slice(0, 40) || 'reseller';
        const username = String(f.get('username') || '').trim().toLowerCase();
        const pw = String(f.get('p') || '');
        if (!/^[a-z0-9_.-]{3,32}$/.test(username) || pw.length < 4 || username === String(env.ADMIN_USER || 'dnwsvipt').toLowerCase()) err = 'badinput';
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
  const flash = ERR[e] ? `<div class="er">${t(ERR[e][0], ERR[e][1])}</div>` : '';
  const rs = adm ? await s.listResellers() : [];

  if (path === '/panel/users') {
    const ub = usersBody(await s.listUsers(rid), sess, url.origin, rs, env, await s.getLocs());
    return page(layout('users', sess, ub.body, flash, ub.hd));
  }
  if (path === '/panel/settings') {
    const sb = settingsBody(sess, url.origin, env, await s.getLocs());
    return page(layout('settings', sess, sb.body, flash, sb.hd));
  }
  if (path === '/panel/resellers') {
    if (!adm) return go('/panel');
    const rb = resellersBody(rs, url.origin);
    return page(layout('resellers', sess, rb.body, flash, rb.hd));
  }
  const daily = adm ? await s.getDaily() : [];
  return page(layout('', sess, dashBody(sess, await s.listUsers(rid), rs, daily), flash, ['داشبورد', 'Dashboard', 'داشبورد مدیریت پنل', 'Panel management dashboard', `<button class="btn" onclick="drw(true)">${I.menu}${t('عملیات سریع', 'Quick menu')}</button>`]));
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
