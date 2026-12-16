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

const store = (env) => env.STORE.get(env.STORE.idFromName('main'));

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

const fmt = (b) => (b >= GB ? (b / GB).toFixed(2) + ' GB' : (b / 1048576).toFixed(1) + ' MB');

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

/* ---------------- صفحه‌ی ساب (برای کاربر) ---------------- */

function subPage(u, links, subUrl) {
  const unlimited = !u.lim;
  const left = unlimited ? 0 : Math.max(0, u.lim - u.used);
  const pct = unlimited ? 0 : Math.min(100, Math.round((u.used / u.lim) * 100));
  const days = u.exp ? Math.max(0, Math.ceil((u.exp - Date.now()) / 864e5)) : null;
  const st = statusOf(u);
  const ok = st === 'فعال';
  const items = links
    .map((l, i) => `<div class="row"><span>کانفیگ ${i + 1}</span><button data-c="${esc(l)}" onclick="cp(this)">کپی</button></div>`)
    .join('');
  return `<!doctype html><html dir="rtl" lang="fa"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(u.name)}</title>
<style>
body{font-family:tahoma,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}
.w{max-width:480px;margin:auto}
.card{background:#1e293b;border-radius:14px;padding:16px;margin-bottom:14px}
h1{font-size:20px;margin:0 0 4px}
.st{display:inline-block;padding:3px 10px;border-radius:99px;font-size:13px;background:${ok ? '#166534' : '#991b1b'}}
.bar{height:10px;background:#334155;border-radius:99px;overflow:hidden;margin:12px 0}
.bar div{height:100%;width:${pct}%;background:${pct > 85 ? '#dc2626' : '#2563eb'}}
.g{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.g div{background:#0f172a;border-radius:10px;padding:10px;text-align:center}
.g b{display:block;font-size:17px;margin-top:4px}
small{color:#94a3b8}
.row{display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid #334155}
button{padding:8px 14px;border-radius:8px;border:0;background:#2563eb;color:#fff;font-family:inherit;cursor:pointer}
</style>
<div class="w">
<div class="card"><h1>${esc(u.name)}</h1><span class="st">${st}</span>
<div class="bar"><div></div></div>
<div class="g">
<div><small>حجم باقی‌مانده</small><b>${unlimited ? 'نامحدود' : fmt(left)}</b></div>
<div><small>حجم مصرف‌شده</small><b>${fmt(u.used)}</b></div>
<div><small>زمان باقی‌مانده</small><b>${days === null ? 'نامحدود' : days + ' روز'}</b></div>
<div><small>تاریخ انقضا</small><b>${u.exp ? new Date(u.exp).toLocaleDateString('fa-IR') : '—'}</b></div>
</div></div>
<div class="card"><div class="row"><span>لینک اشتراک</span><button data-c="${esc(subUrl)}?raw=1" onclick="cp(this)">کپی</button></div>${items}</div>
</div>
<script>function cp(b){navigator.clipboard.writeText(b.dataset.c);var t=b.textContent;b.textContent='کپی شد';setTimeout(function(){b.textContent=t},1500)}</script></html>`;
}

/* ---------------- پنل مدیریت ---------------- */

const css = `
body{font-family:tahoma,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}
.w{max-width:960px;margin:auto}
h1{font-size:22px}
.card{background:#1e293b;border-radius:12px;padding:14px;margin-bottom:14px}
input,button{padding:9px 12px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-family:inherit}
button{background:#2563eb;border:0;cursor:pointer}
button.r{background:#dc2626}button.g{background:#475569}
table{width:100%;border-collapse:collapse;font-size:14px}
td,th{padding:8px;border-bottom:1px solid #334155;text-align:right;white-space:nowrap}
.tbl{overflow-x:auto}
.off{opacity:.5}
label{font-size:12px;color:#94a3b8;display:block;margin-bottom:3px}
.f{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end}
.f input{width:110px}
`;

function panel(users, origin) {
  const rows = users
    .map((u) => {
      const sub = `${origin}/sub/${u.token}`;
      const exp = u.exp ? new Date(u.exp).toLocaleDateString('fa-IR') : 'نامحدود';
      const vol = `${fmt(u.used)} / ${u.lim ? fmt(u.lim) : 'نامحدود'}`;
      const st = statusOf(u);
      const hid = (a, cls, label, extra = '') =>
        `<form method="post" action="/panel/${a}" style="display:inline" ${extra}><input type="hidden" name="id" value="${u.id}"><button class="${cls}">${label}</button></form>`;
      return `<tr class="${st === 'فعال' ? '' : 'off'}">
<td>${esc(u.name)}</td><td>${vol}</td><td>${exp}</td><td>${u.configs.length}</td><td>${st}</td>
<td><button class="g" onclick="navigator.clipboard.writeText('${sub}?raw=1');this.textContent='کپی شد'">کپی ساب</button>
<a href="${sub}" target="_blank"><button class="g">صفحه</button></a>
${hid('toggle', 'g', u.enabled ? 'غیرفعال' : 'فعال')}
${hid('reset', 'g', 'ریست حجم')}
${hid('del', 'r', 'حذف', `onsubmit="return confirm('حذف شود؟')"`)}</td></tr>`;
    })
    .join('');
  return `<!doctype html><html dir="rtl" lang="fa"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>dnw</title><style>${css}</style>
<div class="w"><h1>پنل dnw — کاربران: ${users.length}</h1>
<div class="card"><form method="post" action="/panel/add" class="f">
<div><label>نام</label><input name="name" required></div>
<div><label>حجم (GB، ۰ = نامحدود)</label><input name="gb" type="number" min="0" step="0.1" value="10"></div>
<div><label>زمان (روز، ۰ = نامحدود)</label><input name="days" type="number" min="0" value="30"></div>
<div><label>کانفیگ در ساب</label><input name="configs" type="number" min="1" max="10" value="1"></div>
<div><label>تعداد کاربر</label><input name="count" type="number" min="1" max="100" value="1"></div>
<button>ساخت</button></form></div>
<div class="card tbl"><table><tr><th>نام</th><th>مصرف / حجم</th><th>انقضا</th><th>کانفیگ</th><th>وضعیت</th><th>عملیات</th></tr>${rows}</table></div></div></html>`;
}

const loginPage = (err = '') =>
  `<!doctype html><html dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>${css}</style>
<div class="w" style="max-width:340px;margin-top:80px"><div class="card"><h1>ورود</h1>${err}
<form method="post" action="/panel/login"><input name="u" placeholder="نام کاربری" style="width:100%;box-sizing:border-box;margin-bottom:10px" required><input type="password" name="p" placeholder="رمز" style="width:100%;box-sizing:border-box;margin-bottom:10px" required><button style="width:100%">ورود</button></form></div></div></html>`;

/* ---------------- مسیریابی ---------------- */

async function main(req, env, ctx) {
    const url = new URL(req.url);
    const path = url.pathname;

    if (path === '/ws' && req.headers.get('Upgrade') === 'websocket') return handleWS(env, ctx);

    if (path.startsWith('/sub/')) {
      const u = await store(env).getByToken(path.slice(5));
      if (!u) return new Response('Not found', { status: 404 });
      const links = buildLinks(env, url.hostname, u);
      const html = (req.headers.get('accept') || '').includes('text/html') && !url.searchParams.has('raw');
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
      return page(loginPage('<p style="color:#f87171">نام کاربری یا رمز اشتباه است</p>'), 401);
    }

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
    if (!env.STORE) {
      return page(
        '<!doctype html><meta charset="utf-8"><body dir="rtl" style="font-family:tahoma;padding:24px">' +
          '<h2>دیتابیس وصل نیست</h2><p>Durable Object با اسم <b>STORE</b> به Worker وصل نشده. ' +
          'کد را با <code>npx wrangler deploy</code> و فایل <code>wrangler.toml</code> دیپلوی کنید، نه با کپی‌کردن در ویرایشگر داشبورد.</p>',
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
