'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 8787;
const DATA = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const PUB = fs.existsSync(path.join(__dirname, 'public')) ? path.join(__dirname, 'public') : __dirname;

let db = { families: {} };
let saveTimer = null;

// Storage: Postgres when DATABASE_URL is set (survives restarts), else a local file.
let pool = null;
if (process.env.DATABASE_URL) {
  const pg = require('pg');
  const cs = process.env.DATABASE_URL.replace(/[?&]channel_binding=require/g, '');
  pool = new pg.Pool({ connectionString: cs, ssl: { rejectUnauthorized: false }, max: 3 });
}

function dbInit() {
  if (!pool) {
    try { db = JSON.parse(fs.readFileSync(DATA, 'utf8')); } catch (e) { }
    return Promise.resolve();
  }
  return pool.query('CREATE TABLE IF NOT EXISTS kv (id int primary key, data text not null, updated_at timestamptz default now())')
    .then(function () { return pool.query('SELECT data FROM kv WHERE id = 1'); })
    .then(function (r) {
      if (r.rows.length) { try { db = JSON.parse(r.rows[0].data); } catch (e) { console.error('parse db', e.message); } }
      console.log('storage: postgres, families=' + Object.keys(db.families || {}).length);
    });
}

function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(function () {
    const payload = JSON.stringify(db);
    if (pool) {
      pool.query('INSERT INTO kv (id, data, updated_at) VALUES (1, $1, now()) ON CONFLICT (id) DO UPDATE SET data = $1, updated_at = now()', [payload])
        .catch(function (e) { console.error('save', e.message); });
      return;
    }
    try { fs.writeFileSync(DATA, payload); } catch (e) { console.error('save', e.message); }
  }, 300);
}

function rid(p) { return p + '_' + crypto.randomBytes(9).toString('hex'); }
function newCode() { return String(Math.floor(100000 + Math.random() * 900000)); }
function now() { return Date.now(); }

function send(res, code, obj, type) {
  const body = Buffer.isBuffer(obj) ? obj : (typeof obj === 'string' ? obj : JSON.stringify(obj));
  res.writeHead(code, { 'Content-Type': type || 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}

function body(req) {
  return new Promise(function (resolve) {
    let s = '';
    req.on('data', function (c) { s += c; if (s.length > 4e6) req.destroy(); });
    req.on('end', function () { try { resolve(s ? JSON.parse(s) : {}); } catch (e) { resolve({}); } });
  });
}

function token(req) {
  const h = req.headers['authorization'] || '';
  return h.startsWith('Bearer ') ? h.slice(7).trim() : '';
}

function byParent(t) {
  for (const id in db.families) if (db.families[id].parentToken === t) return db.families[id];
  return null;
}
function byDevice(t) {
  for (const id in db.families) {
    const f = db.families[id];
    for (const d in f.devices) if (f.devices[d].token === t) return { fam: f, dev: f.devices[d] };
  }
  return null;
}

function defaultPolicy() {
  return {
    version: 1, blockedPackages: [], blockedCategories: [], alwaysAllow: [],
    schedules: [], places: [], webFilter: true, webExtra: [], dailyLimit: 0
  };
}

function labelOf(fam, pkg) {
  for (const id in fam.devices) {
    const apps = fam.devices[id].apps || [];
    for (let i = 0; i < apps.length; i++) if (apps[i].pkg === pkg) return apps[i].label || pkg;
  }
  return pkg;
}

function feed(fam, devId, kind, text) {
  fam.feed.unshift({ id: rid('ev'), deviceId: devId, kind: kind, text: text, ts: now() });
  if (fam.feed.length > 200) fam.feed.length = 200;
}

const server = http.createServer(async function (req, res) {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  try {
    if (p === '/health') return send(res, 200, { ok: true, families: Object.keys(db.families).length });

    // ---------- parent: create family ----------
    if (p === '/api/v1/family' && req.method === 'POST') {
      const b = await body(req);
      const id = rid('fam');
      const fam = {
        id: id, parentToken: rid('pt'), code: newCode(), createdAt: now(),
        childName: (b.childName || '').toString().slice(0, 40),
        policy: defaultPolicy(), devices: {}, commands: [], feed: []
      };
      db.families[id] = fam; save();
      return send(res, 200, { familyId: id, parentToken: fam.parentToken, code: fam.code, policy: fam.policy });
    }

    // ---------- device: pair ----------
    if (p === '/api/v1/pair' && req.method === 'POST') {
      const b = await body(req);
      const c = (b.code || '').toString().trim();
      let fam = null;
      for (const id in db.families) if (db.families[id].code === c) fam = db.families[id];
      if (!fam) return send(res, 404, { error: 'كود الربط غلط' });
      const dev = {
        id: rid('dev'), token: rid('dt'), name: (b.deviceName || 'تليفون').toString().slice(0, 40),
        model: (b.model || '').toString(), android: (b.android || '').toString(),
        lastSeen: now(), battery: -1, online: true,
        usage: [], calls: [], apps: [], locHistory: [], usageHistory: {}
      };
      fam.devices[dev.id] = dev;
      feed(fam, dev.id, 'pair', 'تم ربط تليفون: ' + dev.name);
      save();
      return send(res, 200, { deviceId: dev.id, deviceToken: dev.token, familyId: fam.id });
    }

    // ---------- device: sync ----------
    if (p === '/api/v1/sync' && req.method === 'POST') {
      const hit = byDevice(token(req));
      if (!hit) return send(res, 401, { error: 'unauthorized' });
      const fam = hit.fam, dev = hit.dev;
      const b = await body(req);
      dev.lastSeen = now(); dev.online = true;
      if (typeof b.battery === 'number') dev.battery = b.battery;
      if (Array.isArray(b.usage)) {
        dev.usage = b.usage;
        const day = new Date().toISOString().slice(0, 10);
        let total = 0;
        for (let i = 0; i < b.usage.length; i++) total += b.usage[i].minutes || 0;
        dev.usageHistory[day] = total;
      }
      if (Array.isArray(b.calls)) dev.calls = b.calls;
      if (Array.isArray(b.apps)) dev.apps = b.apps;
      if (b.location && typeof b.location.lat === 'number') {
        dev.location = { lat: b.location.lat, lon: b.location.lon, ts: b.location.ts || now() };
      }
      if (Array.isArray(b.locs)) {
        for (let i = 0; i < b.locs.length; i++) {
          dev.locHistory.push({ lat: b.locs[i].lat, lon: b.locs[i].lon, ts: b.locs[i].ts });
        }
        if (dev.locHistory.length > 800) dev.locHistory = dev.locHistory.slice(-800);
      }
      if (Array.isArray(b.events)) {
        for (let i = 0; i < b.events.length; i++) {
          const e = b.events[i];
          if (e.kind === 'arrival') feed(fam, dev.id, 'arrival', 'وصل ' + (dev.name || '') + ' لـ ' + e.payload);
          else if (e.kind === 'departure') feed(fam, dev.id, 'departure', 'خرج ' + (dev.name || '') + ' من ' + e.payload);
          else if (e.kind === 'blocked') feed(fam, dev.id, 'blocked', 'حاول يفتح ' + labelOf(fam, e.payload) + ' وهو مقفول');
          else if (e.kind === 'admin_off') feed(fam, dev.id, 'admin_off', 'انتبه: حماية المسح اتوقفت على تليفون ' + (dev.name || ''));
        }
      }
      const cmds = fam.commands.filter(function (c) { return c.deviceId === dev.id && !c.done; });
      save();
      return send(res, 200, { policy: fam.policy, commands: cmds, serverTime: now() });
    }

    // ---------- device: ack ----------
    if (p === '/api/v1/ack' && req.method === 'POST') {
      const hit = byDevice(token(req));
      if (!hit) return send(res, 401, { error: 'unauthorized' });
      const b = await body(req);
      const ids = b.ids || [];
      for (let i = 0; i < hit.fam.commands.length; i++) {
        if (ids.indexOf(hit.fam.commands[i].id) >= 0) hit.fam.commands[i].done = true;
      }
      hit.fam.commands = hit.fam.commands.filter(function (c) { return !c.done; }).slice(-100);
      save();
      return send(res, 200, { ok: true });
    }

    // ---------- parent: dashboard ----------
    if (p === '/api/v1/dashboard' && req.method === 'GET') {
      const fam = byParent(token(req));
      if (!fam) return send(res, 401, { error: 'unauthorized' });
      const devices = [];
      for (const id in fam.devices) {
        const d = fam.devices[id];
        devices.push({
          id: d.id, name: d.name, model: d.model, android: d.android, lastSeen: d.lastSeen,
          online: now() - d.lastSeen < 180000, battery: d.battery, usage: d.usage, calls: d.calls,
          apps: d.apps, location: d.location, locHistory: (d.locHistory || []).slice(-40),
          usageHistory: d.usageHistory || {}
        });
      }
      return send(res, 200, {
        familyId: fam.id, code: fam.code, policy: fam.policy, devices: devices,
        feed: fam.feed.slice(0, 60), serverTime: now()
      });
    }

    // ---------- parent: policy ----------
    if (p === '/api/v1/policy' && req.method === 'POST') {
      const fam = byParent(token(req));
      if (!fam) return send(res, 401, { error: 'unauthorized' });
      const b = await body(req);
      const cur = fam.policy || defaultPolicy();
      const next = {
        version: (cur.version || 0) + 1,
        blockedPackages: Array.isArray(b.blockedPackages) ? b.blockedPackages : cur.blockedPackages,
        blockedCategories: Array.isArray(b.blockedCategories) ? b.blockedCategories : cur.blockedCategories,
        alwaysAllow: Array.isArray(b.alwaysAllow) ? b.alwaysAllow : cur.alwaysAllow,
        schedules: Array.isArray(b.schedules) ? b.schedules : cur.schedules,
        places: Array.isArray(b.places) ? b.places : cur.places,
        webFilter: typeof b.webFilter === 'boolean' ? b.webFilter : cur.webFilter,
        webExtra: Array.isArray(b.webExtra) ? b.webExtra : cur.webExtra,
        dailyLimit: typeof b.dailyLimit === 'number' ? b.dailyLimit : cur.dailyLimit
      };
      fam.policy = next; save();
      return send(res, 200, { policy: next });
    }

    // ---------- parent: command ----------
    if (p === '/api/v1/command' && req.method === 'POST') {
      const fam = byParent(token(req));
      if (!fam) return send(res, 401, { error: 'unauthorized' });
      const b = await body(req);
      const targets = b.deviceId ? [b.deviceId] : Object.keys(fam.devices);
      for (let i = 0; i < targets.length; i++) {
        fam.commands.push({ id: rid('cmd'), deviceId: targets[i], type: b.type || 'notify', payload: b.payload || {}, ts: now(), done: false });
      }
      save();
      return send(res, 200, { ok: true, queued: targets.length });
    }

    // ---------- parent: regenerate pairing code ----------
    if (p === '/api/v1/code' && req.method === 'POST') {
      const fam = byParent(token(req));
      if (!fam) return send(res, 401, { error: 'unauthorized' });
      fam.code = newCode(); save();
      return send(res, 200, { code: fam.code });
    }

    // ---------- static ----------
    if (req.method === 'GET') {
      const file = p === '/' ? '/index.html' : p;
      if (path.extname(file) === '.html' && file.indexOf('..') < 0) {
        const full = path.join(PUB, file);
        if (fs.existsSync(full) && fs.statSync(full).isFile()) {
          return send(res, 200, fs.readFileSync(full), 'text/html; charset=utf-8');
        }
      }
    }

    send(res, 404, { error: 'not found' });
  } catch (e) {
    console.error(e);
    send(res, 500, { error: 'server error' });
  }
});

dbInit().then(function () {
  server.listen(PORT, function () { console.log('rafiq server on ' + PORT + (pool ? ' [postgres]' : ' [file]')); });
}).catch(function (e) {
  console.error('db init failed: ' + e.message);
  server.listen(PORT, function () { console.log('rafiq server on ' + PORT + ' [no persistence]'); });
});
