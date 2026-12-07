require('dotenv').config();

const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');
const { XMLParser } = require('fast-xml-parser');
const { validateUpstream } = require('./lib/netsafe');
const { parseM3U, detectStreamType } = require('./lib/m3u');
const { upstreamFetch, upstreamMode, setProxyConfig, getProxyConfig, proxyConfigured } = require('./lib/upstream');
const { rewriteMpd } = require('./lib/dash');
const { SegmentCache } = require('./lib/segcache');
const { parseXmltvDate, asArray, textOf } = require('./lib/xmltv');
const { db, getSetting, setSetting } = require('./database');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const JWT_SECRET = process.env.JWT_SECRET || '';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '12h';
const BCRYPT_ROUNDS = Math.min(15, Math.max(10, Number(process.env.BCRYPT_ROUNDS || 12)));
const MAX_M3U_BYTES = Number(process.env.MAX_M3U_BYTES || 50 * 1024 * 1024);
const MAX_EPG_BYTES = Number(process.env.MAX_EPG_BYTES || 100 * 1024 * 1024);
const MAX_SEGMENT_BYTES = Number(process.env.MAX_SEGMENT_BYTES || 25 * 1024 * 1024);
const MAX_CHANNELS = Number(process.env.MAX_CHANNELS || 20000);
const APP_VERSION = '3.1.0';
const PROXY_CACHE_MB = Math.max(0, Number(process.env.PROXY_CACHE_MB || 64));
const DEFAULT_UA = process.env.UPSTREAM_USER_AGENT || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 NovaIPTV/3.0';
const AUTO_REFRESH_HOURS = Math.max(0, Number(process.env.AUTO_REFRESH_HOURS || 0));
const AUDIT_RETENTION_DAYS = Math.max(1, Number(process.env.AUDIT_RETENTION_DAYS || 90));
const DUMMY_HASH = bcrypt.hashSync('nova-dummy-password', 10);
const ASSET_TTL = Math.max(10, Number(process.env.PROXY_ASSET_TTL_MINUTES || 180)) * 60 * 1000;
const HOST_ALLOWLIST = (process.env.UPSTREAM_HOST_ALLOWLIST || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
const proxyAssets = new Map();
const assetIndex = new Map(); // user|channel|url -> asset id (canlı manifestlerde tekrar üretimi önler)
const xmlParser = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: '@_', textNodeName: '#text', parseTagValue: false, trimValues: true });

if (JWT_SECRET.length < 32 || JWT_SECRET.includes('BURAYA_')) {
  console.error('HATA: .env dosyasında JWT_SECRET en az 32 karakterlik rastgele bir değer olmalıdır.');
  process.exit(1);
}

app.disable('x-powered-by');
if (process.env.TRUST_PROXY === '1') app.set('trust proxy', 1);
// Düz HTTP (IP:port) kurulumlarında tarayıcı CSS/JS'i https'e yükseltmeye çalışıp siteyi bozmasın.
// HTTPS arkasında çalışıyorsanız .env içinde FORCE_HTTPS=1 yapın.
const FORCE_HTTPS = process.env.FORCE_HTTPS === '1';
app.use(helmet({
  hsts: FORCE_HTTPS,
  crossOriginOpenerPolicy: FORCE_HTTPS ? undefined : false,
  originAgentCluster: FORCE_HTTPS ? undefined : false,
  crossOriginResourcePolicy: { policy: 'cross-origin' },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      workerSrc: ["'self'", 'blob:'],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:', 'blob:', 'https:', 'http:'],
      mediaSrc: ["'self'", 'blob:'],
      connectSrc: ["'self'", 'blob:'],
      fontSrc: ["'self'", 'data:'],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: FORCE_HTTPS ? [] : null
    }
  }
}));
app.use(express.json({ limit: '1mb' }));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const registerLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });
const importLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 6, standardHeaders: true, legacyHeaders: false });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false });
const proxyLimiter = rateLimit({ windowMs: 60 * 1000, limit: 900, standardHeaders: true, legacyHeaders: false });

const statements = {
  userByName: db.prepare('SELECT * FROM users WHERE username=?'),
  userById: db.prepare('SELECT id,username,role,is_approved,is_active,token_version FROM users WHERE id=?'),
  channelById: db.prepare('SELECT * FROM channels WHERE id=?'),
  safeChannels: db.prepare(`
    SELECT c.id,c.name,c.logo,c.group_title,c.tvg_id,
      EXISTS(SELECT 1 FROM favorites f WHERE f.user_id=@uid AND f.channel_id=c.id) AS is_favorite,
      (SELECT p.title FROM epg_programs p WHERE p.channel_id=c.id AND p.start_at<=@now AND p.stop_at>@now ORDER BY p.start_at LIMIT 1) AS now_title,
      (SELECT p.start_at FROM epg_programs p WHERE p.channel_id=c.id AND p.start_at<=@now AND p.stop_at>@now ORDER BY p.start_at LIMIT 1) AS now_start,
      (SELECT p.stop_at FROM epg_programs p WHERE p.channel_id=c.id AND p.start_at<=@now AND p.stop_at>@now ORDER BY p.start_at LIMIT 1) AS now_stop,
      (SELECT p.title FROM epg_programs p WHERE p.channel_id=c.id AND p.start_at>@now ORDER BY p.start_at LIMIT 1) AS next_title
    FROM channels c ORDER BY c.group_title COLLATE NOCASE,c.name COLLATE NOCASE
  `)
};

function logAction(req, action, details = '') {
  try {
    db.prepare('INSERT INTO audit_logs(actor_id,actor_name,action,details,ip) VALUES(?,?,?,?,?)')
      .run(req.user?.id || null, req.user?.username || 'system', action, String(details).slice(0, 1000), req.ip || '');
  } catch (e) { console.error('Audit log error:', e.message); }
}
function issueToken(user) {
  return jwt.sign(
    { sub: user.id, username: user.username, role: user.role, ver: user.token_version || 0 },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN, issuer: 'nova-iptv', audience: 'nova-iptv-web' }
  );
}
function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const bearer = header.startsWith('Bearer ') ? header.slice(7) : '';
  const token = bearer || String(req.query.token || '');
  if (!token || token.length > 4096) return res.status(401).json({ error: 'Oturum gerekli.' });
  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: 'nova-iptv', audience: 'nova-iptv-web' });
    const user = statements.userById.get(payload.sub);
    if (!user || !user.is_active || !user.is_approved || Number(payload.ver || 0) !== user.token_version) {
      return res.status(403).json({ error: 'Hesap erişimi kapalı veya oturum iptal edilmiş.' });
    }
    req.user = user;
    req.token = token;
    next();
  } catch {
    return res.status(401).json({ error: 'Oturum geçersiz veya süresi dolmuş.' });
  }
}
function adminOnly(req, res, next) {
  if (req.user?.role !== 'admin') return res.status(403).json({ error: 'Bu işlem için yönetici yetkisi gerekiyor.' });
  next();
}
const validateHost = url => validateUpstream(url, HOST_ALLOWLIST);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const cleanHeader = v => String(v).replace(/[^\x20-\x7e]/g, '').slice(0, 1500);
function upstreamHeaders(channel, extra = {}) {
  const h = { 'user-agent': cleanHeader(channel?.user_agent || DEFAULT_UA), accept: '*/*', ...extra };
  if (channel?.referer) {
    h.referer = cleanHeader(channel.referer);
    try { h.origin = new URL(channel.referer).origin; } catch {}
  }
  return h;
}
// ───────────── Engel aşma profilleri (User-Agent / Referer / IPv4 / proxy) ─────────────
const UA = {
  chrome: DEFAULT_UA, vlc: 'VLC/3.0.20 LibVLC/3.0.20', exoplayer: 'ExoPlayerLib/2.19.1', kodi: 'Kodi/21.0 (Linux; Android 13) Android/13 Version/21.0-Git:20240101',
  smarters: 'IPTVSmartersPro', okhttp: 'okhttp/4.12.0', lavf: 'Lavf/60.16.100'
};
const UA_NAME = Object.fromEntries(Object.entries(UA).map(([k, v]) => [v, k]));
const hostProfiles = new Map();           // host -> { ua, kind, referer, at, label }
const negCooldown = new Map();            // host -> son başarısız müzakere zamanı
const cookieJar = new Map();              // host -> { at, cookies: Map }
const PROFILE_TTL = 6 * 3600 * 1000;
const hostOf = u => { try { return new URL(u).host; } catch { return ''; } };
const isBlockStatus = s => [401, 403, 406, 407, 429, 451, 458, 503, 520, 521, 522, 523].includes(s);
const uaLocked = headers => (headers['user-agent'] || '') !== DEFAULT_UA;
const profileLabel = p => `${UA_NAME[p.ua] || (p.ua === DEFAULT_UA ? 'chrome' : 'özel')} · ${{ auto: 'otomatik', direct: 'doğrudan', v4: 'IPv4', proxy: 'proxy' }[p.kind]}${p.referer ? ' · referer' : ''}`;
function storeCookies(host, response) {
  try {
    const list = response.headers.getSetCookie?.() || [];
    if (!list.length) return;
    const jar = cookieJar.get(host) || { cookies: new Map() };
    for (const c of list) { const [pair] = c.split(';'); const eq = pair.indexOf('='); if (eq > 0) jar.cookies.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim()); }
    jar.at = Date.now(); cookieJar.set(host, jar);
    if (cookieJar.size > 500) cookieJar.delete(cookieJar.keys().next().value);
  } catch {}
}
const cookieFor = host => { const j = cookieJar.get(host); return j && j.at > Date.now() - 30 * 60000 ? [...j.cookies].map(([k, v]) => `${k}=${v}`).join('; ') : ''; };
function withProfile(host, base) {
  const headers = { ...base }; let kind = 'auto';
  const lp = hostProfiles.get(host);
  if (lp && lp.at > Date.now() - PROFILE_TTL) {
    if (!uaLocked(base)) headers['user-agent'] = lp.ua;
    if (lp.referer && !headers.referer) { headers.referer = lp.referer; try { headers.origin = new URL(lp.referer).origin; } catch {} }
    kind = lp.kind;
  }
  const ck = cookieFor(host); if (ck && !headers.cookie) headers.cookie = ck;
  return { headers, kind };
}
function candidateProfiles(url, base) {
  const locked = uaLocked(base); const self = (() => { try { return new URL(url).origin + '/'; } catch { return ''; } })();
  const uas = locked ? [base['user-agent']] : [UA.chrome, UA.vlc, UA.exoplayer, UA.kodi, UA.smarters, UA.okhttp];
  const list = [];
  for (const ua of uas) list.push({ ua, kind: 'auto', referer: '' });
  if (self) for (const ua of uas.slice(0, 2)) list.push({ ua, kind: 'auto', referer: self });
  for (const ua of uas.slice(0, 2)) list.push({ ua, kind: 'v4', referer: '' });
  if (proxyConfigured()) for (const ua of uas.slice(0, 2)) { list.push({ ua, kind: 'proxy', referer: '' }); if (self) list.push({ ua, kind: 'proxy', referer: self }); }
  list.push({ ua: uas[0], kind: 'direct', referer: '' });
  const seen = new Set();
  return list.filter(p => { const k = `${p.ua}|${p.kind}|${p.referer}`; if (seen.has(k)) return false; seen.add(k); return true; });
}
async function tryProfile(url, fetchOptions, base, prof, outer, timeoutMs = 8000) {
  const headers = { ...base };
  if (!uaLocked(base)) headers['user-agent'] = prof.ua;
  if (prof.referer) { headers.referer = prof.referer; try { headers.origin = new URL(prof.referer).origin; } catch {} }
  const ac = new AbortController(); if (outer) { if (outer.aborted) ac.abort(); else outer.addEventListener('abort', () => ac.abort(), { once: true }); }
  const timer = setTimeout(() => ac.abort(new Error('timeout')), timeoutMs);
  try { return await upstreamFetch(url, { ...fetchOptions, headers, redirect: 'manual', signal: ac.signal }, prof.kind); }
  finally { clearTimeout(timer); }
}
const okStatus = s => (s >= 200 && s < 300) || [206, 301, 302, 303, 307, 308].includes(s);
async function negotiate(url, fetchOptions, base, host, outer) {
  const last = negCooldown.get(host); if (last && last > Date.now() - 60000) return null;
  for (const prof of candidateProfiles(url, base).slice(0, 14)) {
    if (outer?.aborted) return null;
    try {
      const r = await tryProfile(url, fetchOptions, base, prof, outer);
      if (okStatus(r.status)) {
        hostProfiles.set(host, { ...prof, at: Date.now(), label: profileLabel(prof) });
        console.log(`Engel aşıldı [${host}]: ${profileLabel(prof)}`);
        return r;
      }
      try { await r.body?.cancel(); } catch {}
    } catch { if (outer?.aborted) return null; }
  }
  negCooldown.set(host, Date.now());
  return null;
}
const NET_HINT = {
  ENOTFOUND: 'DNS çözülemedi', EAI_AGAIN: 'DNS çözülemedi', ECONNREFUSED: 'bağlantı reddedildi', ECONNRESET: 'bağlantı sunucu tarafından kesildi',
  ETIMEDOUT: 'bağlantı zaman aşımına uğradı', UND_ERR_CONNECT_TIMEOUT: 'bağlantı zaman aşımına uğradı', ENETUNREACH: 'ağ erişilemez', TimeoutError: 'istek zaman aşımına uğradı', UND_ERR_SOCKET: 'bağlantı koptu'
};
const BLOCK_ADVICE = ' Sağlayıcı bu sunucunun IP\'sini veya isteği engelliyor olabilir: Yönetim → Ayarlar → Proxy bölümünden "Bağlantı tanı" aracını çalıştırın veya bir proxy tanımlayın.';
function friendlyError(url, err) {
  const c = err.cause || {}; const reason = (err.name === 'AbortError' || /timeout/i.test(err.message)) ? 'TimeoutError' : (c.code || c.message || err.message);
  console.error('safeFetch hatası:', url, reason);
  return new Error(`${hostOf(url) || url} adresine bağlanılamadı: ${NET_HINT[reason] || reason}.${['ECONNRESET', 'TimeoutError', 'ETIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT', 'ECONNREFUSED'].includes(reason) ? BLOCK_ADVICE : ''}`);
}
const httpMsg = status => `Yayın kaynağı HTTP ${status} yanıtı verdi.${[401, 403, 407, 429, 451].includes(status) ? BLOCK_ADVICE : ''}`;

async function attemptOnce(url, fetchOptions, headers, kind, timeoutMs, outer) {
  const ac = new AbortController();
  if (outer) { if (outer.aborted) ac.abort(); else outer.addEventListener('abort', () => ac.abort(), { once: true }); } // istemci kapanınca upstream de kapanır
  const timer = setTimeout(() => ac.abort(new Error('timeout')), timeoutMs); // yalnızca başlıklar gelene kadar
  try { return await upstreamFetch(url, { ...fetchOptions, headers, redirect: 'manual', signal: ac.signal }, kind); }
  finally { clearTimeout(timer); }
}
async function safeFetch(input, options = {}, maxRedirects = 5) {
  const { timeoutMs = 20000, retries = 1, signal: outer, noNegotiate = false, ...fetchOptions } = options;
  const base = { ...(fetchOptions.headers || {}) };
  let current = input;
  for (let i = 0; i <= maxRedirects; i++) {
    await validateHost(current);
    const host = hostOf(current); const { headers, kind } = withProfile(host, base);
    let response = null, error = null;
    for (let a = 0; ; a++) {
      try { response = await attemptOnce(current, fetchOptions, headers, kind, timeoutMs, outer); error = null; }
      catch (e) { if (outer?.aborted) throw e; error = e; response = null; }
      if (response && response.status >= 502 && response.status <= 504 && a < retries) { try { await response.body?.cancel(); } catch {} await sleep(250); continue; }
      if (error && a < retries) { await sleep(250); continue; }
      break;
    }
    if (!noNegotiate && !outer?.aborted && (error || isBlockStatus(response.status))) {
      if (response) { try { await response.body?.cancel(); } catch {} }
      const found = await negotiate(current, fetchOptions, base, host, outer);
      if (found) { response = found; error = null; }
      else if (!error) { /* engel sürüyor: son yanıtı yeniden al ki çağıran HTTP durumunu görsün */ try { response = await attemptOnce(current, fetchOptions, headers, kind, timeoutMs, outer); } catch (e) { error = e; } }
    }
    if (error) throw friendlyError(current, error);
    storeCookies(host, response);
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get('location');
      if (!location) return response;
      try { await response.body?.cancel(); } catch {}
      if (i === maxRedirects) throw new Error('Çok fazla yönlendirme.');
      current = new URL(location, current).toString();
      continue;
    }
    try { Object.defineProperty(response, 'finalUrl', { value: current }); } catch {}
    return response;
  }
  throw new Error('Kaynağa ulaşılamadı.');
}
// Panelden "Bağlantı tanı": tüm profilleri dener, sonucu tablo olarak döndürür.
async function diagnose(url, extraHeaders = {}) {
  await validateHost(url);
  const base = { 'user-agent': DEFAULT_UA, accept: '*/*', ...extraHeaders };
  const profiles = candidateProfiles(url, base).slice(0, 16); const rows = new Array(profiles.length);
  let next = 0;
  const worker = async () => {
    while (next < profiles.length) {
      const idx = next++; const prof = profiles[idx]; const t0 = Date.now(); const row = { profile: prof, label: profileLabel(prof) };
      try {
        const r = await tryProfile(url, { method: 'GET' }, base, prof, null, 9000);
        const ct = r.headers.get('content-type') || ''; let sniff = '';
        try { const rd = r.body?.getReader(); if (rd) { const { value } = await rd.read(); sniff = Buffer.from(value || []).toString('utf8', 0, 200); await rd.cancel(); } } catch {}
        const html = /^\s*<(!doctype|html)/i.test(sniff);
        Object.assign(row, { status: r.status, ok: okStatus(r.status) && !html, ct, server: r.headers.get('server') || '', ms: Date.now() - t0,
          note: html ? 'HTML engel/hata sayfası döndü' : r.status === 403 ? 'Erişim reddedildi' : r.status === 401 ? 'Yetki gerekli' : r.status === 429 ? 'İstek sınırı' : r.status === 451 ? 'Yasal engel' : '' });
      } catch (e) { const c = e.cause || {}; Object.assign(row, { status: 0, ok: false, ms: Date.now() - t0, note: NET_HINT[c.code || e.name] || c.code || c.message || e.message }); }
      rows[idx] = row;
    }
  };
  await Promise.all(Array.from({ length: 4 }, worker));
  return rows;
}
async function readLimited(response, maxBytes, message) {
  const declared = Number(response.headers.get('content-length') || 0);
  if (declared > maxBytes) throw new Error(message);
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(message);
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  return Buffer.concat(chunks).toString('utf8');
}
function channelKey(c) {
  return `${String(c.name).toLocaleLowerCase('tr-TR').trim()}|${String(c.group_title).toLocaleLowerCase('tr-TR').trim()}`;
}
function importChannels(channels, { merge = false } = {}) {
  const tx = db.transaction(items => {
    const old = db.prepare('SELECT id,name,group_title FROM channels').all();
    const pools = new Map();
    for (const row of old) {
      const key = channelKey(row);
      if (!pools.has(key)) pools.set(key, []);
      pools.get(key).push(row.id);
    }
    const used = [];
    const insert = db.prepare(`INSERT INTO channels(name,logo,group_title,url,tvg_id,tvg_name,stream_type,user_agent,referer,drm_type,drm_key,license_url,updated_at)
      VALUES(@name,@logo,@group_title,@url,@tvg_id,@tvg_name,@stream_type,@user_agent,@referer,@drm_type,@drm_key,@license_url,datetime('now'))`);
    // Elle girilen UA/Referer/DRM/tür bilgileri, yeni listede boşsa korunur.
    const update = db.prepare(`UPDATE channels SET name=@name,logo=@logo,group_title=@group_title,url=@url,
      tvg_id=@tvg_id,tvg_name=@tvg_name,
      stream_type=CASE WHEN @stream_type!='auto' THEN @stream_type ELSE stream_type END,
      user_agent=CASE WHEN @user_agent!='' THEN @user_agent ELSE user_agent END,
      referer=CASE WHEN @referer!='' THEN @referer ELSE referer END,
      drm_type=CASE WHEN @drm_type!='' THEN @drm_type ELSE drm_type END,
      drm_key=CASE WHEN @drm_key!='' THEN @drm_key ELSE drm_key END,
      license_url=CASE WHEN @license_url!='' THEN @license_url ELSE license_url END,
      updated_at=datetime('now') WHERE id=@id`);
    for (const c of items) {
      const pool = pools.get(channelKey(c));
      const id = pool?.shift();
      if (id) { update.run({ ...c, id }); used.push(id); }
      else used.push(Number(insert.run(c).lastInsertRowid));
    }
    if (!merge) {
      const keep = new Set(used);
      for (const row of old) if (!keep.has(row.id)) db.prepare('DELETE FROM channels WHERE id=?').run(row.id);
    }
    db.prepare('DELETE FROM epg_programs WHERE channel_id NOT IN (SELECT id FROM channels)').run();
  });
  tx(channels);
}
function createProxyAsset(url, channelId, userId, kind = 'file') {
  const key = `${userId}|${channelId}|${kind}|${url}`;
  const existing = assetIndex.get(key);
  if (existing && proxyAssets.get(existing)?.expiresAt > Date.now() + 60000) return existing;
  const id = crypto.randomBytes(24).toString('hex');
  proxyAssets.set(id, { url, channelId, userId, key, kind, expiresAt: Date.now() + ASSET_TTL });
  assetIndex.set(key, id);
  return id;
}
// Token yalnızca başlık gönderemeyen yerel HLS oynatıcılar (Safari) için URL'ye eklenir.
function proxyUrl(id, token) {
  return token ? `/api/proxy/${id}?token=${encodeURIComponent(token)}` : `/api/proxy/${id}`;
}
function rewriteManifest(body, baseUrl, channelId, userId, token) {
  return body.split(/\r?\n/).map(line => {
    const trimmed = line.trim();
    if (!trimmed) return line;
    if (trimmed.startsWith('#')) {
      return line.replace(/URI=(["'])(.*?)\1/gi, (_all, quote, uri) => {
        if (/^(data:|skd:)/i.test(uri)) return `URI=${quote}${uri}${quote}`;
        const absolute = new URL(uri, baseUrl).toString();
        const assetId = createProxyAsset(absolute, channelId, userId);
        return `URI=${quote}${proxyUrl(assetId, token)}${quote}`;
      });
    }
    const absolute = new URL(trimmed, baseUrl).toString();
    const assetId = createProxyAsset(absolute, channelId, userId);
    return proxyUrl(assetId, token);
  }).join('\n');
}
function isManifestResponse(response, sourceUrl) {
  const type = response.headers.get('content-type') || '';
  return /mpegurl|vnd\.apple\.mpegurl/i.test(type) || /\.m3u8(?:$|\?)/i.test(sourceUrl);
}
function publicChannel(row) {
  return {
    id: row.id, name: row.name, logo: row.logo, group_title: row.group_title,
    tvg_id: row.tvg_id, is_favorite: Boolean(row.is_favorite),
    now_title: row.now_title || null, next_title: row.next_title || null,
    now_start: row.now_start || null, now_stop: row.now_stop || null
  };
}
// Token sadece sorgu parametresiyle gelmişse manifestlere eklenir.
const urlTokenOf = req => (req.query.token && req.query.token === req.token ? req.token : '');

// Tema dosyasını statik kökten açıkça sun: ters proxy/alt dizin kurulumlarında da CSS yolu nettir.
app.get('/css/style.css', (_req, res) => {
  res.setHeader('Content-Type', 'text/css; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache');
  res.sendFile(path.join(__dirname, 'public', 'css', 'style.css'));
});
// Oynatıcı kütüphaneleri npm paketlerinden yerel olarak sunulur (CDN'e bağımlılık yok).
const vendor = (route, rel) => app.use(route, express.static(path.join(__dirname, 'node_modules', rel), { maxAge: '7d', index: false }));
vendor('/vendor/hls', 'hls.js/dist');
vendor('/vendor/dash', 'dashjs/dist');
vendor('/vendor/mpegts', 'mpegts.js/dist');
app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'], index: false, fallthrough: true }));

app.use(/^\/api\/(?!proxy\/|stream\/).*/, apiLimiter);
app.get('/api/health', (_req, res) => res.json({
  ok: true, app: 'Nova IPTV', version: APP_VERSION,
  installed: getSetting.get('is_installed')?.value === 'true',
  uptime: Math.floor(process.uptime())
}));

app.post('/api/auth/register', registerLimiter, async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const hasUsers = db.prepare('SELECT COUNT(*) AS n FROM users').get().n > 0;
    if (hasUsers && getSetting.get('registration_mode')?.value === 'closed') return res.status(403).json({ error: 'Yeni üyelik alımı şu anda kapalı.' });
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) return res.status(400).json({ error: 'Kullanıcı adı 3-32 karakter olmalı; harf, rakam, _, . ve - kullanılabilir.' });
    if (password.length < 10 || password.length > 128) return res.status(400).json({ error: 'Şifre en az 10, en fazla 128 karakter olmalı.' });
    if (statements.userByName.get(username)) return res.status(409).json({ error: 'Bu kullanıcı adı zaten kullanılıyor.' });
    const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    // İlk admin kararını ve INSERT işlemini aynı senkron transaction içinde yap:
    // eşzamanlı ilk kayıt isteklerinin iki admin oluşturmasını önler.
    const createUser = db.transaction(() => {
      const first = db.prepare('SELECT COUNT(*) AS n FROM users').get().n === 0;
      const role = first ? 'admin' : 'user';
      const approved = first || getSetting.get('registration_mode')?.value === 'auto' ? 1 : 0;
      const result = db.prepare('INSERT INTO users(username,password,role,is_approved) VALUES(?,?,?,?)')
        .run(username, hash, role, approved);
      return { user: { id: Number(result.lastInsertRowid), username, role, is_approved: approved, is_active: 1, token_version: 0 }, first };
    });
    const created = createUser();
    const user = created.user;
    logAction({ user, ip: req.ip }, 'auth.register', `Yeni hesap: ${username}`);
    if (!created.first && !user.is_approved) return res.status(201).json({ pending: true, message: 'Kayıt başarılı. Yönetici onayı bekleniyor.' });
    res.status(201).json({ token: issueToken(user), user, message: created.first ? 'İlk yönetici hesabı oluşturuldu.' : 'Hesabınız oluşturuldu.' });
  } catch (e) {
    if (String(e.code).startsWith('SQLITE_CONSTRAINT')) return res.status(409).json({ error: 'Bu kullanıcı adı zaten kullanılıyor.' });
    console.error(e);
    res.status(500).json({ error: 'Kayıt sırasında hata oluştu.' });
  }
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  const user = statements.userByName.get(username);
  const passwordOk = await bcrypt.compare(password, user ? user.password : DUMMY_HASH);
  if (!user || !passwordOk) return res.status(401).json({ error: 'Kullanıcı adı veya şifre hatalı.' });
  if (!user.is_active) return res.status(403).json({ error: 'Hesabınız devre dışı bırakılmış.' });
  if (!user.is_approved) return res.status(403).json({ error: 'Hesabınız henüz yönetici tarafından onaylanmadı.' });
  db.prepare("UPDATE users SET last_login_at=datetime('now') WHERE id=?").run(user.id);
  logAction({ user, ip: req.ip }, 'auth.login', 'Başarılı giriş');
  const safeUser = statements.userById.get(user.id);
  res.json({ token: issueToken(safeUser), user: safeUser });
});

app.get('/api/public/config', (_req, res) => res.json({
  siteName: getSetting.get('site_name')?.value || 'Nova IPTV',
  registrationMode: getSetting.get('registration_mode')?.value || 'approval',
  hasUsers: db.prepare('SELECT COUNT(*) AS n FROM users').get().n > 0,
  version: APP_VERSION
}));
app.get('/api/auth/me', auth, (req, res) => res.json({
  siteName: getSetting.get('site_name')?.value || 'Nova IPTV',
  announcement: getSetting.get('announcement')?.value || '',
  version: APP_VERSION,
  user: { id: req.user.id, username: req.user.username, role: req.user.role },
  installed: getSetting.get('is_installed')?.value === 'true',
  setupRequired: getSetting.get('is_installed')?.value !== 'true'
}));

app.post('/api/auth/change-password', auth, async (req, res) => {
  const current = String(req.body.currentPassword || '');
  const next = String(req.body.newPassword || '');
  const row = db.prepare('SELECT password FROM users WHERE id=?').get(req.user.id);
  if (!row || !(await bcrypt.compare(current, row.password))) return res.status(400).json({ error: 'Mevcut şifre hatalı.' });
  if (next.length < 10 || next.length > 128) return res.status(400).json({ error: 'Yeni şifre 10-128 karakter olmalı.' });
  const hash = await bcrypt.hash(next, BCRYPT_ROUNDS);
  db.prepare('UPDATE users SET password=?,token_version=token_version+1 WHERE id=?').run(hash, req.user.id);
  logAction(req, 'account.password_changed');
  res.json({ message: 'Şifre güncellendi. Güvenlik için yeniden giriş yapmalısınız.' });
});

app.get('/api/channels', auth, (req, res) => {
  const q = String(req.query.q || '').trim().slice(0, 100).toLocaleLowerCase('tr-TR');
  const group = String(req.query.group || '').trim().slice(0, 120);
  const favoriteOnly = req.query.favorites === '1';
  const rows = statements.safeChannels.all({ uid: req.user.id, now: new Date().toISOString() }).filter(row =>
    (!q || `${row.name} ${row.group_title} ${row.tvg_id}`.toLocaleLowerCase('tr-TR').includes(q)) &&
    (!group || row.group_title === group) &&
    (!favoriteOnly || row.is_favorite)
  );
  res.json({
    channels: rows.map(publicChannel),
    groups: [...new Set(rows.map(r => r.group_title))].sort((a,b) => a.localeCompare(b, 'tr')),
    total: rows.length,
    installed: getSetting.get('is_installed')?.value === 'true'
  });
});

app.get('/api/channels/:id/guide', auth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || !statements.channelById.get(id)) return res.status(404).json({ error: 'Kanal bulunamadı.' });
  const programs = db.prepare(`SELECT title,description,category,start_at,stop_at FROM epg_programs
    WHERE channel_id=? AND stop_at>? ORDER BY start_at LIMIT 24`).all(id, new Date().toISOString());
  res.json({ programs });
});

app.post('/api/favorites/:channelId', auth, (req, res) => {
  const id = Number(req.params.channelId);
  if (!Number.isInteger(id) || !statements.channelById.get(id)) return res.status(404).json({ error: 'Kanal bulunamadı.' });
  const exists = db.prepare('SELECT 1 FROM favorites WHERE user_id=? AND channel_id=?').get(req.user.id, id);
  if (exists) db.prepare('DELETE FROM favorites WHERE user_id=? AND channel_id=?').run(req.user.id, id);
  else db.prepare('INSERT OR IGNORE INTO favorites(user_id,channel_id) VALUES(?,?)').run(req.user.id, id);
  res.json({ is_favorite: !exists });
});

app.post('/api/history/:channelId', auth, (req, res) => {
  const id = Number(req.params.channelId);
  if (!Number.isInteger(id) || !statements.channelById.get(id)) return res.status(404).json({ error: 'Kanal bulunamadı.' });
  db.prepare(`INSERT INTO watch_history(user_id,channel_id,watched_at) VALUES(?,?,datetime('now'))
    ON CONFLICT(user_id,channel_id) DO UPDATE SET watched_at=datetime('now')`).run(req.user.id, id);
  res.json({ ok: true });
});
app.get('/api/history', auth, (req, res) => {
  const rows = db.prepare(`SELECT c.id,c.name,c.logo,c.group_title,h.watched_at
    FROM watch_history h JOIN channels c ON c.id=h.channel_id
    WHERE h.user_id=? ORDER BY h.watched_at DESC LIMIT 30`).all(req.user.id);
  res.json({ history: rows });
});

async function fetchTextSource(url, maxBytes, label) {
  const response = await safeFetch(url, { headers: { 'user-agent': DEFAULT_UA, accept: '*/*' } });
  if (!response.ok) throw new Error(`${label} kaynağı HTTP ${response.status} yanıtı verdi.${[401, 403, 407, 429, 451].includes(response.status) ? BLOCK_ADVICE : ''}`);
  return readLimited(response, maxBytes, `${label} dosyası boyut sınırını aşıyor.`);
}
function ingestPlaylistText(textBody, { merge = false, sourceUrl = '' } = {}) {
  if (!textBody.trimStart().startsWith('#EXTM3U')) throw new Error(/^\s*<(!doctype|html)/i.test(textBody) ? 'Kaynak M3U yerine bir HTML sayfası döndürdü (engel veya hata sayfası olabilir).' + BLOCK_ADVICE : 'Kaynak geçerli bir M3U listesi değil (#EXTM3U ile başlamalı).');
  const channels = parseM3U(textBody, MAX_CHANNELS);
  if (!channels.length) throw new Error('M3U içinde aktarılabilir kanal bulunamadı.');
  importChannels(channels, { merge });
  setSetting.run('is_installed', 'true');
  setSetting.run('last_import_at', new Date().toISOString());
  setSetting.run('channel_count', String(db.prepare('SELECT COUNT(*) n FROM channels').get().n));
  if (sourceUrl) setSetting.run('playlist_url', sourceUrl);
  return channels.length;
}
async function importPlaylist(sourceUrl, opts = {}) {
  if (!sourceUrl) throw new Error('M3U URL zorunludur.');
  const textBody = await fetchTextSource(sourceUrl, MAX_M3U_BYTES, 'M3U');
  return ingestPlaylistText(textBody, { ...opts, sourceUrl });
}
app.post('/api/setup/import', auth, adminOnly, importLimiter, async (req, res) => {
  if (getSetting.get('is_installed')?.value === 'true') return res.status(409).json({ error: 'İlk kurulum zaten tamamlandı. Güncelleme için admin panelini kullanın.' });
  try {
    const count = await importPlaylist(String(req.body.url || '').trim());
    logAction(req, 'playlist.initial_import', `${count} kanal`);
    res.json({ message: 'İlk kurulum tamamlandı.', count });
  } catch (e) { res.status(400).json({ error: e.message || 'M3U içe aktarılamadı.' }); }
});
app.post('/api/admin/import', auth, adminOnly, importLimiter, async (req, res) => {
  try {
    const count = await importPlaylist(String(req.body.url || '').trim(), { merge: req.body.merge === true });
    logAction(req, 'playlist.updated', `${count} kanal${req.body.merge ? ' (ekleme)' : ''}`);
    res.json({ message: 'Kanal listesi güncellendi.', count });
  } catch (e) { res.status(400).json({ error: e.message || 'M3U içe aktarılamadı.' }); }
});
// Dosya yükleme / yapıştırma: sunucu IP'si engelli olsa bile liste içe aktarılabilir.
app.post('/api/admin/import/upload', auth, adminOnly, importLimiter, express.text({ type: () => true, limit: MAX_M3U_BYTES }), (req, res) => {
  try {
    const text = typeof req.body === 'string' ? req.body : '';
    const count = ingestPlaylistText(text, { merge: req.query.merge === '1' });
    logAction(req, 'playlist.uploaded', `${count} kanal${req.query.merge === '1' ? ' (ekleme)' : ''}`);
    res.json({ message: 'Dosyadan içe aktarıldı.', count });
  } catch (e) { res.status(400).json({ error: e.message || 'M3U içe aktarılamadı.' }); }
});
app.post('/api/admin/reset', auth, adminOnly, (_req, res) => {
  const tx = db.transaction(() => {
    db.prepare('DELETE FROM watch_history').run();
    db.prepare('DELETE FROM favorites').run();
    db.prepare('DELETE FROM epg_programs').run();
    db.prepare('DELETE FROM channels').run();
    setSetting.run('is_installed', 'false');
    setSetting.run('channel_count', '0');
  });
  tx();
  proxyAssets.clear(); assetIndex.clear(); segCache.clear();
  logAction(_req, 'playlist.reset');
  res.json({ message: 'Kanal listesi sıfırlandı.' });
});

async function importEpg(url) {
  const xml = await fetchTextSource(url, MAX_EPG_BYTES, 'XMLTV');
  const parsed = xmlParser.parse(xml);
  const tv = parsed.tv || parsed;
  const programs = asArray(tv.programme);
  const channels = db.prepare('SELECT id,name,tvg_id,tvg_name FROM channels').all();
  const lower = v => String(v || '').toLocaleLowerCase('tr-TR');
  const byTvg = new Map(channels.filter(c => c.tvg_id).map(c => [c.tvg_id, c.id]));
  const byName = new Map();
  for (const c of channels) { byName.set(lower(c.name), c.id); if (c.tvg_name) byName.set(lower(c.tvg_name), c.id); }
  // XMLTV <channel><display-name> ile ek eşleştirme
  const displayToId = new Map();
  for (const node of asArray(tv.channel)) {
    const xmlId = String(node['@_id'] || '');
    const target = byTvg.get(xmlId) || byName.get(lower(xmlId));
    for (const dn of asArray(node['display-name'])) {
      const name = lower(typeof dn === 'object' ? dn['#text'] : dn);
      if (name && !displayToId.has(name)) displayToId.set(name, target || byName.get(name));
    }
  }
  const cutoff = new Date(Date.now() - 6 * 3600 * 1000).toISOString();
  const rows = [];
  for (const p of programs) {
    const ref = String(p['@_channel'] || '');
    const channelId = byTvg.get(ref) || byName.get(lower(ref)) || displayToId.get(lower(ref));
    if (!channelId) continue;
    const title = textOf(p.title, 300);
    if (!title) continue;
    const start = parseXmltvDate(p['@_start']);
    const stop = parseXmltvDate(p['@_stop']);
    if (!start || !stop || stop <= start || stop < cutoff) continue;
    rows.push({ channel_id: channelId, title, description: textOf(p.desc, 2000), start_at: start, stop_at: stop, category: textOf(p.category, 100) });
  }
  if (!rows.length) throw new Error('XMLTV içeriğinde eşleşen program bulunamadı. M3U tvg-id değerlerini kontrol edin.');
  db.transaction(items => {
    db.prepare('DELETE FROM epg_programs').run();
    const insert = db.prepare(`INSERT OR IGNORE INTO epg_programs(channel_id,title,description,start_at,stop_at,category)
      VALUES(@channel_id,@title,@description,@start_at,@stop_at,@category)`);
    for (const row of items) insert.run(row);
  })(rows);
  setSetting.run('epg_last_import_at', new Date().toISOString());
  setSetting.run('epg_program_count', String(rows.length));
  setSetting.run('epg_url', url);
  return rows.length;
}
app.post('/api/admin/epg/import', auth, adminOnly, importLimiter, async (req, res) => {
  try {
    const count = await importEpg(String(req.body.url || '').trim());
    logAction(req, 'epg.imported', `${count} program`);
    res.json({ message: 'EPG başarıyla içe aktarıldı.', count });
  } catch (e) { res.status(400).json({ error: e.message || 'EPG içe aktarılamadı.' }); }
});

// ───────────────────────── Canlı izleyici takibi ve proxy istatistikleri ─────────────────────────
const segCache = new SegmentCache({ maxBytes: PROXY_CACHE_MB * 1024 * 1024, ttlMs: 30000 });
const proxyStats = { bytes: 0, requests: 0, errors: 0 };
const viewers = new Map(); // userId -> Map(channelId -> { since, lastSeen, type, username })
const VIEW_WINDOW = 30000;
function touchViewer(user, channelId, type) {
  let m = viewers.get(user.id);
  if (!m) { m = new Map(); viewers.set(user.id, m); }
  const cur = m.get(channelId);
  if (cur) { cur.lastSeen = Date.now(); if (type) cur.type = type; }
  else m.set(channelId, { since: Date.now(), lastSeen: Date.now(), type: type || '', username: user.username });
}
function activeChannelsOf(userId, exceptChannel) {
  const m = viewers.get(userId); if (!m) return 0;
  let n = 0;
  for (const [cid, v] of m) if (cid !== exceptChannel && v.lastSeen > Date.now() - VIEW_WINDOW) n++;
  return n;
}
function overStreamLimit(user, channelId) {
  const max = Number(getSetting.get('max_streams_per_user')?.value || 0);
  return max > 0 && user.role !== 'admin' && activeChannelsOf(user.id, channelId) >= max;
}
function listViewers() {
  const out = []; const names = new Map();
  for (const [uid, m] of viewers) {
    for (const [cid, v] of m) {
      if (v.lastSeen < Date.now() - VIEW_WINDOW) { m.delete(cid); continue; }
      if (!names.has(cid)) names.set(cid, statements.channelById.get(cid)?.name || `#${cid}`);
      out.push({ user_id: uid, username: v.username, channel_id: cid, channel: names.get(cid), type: v.type, since: new Date(v.since).toISOString(), seconds: Math.floor((Date.now() - v.since) / 1000) });
    }
    if (!m.size) viewers.delete(uid);
  }
  return out.sort((a, b) => b.seconds - a.seconds);
}
setInterval(() => { listViewers(); segCache.prune(); }, 60000).unref();

// ───────────────────────── Yayın türü tespiti ─────────────────────────
const typeCache = new Map();
async function sniffStreamType(channel) {
  const ac = new AbortController();
  try {
    const r = await safeFetch(channel.url, { headers: upstreamHeaders(channel, { range: 'bytes=0-2047' }), timeoutMs: 12000, signal: ac.signal });
    const ct = (r.headers.get('content-type') || '').toLowerCase();
    if (!r.ok && r.status !== 206) throw new Error(httpMsg(r.status));
    if (/mpegurl/.test(ct)) return 'hls';
    if (/dash\+xml/.test(ct)) return 'dash';
    const reader = r.body?.getReader(); let head = Buffer.alloc(0);
    if (reader) {
      while (head.length < 1024) { const { done, value } = await reader.read(); if (done) break; head = Buffer.concat([head, Buffer.from(value)]); }
      try { await reader.cancel(); } catch {}
    }
    const txt = head.toString('utf8', 0, 1024);
    if (txt.trimStart().startsWith('#EXTM3U')) return 'hls';
    if (/<MPD[\s>]/.test(txt)) return 'dash';
    if (/video\/(mp4|webm|x-matroska)|audio\//.test(ct) && !/mp2t/.test(ct)) return 'direct';
    return 'ts';
  } finally { ac.abort(); }
}
async function resolveStreamType(channel) {
  if (channel.stream_type && channel.stream_type !== 'auto') return channel.stream_type;
  const ext = detectStreamType(channel.url);
  if (ext !== 'auto') return ext;
  const key = `${channel.id}|${channel.url}`;
  const hit = typeCache.get(key);
  if (hit && hit.at > Date.now() - 10 * 60 * 1000) return hit.type;
  const type = await sniffStreamType(channel);
  typeCache.set(key, { type, at: Date.now() });
  if (typeCache.size > 5000) typeCache.delete(typeCache.keys().next().value);
  return type;
}
const streamSrc = (type, id) => type === 'hls' ? `/api/stream/${id}` : type === 'dash' ? `/api/stream/${id}/manifest.mpd` : `/api/stream/${id}/direct`;

function getChannelOr404(req, res) {
  const id = Number(req.params.channelId);
  const channel = Number.isInteger(id) ? statements.channelById.get(id) : null;
  if (!channel) { res.status(404).json({ error: 'Kanal bulunamadı.' }); return null; }
  return channel;
}

app.get('/api/stream/:channelId/info', auth, async (req, res) => {
  const channel = getChannelOr404(req, res); if (!channel) return;
  if (overStreamLimit(req.user, channel.id)) return res.status(429).json({ error: 'Aynı anda izleyebileceğiniz kanal sınırına ulaştınız. Başka bir kanalı kapatıp tekrar deneyin.' });
  try {
    const type = await resolveStreamType(channel);
    const drm = channel.drm_type ? {
      type: channel.drm_type,
      key: channel.drm_type === 'clearkey' ? channel.drm_key : undefined,
      license: channel.drm_type === 'widevine' && channel.license_url ? `/api/license/${channel.id}` : undefined
    } : null;
    touchViewer(req.user, channel.id, type);
    res.json({ type, src: streamSrc(type, channel.id), drm, name: channel.name });
  } catch (e) { res.status(502).json({ error: e.message || 'Yayın türü belirlenemedi.' }); }
});
app.post('/api/stream/:channelId/stop', auth, (req, res) => {
  viewers.get(req.user.id)?.delete(Number(req.params.channelId));
  res.json({ ok: true });
});

// HLS ana manifest: kanalın gerçek URL'si hiçbir JSON yanıtına yazılmaz.
app.get('/api/stream/:channelId', auth, async (req, res) => {
  const channel = getChannelOr404(req, res); if (!channel) return;
  if (overStreamLimit(req.user, channel.id)) return res.status(429).json({ error: 'Eşzamanlı yayın sınırına ulaşıldı.' });
  try {
    const upstream = await safeFetch(channel.url, { headers: upstreamHeaders(channel, { accept: 'application/vnd.apple.mpegurl,application/x-mpegURL,*/*' }) });
    if (!upstream.ok) return res.status(502).json({ error: httpMsg(upstream.status) });
    const body = await readLimited(upstream, 8 * 1024 * 1024, 'Manifest boyutu sınırı aşıldı.');
    if (!/^\s*#EXTM3U/.test(body)) return res.status(502).json({ error: /^\s*<(!doctype|html)/i.test(body) ? 'Kaynak M3U8 yerine bir HTML sayfası döndürdü (engel/hata sayfası olabilir).' + BLOCK_ADVICE : 'Kaynak HLS M3U8 manifestosu döndürmedi.' });
    const rewritten = rewriteManifest(body, upstream.finalUrl || upstream.url || channel.url, channel.id, req.user.id, urlTokenOf(req));
    touchViewer(req.user, channel.id, 'hls');
    res.set({
      'Content-Type': 'application/vnd.apple.mpegurl; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'X-Content-Type-Options': 'nosniff'
    }).send(rewritten);
  } catch (e) { res.status(502).json({ error: e.message || 'Yayın başlatılamadı.' }); }
});

// DASH (MPD) manifest: BaseURL kendi proxy'mize çevrilir; segmentler /api/dash/... üzerinden gelir.
app.get('/api/stream/:channelId/manifest.mpd', auth, async (req, res) => {
  const channel = getChannelOr404(req, res); if (!channel) return;
  if (overStreamLimit(req.user, channel.id)) return res.status(429).json({ error: 'Eşzamanlı yayın sınırına ulaşıldı.' });
  try {
    const upstream = await safeFetch(channel.url, { headers: upstreamHeaders(channel, { accept: 'application/dash+xml,*/*' }) });
    if (!upstream.ok) return res.status(502).json({ error: httpMsg(upstream.status) });
    const body = await readLimited(upstream, 8 * 1024 * 1024, 'MPD boyutu sınırı aşıldı.');
    if (!/<MPD[\s>]/.test(body)) return res.status(502).json({ error: /^\s*<(!doctype|html)/i.test(body) ? 'Kaynak MPD yerine bir HTML sayfası döndürdü (engel/hata sayfası olabilir).' + BLOCK_ADVICE : 'Kaynak MPEG-DASH manifestosu döndürmedi.' });
    const out = rewriteMpd(body, upstream.finalUrl || upstream.url || channel.url,
      abs => `/api/dash/${createProxyAsset(abs, channel.id, req.user.id, 'base')}/`);
    touchViewer(req.user, channel.id, 'dash');
    res.set({ 'Content-Type': 'application/dash+xml; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }).send(out);
  } catch (e) { res.status(502).json({ error: e.message || 'Yayın başlatılamadı.' }); }
});

// Widevine lisans isteklerini sunucu üzerinden ilet (CORS ve adres gizleme).
app.post('/api/license/:channelId', auth, express.raw({ type: () => true, limit: '256kb' }), async (req, res) => {
  const channel = getChannelOr404(req, res); if (!channel) return;
  if (!channel.license_url) return res.status(404).json({ error: 'Bu kanal için lisans sunucusu tanımlı değil.' });
  try {
    const r = await safeFetch(channel.license_url, {
      method: 'POST', body: req.body, retries: 0,
      headers: upstreamHeaders(channel, { 'content-type': req.headers['content-type'] || 'application/octet-stream' })
    });
    const buf = Buffer.from(await r.arrayBuffer());
    res.status(r.status).set('Content-Type', r.headers.get('content-type') || 'application/octet-stream').send(buf);
  } catch (e) { res.status(502).json({ error: e.message }); }
});

// ───────────────────────── Ortak boru hattı ─────────────────────────
function cleanQuery(req) {
  const raw = req.originalUrl.includes('?') ? req.originalUrl.slice(req.originalUrl.indexOf('?') + 1) : '';
  if (!raw) return '';
  return raw.split('&').filter(p => {
    const k = p.split('=')[0];
    return !(k === 'token' && (decodeURIComponent(p.slice(6) || '') === req.token));
  }).join('&');
}
async function fetchBuffered(url, channel, range) {
  const r = await safeFetch(url, { headers: upstreamHeaders(channel, range ? { range } : {}) });
  if (!r.ok && r.status !== 206) { try { await r.body?.cancel(); } catch {} return { status: r.status, error: true, body: Buffer.alloc(0) }; }
  const ct = r.headers.get('content-type') || '';
  const finalUrl = r.finalUrl || url;
  const declared = Number(r.headers.get('content-length') || 0);
  if (declared > MAX_SEGMENT_BYTES) { try { await r.body?.cancel(); } catch {} return { status: 413, error: true, body: Buffer.alloc(0), tooBig: true }; }
  const text = await readLimitedBuffer(r, MAX_SEGMENT_BYTES);
  const manifest = text.length < 8e6 && text.subarray(0, 7).toString() === '#EXTM3U';
  return { status: r.status, body: text, ct, cr: r.headers.get('content-range') || '', finalUrl, manifest };
}
async function readLimitedBuffer(response, maxBytes) {
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader(); const chunks = []; let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read(); if (done) break;
      total += value.byteLength;
      if (total > maxBytes) { await reader.cancel(); throw new Error('Segment boyutu sınırı aşıldı.'); }
      chunks.push(Buffer.from(value));
    }
  } finally { try { reader.releaseLock(); } catch {} }
  return Buffer.concat(chunks);
}
// HLS/DASH parçası: önbellek + eşzamanlı istek birleştirme + HLS alt manifest yeniden yazımı.
async function serveBuffered(req, res, url, channel, assetChannelId) {
  proxyStats.requests++;
  const range = req.headers.range || '';
  const key = `${channel?.id || 0}|${range}|${url}`;
  let entry = segCache.get(key);
  if (!entry) {
    entry = await segCache.dedupe(key, async () => {
      const e = await fetchBuffered(url, channel, range);
      if (!e.error && !e.manifest) segCache.set(key, e);
      return e;
    });
  }
  if (entry.error) { proxyStats.errors++; return res.status(entry.tooBig ? 413 : 502).send(entry.tooBig ? 'Segment boyutu sınırı aşıldı.' : httpMsg(entry.status)); }
  if (entry.manifest) {
    const rewritten = rewriteManifest(entry.body.toString('utf8'), entry.finalUrl || url, assetChannelId, req.user.id, urlTokenOf(req));
    return res.status(200).set({ 'Content-Type': 'application/vnd.apple.mpegurl; charset=utf-8', 'Cache-Control': 'no-store' }).send(rewritten);
  }
  proxyStats.bytes += entry.body.length;
  res.status(entry.status).set({
    'Content-Type': entry.ct || 'application/octet-stream',
    'Cache-Control': 'private, max-age=20',
    'Accept-Ranges': 'bytes',
    'Content-Length': String(entry.body.length),
    ...(entry.cr ? { 'Content-Range': entry.cr } : {})
  }).end(entry.body);
}
// Doğrudan akış: gövde bellekte tutulmaz, istemci kapanınca upstream de kapanır.
async function serveStream(req, res, url, channel, typeHint) {
  proxyStats.requests++;
  const ac = new AbortController();
  res.on('close', () => ac.abort());
  let upstream;
  try {
    upstream = await safeFetch(url, { headers: upstreamHeaders(channel, req.headers.range ? { range: req.headers.range } : {}), signal: ac.signal, retries: 1 });
  } catch (e) { proxyStats.errors++; if (!res.headersSent) res.status(502).json({ error: e.message }); return; }
  if (!upstream.ok && upstream.status !== 206) { proxyStats.errors++; try { await upstream.body?.cancel(); } catch {} return res.status(502).json({ error: httpMsg(upstream.status) }); }
  const ct = upstream.headers.get('content-type') || '';
  res.status(upstream.status);
  res.set({
    'Content-Type': typeHint === 'ts' && !/video|octet|mp2t/i.test(ct) ? 'video/mp2t' : (ct || 'application/octet-stream'),
    'Cache-Control': 'no-store', 'Accept-Ranges': upstream.headers.get('accept-ranges') || 'none', 'X-Content-Type-Options': 'nosniff'
  });
  for (const h of ['content-length', 'content-range']) { const v = upstream.headers.get(h); if (v) res.set(h, v); }
  if (!upstream.body) return res.end();
  const reader = upstream.body.getReader();
  let lastTouch = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      proxyStats.bytes += value.byteLength;
      if (Date.now() - lastTouch > 5000) { lastTouch = Date.now(); touchViewer(req.user, channel.id, typeHint); }
      if (!res.write(Buffer.from(value))) await new Promise(resolve => { res.once('drain', resolve); res.once('close', resolve); });
      if (res.destroyed) break;
    }
    if (!res.destroyed) res.end();
  } catch { if (!res.destroyed) res.destroy(); }
  finally { try { await reader.cancel(); } catch {} }
}
app.get('/api/stream/:channelId/direct', auth, async (req, res) => {
  const channel = getChannelOr404(req, res); if (!channel) return;
  if (overStreamLimit(req.user, channel.id)) return res.status(429).json({ error: 'Eşzamanlı yayın sınırına ulaşıldı.' });
  let type = 'ts'; try { type = await resolveStreamType(channel); } catch {}
  touchViewer(req.user, channel.id, type);
  await serveStream(req, res, channel.url, channel, type);
});

app.options(['/api/proxy/:assetId', '/api/dash/:sid/*'], (_req, res) => res.set('Access-Control-Allow-Origin', 'same-origin').set('Access-Control-Allow-Headers', 'Range, Authorization').set('Access-Control-Allow-Methods', 'GET,HEAD,OPTIONS').sendStatus(204));
app.get('/api/proxy/:assetId', auth, proxyLimiter, async (req, res) => {
  const asset = proxyAssets.get(req.params.assetId);
  if (!asset || asset.expiresAt < Date.now() || asset.userId !== req.user.id) return res.status(404).send('Proxy kaynağı bulunamadı veya süresi doldu.');
  const channel = statements.channelById.get(asset.channelId);
  touchViewer(req.user, asset.channelId);
  try { await serveBuffered(req, res, asset.url, channel, asset.channelId); }
  catch (e) { proxyStats.errors++; if (!res.headersSent) res.status(502).send(e.message || 'Proxy hatası.'); else res.destroy(); }
});
app.get('/api/dash/:sid/*', auth, proxyLimiter, async (req, res) => {
  const asset = proxyAssets.get(req.params.sid);
  if (!asset || asset.kind !== 'base' || asset.expiresAt < Date.now() || asset.userId !== req.user.id) return res.status(404).send('DASH oturumu bulunamadı veya süresi doldu.');
  asset.expiresAt = Date.now() + ASSET_TTL; // uzun yayınlarda oturum kayan süreyle yenilenir
  const rest = req.params[0] || '';
  let target;
  try { target = rest ? new URL('./' + rest, asset.url) : new URL(asset.url); } catch { return res.status(400).send('Geçersiz yol.'); }
  const qs = cleanQuery(req);
  if (qs) target.search = qs;
  const channel = statements.channelById.get(asset.channelId);
  touchViewer(req.user, asset.channelId, 'dash');
  try { await serveBuffered(req, res, target.toString(), channel, asset.channelId); }
  catch (e) { proxyStats.errors++; if (!res.headersSent) res.status(502).send(e.message || 'Proxy hatası.'); else res.destroy(); }
});

// ───────────────────────── Sağlık kontrolü ─────────────────────────
async function probeChannel(channel) {
  const started = Date.now();
  const done = (ok, type, note) => ({ ok, type, note, ms: Date.now() - started });
  try {
    const type = await resolveStreamType(channel);
    const ac = new AbortController();
    const r = await safeFetch(channel.url, { headers: upstreamHeaders(channel), timeoutMs: 10000, retries: 0, signal: ac.signal });
    try {
      if (!r.ok && r.status !== 206) return done(false, type, `HTTP ${r.status}`);
      if (type === 'hls' || type === 'dash') {
        const text = await readLimited(r, 2 * 1024 * 1024, 'Manifest çok büyük.');
        if (type === 'hls' && !/^\s*#EXTM3U/.test(text)) return done(false, type, 'Geçerli M3U8 değil');
        if (type === 'dash' && !/<MPD[\s>]/.test(text)) return done(false, type, 'Geçerli MPD değil');
        return done(true, type, `${(text.length / 1024).toFixed(1)} KB manifest`);
      }
      const reader = r.body?.getReader(); let got = 0;
      if (reader) { const { value } = await reader.read(); got = value?.byteLength || 0; }
      return got > 0 ? done(true, type, `${r.headers.get('content-type') || 'akış'} alındı`) : done(false, type, 'Veri gelmedi');
    } finally { ac.abort(); }
  } catch (e) { return done(false, 'auto', String(e.message || e).slice(0, 200)); }
}
function saveHealth(id, r) {
  db.prepare("UPDATE channels SET health=?,health_at=datetime('now'),health_ms=?,health_note=? WHERE id=?").run(r.ok ? 'ok' : 'fail', r.ms, r.note || '', id);
}
const scan = { running: false, total: 0, done: 0, ok: 0, fail: 0, startedAt: null, cancel: false };
async function runScan(ids) {
  Object.assign(scan, { running: true, total: ids.length, done: 0, ok: 0, fail: 0, startedAt: new Date().toISOString(), cancel: false });
  let i = 0;
  const worker = async () => {
    while (i < ids.length && !scan.cancel) {
      const id = ids[i++]; const ch = statements.channelById.get(id); if (!ch) { scan.done++; continue; }
      const r = await probeChannel(ch); saveHealth(id, r);
      r.ok ? scan.ok++ : scan.fail++; scan.done++;
    }
  };
  await Promise.all(Array.from({ length: 6 }, worker));
  scan.running = false;
}

// ───────────────────────── Yönetim API'leri ─────────────────────────
const SETTINGS_KEYS = {
  registration_mode: v => ['approval', 'auto', 'closed'].includes(v) ? v : null,
  site_name: v => v.trim().slice(0, 40) || null,
  max_streams_per_user: v => /^\d{1,2}$/.test(v) ? v : null,
  announcement: v => v.trim().slice(0, 300)
};
app.get('/api/admin/settings', auth, adminOnly, (_req, res) => {
  const out = {}; for (const k of Object.keys(SETTINGS_KEYS)) out[k] = getSetting.get(k)?.value ?? '';
  res.json({ settings: out });
});
app.put('/api/admin/settings', auth, adminOnly, (req, res) => {
  for (const [k, fn] of Object.entries(SETTINGS_KEYS)) {
    if (req.body[k] === undefined) continue;
    const v = fn(String(req.body[k]));
    if (v === null) return res.status(400).json({ error: `Geçersiz değer: ${k}` });
    setSetting.run(k, v);
  }
  logAction(req, 'settings.updated', Object.keys(req.body).join(','));
  res.json({ message: 'Ayarlar kaydedildi.' });
});

// ───────────── Proxy ve engel aşma ayarları ─────────────
const maskProxy = u => { try { const x = new URL(u); if (x.password) x.password = '***'; return x.toString().replace(/\/$/, ''); } catch { return u; } };
function loadProxySettings() {
  const url = getSetting.get('proxy_url')?.value;
  if (url !== undefined) setProxyConfig({ mode: getSetting.get('proxy_mode')?.value || 'off', url, hosts: getSetting.get('proxy_hosts')?.value || '' });
}
loadProxySettings();
app.get('/api/admin/proxy', auth, adminOnly, (_req, res) => {
  const c = getProxyConfig();
  res.json({ mode: c.mode, url: maskProxy(c.url), hosts: c.hosts.join('\n'), active: upstreamMode(),
    learned: [...hostProfiles].map(([host, p]) => ({ host, label: p.label, since: new Date(p.at).toISOString() })) });
});
app.put('/api/admin/proxy', auth, adminOnly, (req, res) => {
  const mode = ['off', 'all', 'hosts'].includes(req.body.mode) ? req.body.mode : 'off';
  let url = String(req.body.url || '').trim();
  if (url.includes('***')) url = getProxyConfig().url; // maskeli şifre değişmedi
  if (url && !/^https?:\/\/[^\s]+$/i.test(url)) return res.status(400).json({ error: 'Proxy adresi http:// veya https:// ile başlamalı (örn. http://kullanici:sifre@host:8080).' });
  if (mode !== 'off' && !url) return res.status(400).json({ error: 'Proxy modu için bir proxy adresi girin.' });
  const hosts = String(req.body.hosts || '').split(/[\s,;]+/).map(h => h.trim().toLowerCase()).filter(Boolean).slice(0, 200);
  if (hosts.some(h => !/^(\*\.)?[a-z0-9.-]+$/.test(h))) return res.status(400).json({ error: 'Host listesinde geçersiz karakter var (örn. panel.example.com veya *.example.com).' });
  setSetting.run('proxy_mode', mode); setSetting.run('proxy_url', url); setSetting.run('proxy_hosts', hosts.join(','));
  setProxyConfig({ mode, url, hosts }); hostProfiles.clear(); negCooldown.clear(); segCache.clear();
  logAction(req, 'proxy.updated', `mode=${mode}; hosts=${hosts.length}`);
  res.json({ message: 'Proxy ayarları kaydedildi ve uygulandı.' });
});
app.post('/api/admin/proxy/diagnose', auth, adminOnly, async (req, res) => {
  const url = String(req.body.url || '').trim();
  if (!/^https?:\/\//i.test(url)) return res.status(400).json({ error: 'Geçerli bir http(s) adresi girin.' });
  try { res.json({ host: hostOf(url), rows: await diagnose(url), proxyConfigured: proxyConfigured() }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});
app.post('/api/admin/proxy/pin', auth, adminOnly, (req, res) => {
  const host = String(req.body.host || ''); const p = req.body.profile || {};
  if (!host || !Object.values(UA).includes(p.ua) && typeof p.ua !== 'string') return res.status(400).json({ error: 'Geçersiz profil.' });
  const prof = { ua: String(p.ua).slice(0, 300), kind: ['auto', 'direct', 'v4', 'proxy'].includes(p.kind) ? p.kind : 'auto', referer: /^https?:\/\//.test(p.referer || '') ? p.referer : '' };
  hostProfiles.set(host, { ...prof, at: Date.now(), label: profileLabel(prof) }); negCooldown.delete(host); segCache.clear();
  res.json({ message: `${host} için profil sabitlendi: ${profileLabel(prof)}` });
});
app.delete('/api/admin/proxy/learned', auth, adminOnly, (_req, res) => { hostProfiles.clear(); negCooldown.clear(); cookieJar.clear(); res.json({ message: 'Öğrenilen profiller temizlendi.' }); });

app.get('/api/admin/overview', auth, adminOnly, (_req, res) => {
  const users = db.prepare(`SELECT COUNT(*) total,
    SUM(CASE WHEN is_approved=0 THEN 1 ELSE 0 END) pending,
    SUM(CASE WHEN is_active=0 THEN 1 ELSE 0 END) disabled FROM users`).get();
  const channels = db.prepare(`SELECT COUNT(*) AS total,COUNT(DISTINCT group_title) AS groups,
    SUM(CASE WHEN health='ok' THEN 1 ELSE 0 END) healthy, SUM(CASE WHEN health='fail' THEN 1 ELSE 0 END) failing,
    SUM(CASE WHEN stream_type='dash' OR lower(url) LIKE '%.mpd%' THEN 1 ELSE 0 END) dash FROM channels`).get();
  const epg = db.prepare('SELECT COUNT(*) AS total FROM epg_programs').get();
  const top = db.prepare(`SELECT c.id,c.name,COUNT(*) AS n FROM watch_history h JOIN channels c ON c.id=h.channel_id GROUP BY c.id ORDER BY n DESC,c.name LIMIT 5`).all();
  res.json({
    users, channels, epg, top,
    installed: getSetting.get('is_installed')?.value === 'true',
    lastImport: getSetting.get('last_import_at')?.value || null,
    lastEpgImport: getSetting.get('epg_last_import_at')?.value || null,
    playlistUrl: getSetting.get('playlist_url')?.value || '',
    epgUrl: getSetting.get('epg_url')?.value || '',
    playlistUrlSaved: Boolean(getSetting.get('playlist_url')?.value),
    epgUrlSaved: Boolean(getSetting.get('epg_url')?.value),
    autoRefreshHours: AUTO_REFRESH_HOURS,
    version: APP_VERSION, database: 'SQLite / WAL', uptime: Math.floor(process.uptime()),
    upstream: upstreamMode(), viewers: listViewers().length,
    proxy: { ...proxyStats, cache: segCache.stats() },
    memoryMb: Math.round(process.memoryUsage().rss / 1048576)
  });
});
app.get('/api/admin/live', auth, adminOnly, (_req, res) => res.json({ viewers: listViewers(), proxy: { ...proxyStats, cache: segCache.stats(), assets: proxyAssets.size }, scan }));
app.post('/api/admin/cache/clear', auth, adminOnly, (req, res) => { segCache.clear(); typeCache.clear(); logAction(req, 'cache.cleared'); res.json({ message: 'Önbellek temizlendi.' }); });

app.get('/api/admin/users', auth, adminOnly, (_req, res) => {
  res.json({ users: db.prepare(`SELECT id,username,role,is_approved,is_active,created_at,last_login_at,note
    FROM users ORDER BY created_at DESC`).all() });
});
app.patch('/api/admin/users/:id/approval', auth, adminOnly, (req, res) => {
  const id = Number(req.params.id);
  if (id === req.user.id) return res.status(400).json({ error: 'Kendi hesabınızın onay durumunu değiştiremezsiniz.' });
  const approved = req.body.approved ? 1 : 0;
  const result = db.prepare("UPDATE users SET is_approved=?,token_version=token_version+1 WHERE id=? AND role='user'").run(approved, id);
  if (!result.changes) return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });
  logAction(req, 'user.approval_changed', `user=${id}; approved=${approved}`);
  res.json({ message: approved ? 'Kullanıcı onaylandı.' : 'Kullanıcı onayı kaldırıldı.' });
});
app.patch('/api/admin/users/:id/status', auth, adminOnly, (req, res) => {
  const id = Number(req.params.id);
  if (id === req.user.id) return res.status(400).json({ error: 'Kendi hesabınızı devre dışı bırakamazsınız.' });
  const active = req.body.active ? 1 : 0;
  const result = db.prepare("UPDATE users SET is_active=?,token_version=token_version+1 WHERE id=? AND role='user'").run(active, id);
  if (!result.changes) return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });
  logAction(req, 'user.status_changed', `user=${id}; active=${active}`);
  res.json({ message: active ? 'Kullanıcı etkinleştirildi.' : 'Kullanıcı devre dışı bırakıldı.' });
});
app.patch('/api/admin/users/:id/role', auth, adminOnly, (req, res) => {
  const id = Number(req.params.id);
  if (id === req.user.id) return res.status(400).json({ error: 'Kendi yetkinizi değiştiremezsiniz.' });
  const role = req.body.role === 'admin' ? 'admin' : 'user';
  const result = db.prepare('UPDATE users SET role=?,is_approved=1,token_version=token_version+1 WHERE id=?').run(role, id);
  if (!result.changes) return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });
  logAction(req, 'user.role_changed', `user=${id}; role=${role}`);
  res.json({ message: role === 'admin' ? 'Kullanıcı yönetici yapıldı.' : 'Yönetici yetkisi kaldırıldı.' });
});
app.post('/api/admin/users/:id/logout', auth, adminOnly, (req, res) => {
  const result = db.prepare('UPDATE users SET token_version=token_version+1 WHERE id=?').run(Number(req.params.id));
  if (!result.changes) return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });
  viewers.delete(Number(req.params.id));
  logAction(req, 'user.forced_logout', `user=${req.params.id}`);
  res.json({ message: 'Kullanıcının tüm oturumları sonlandırıldı.' });
});
app.post('/api/admin/users/:id/reset-password', auth, adminOnly, async (req, res) => {
  const id = Number(req.params.id);
  if (id === req.user.id) return res.status(400).json({ error: 'Kendi şifrenizi hesap ayarlarından değiştirin.' });
  const temp = crypto.randomBytes(9).toString('base64url');
  const hash = await bcrypt.hash(temp, BCRYPT_ROUNDS);
  const result = db.prepare('UPDATE users SET password=?,token_version=token_version+1 WHERE id=?').run(hash, id);
  if (!result.changes) return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });
  logAction(req, 'user.password_reset', `user=${id}`);
  res.json({ message: 'Geçici şifre oluşturuldu. Kullanıcıya iletin; giriş yaptıktan sonra değiştirmesini söyleyin.', password: temp });
});
app.patch('/api/admin/users/:id/note', auth, adminOnly, (req, res) => {
  db.prepare('UPDATE users SET note=? WHERE id=?').run(String(req.body.note || '').slice(0, 300), Number(req.params.id));
  res.json({ message: 'Not kaydedildi.' });
});
app.delete('/api/admin/users/:id', auth, adminOnly, (req, res) => {
  const id = Number(req.params.id);
  if (id === req.user.id) return res.status(400).json({ error: 'Kendi hesabınızı silemezsiniz.' });
  const result = db.prepare("DELETE FROM users WHERE id=? AND role='user'").run(id);
  if (!result.changes) return res.status(404).json({ error: 'Kullanıcı bulunamadı veya admin hesabı silinemez.' });
  logAction(req, 'user.deleted', `user=${id}`);
  res.json({ message: 'Kullanıcı silindi.' });
});

const CHANNEL_FIELDS = 'id,name,logo,group_title,tvg_id,url,stream_type,user_agent,referer,drm_type,drm_key,license_url,health,health_at,health_ms,health_note';
app.get('/api/admin/channels', auth, adminOnly, (req, res) => {
  const q = `%${String(req.query.q || '').trim().slice(0, 100)}%`;
  const group = String(req.query.group || '').trim().slice(0, 120);
  const health = ['ok', 'fail', 'unknown'].includes(req.query.health) ? req.query.health : '';
  const limit = Math.min(200, Math.max(10, Number(req.query.limit) || 50));
  const page = Math.max(1, Number(req.query.page) || 1);
  const where = `(name LIKE @q OR group_title LIKE @q OR tvg_id LIKE @q OR url LIKE @q) AND (@group='' OR group_title=@group) AND (@health='' OR health=@health)`;
  const p = { q, group, health };
  const total = db.prepare(`SELECT COUNT(*) n FROM channels WHERE ${where}`).get(p).n;
  const rows = db.prepare(`SELECT ${CHANNEL_FIELDS} FROM channels WHERE ${where} ORDER BY group_title COLLATE NOCASE,name COLLATE NOCASE LIMIT ${limit} OFFSET ${(page - 1) * limit}`).all(p);
  const groups = db.prepare('SELECT group_title g,COUNT(*) n FROM channels GROUP BY group_title ORDER BY group_title COLLATE NOCASE').all();
  res.json({ channels: rows, total, page, pages: Math.max(1, Math.ceil(total / limit)), groups });
});
function readChannelBody(body) {
  const name = String(body.name || '').trim().slice(0, 200);
  const url = String(body.url || '').trim().slice(0, 6000);
  const logo = String(body.logo || '').trim().slice(0, 1500);
  const f = {
    name, url, logo,
    group_title: (String(body.group_title || 'Genel').trim().slice(0, 120)) || 'Genel',
    tvg_id: String(body.tvg_id || '').trim().slice(0, 200),
    stream_type: ['auto', 'hls', 'dash', 'ts', 'flv', 'direct'].includes(body.stream_type) ? body.stream_type : 'auto',
    user_agent: String(body.user_agent || '').trim().slice(0, 300),
    referer: String(body.referer || '').trim().slice(0, 1000),
    drm_type: ['clearkey', 'widevine'].includes(body.drm_type) ? body.drm_type : '',
    drm_key: String(body.drm_key || '').trim().slice(0, 200),
    license_url: String(body.license_url || '').trim().slice(0, 2000)
  };
  if (!name) throw new Error('Kanal adı zorunludur.');
  if (!/^https?:\/\//i.test(url)) throw new Error('Yayın adresi http:// veya https:// ile başlamalı.');
  if (logo && !/^https?:\/\//i.test(logo)) throw new Error('Logo yalnızca HTTP/HTTPS URL olabilir.');
  if (f.drm_type === 'clearkey' && !/^[0-9a-f]{32}:[0-9a-f]{32}$/i.test(f.drm_key) && !/^[A-Za-z0-9_-]{22}:[A-Za-z0-9_-]{22}$/.test(f.drm_key)) throw new Error('ClearKey biçimi: KID:KEY (32 haneli hex veya 22 karakterlik base64url).');
  return f;
}
app.post('/api/admin/channels', auth, adminOnly, (req, res) => {
  try {
    const f = readChannelBody(req.body);
    const r = db.prepare(`INSERT INTO channels(name,logo,group_title,url,tvg_id,tvg_name,stream_type,user_agent,referer,drm_type,drm_key,license_url)
      VALUES(@name,@logo,@group_title,@url,@tvg_id,@name,@stream_type,@user_agent,@referer,@drm_type,@drm_key,@license_url)`).run(f);
    setSetting.run('is_installed', 'true');
    logAction(req, 'channel.created', `channel=${r.lastInsertRowid}`);
    res.status(201).json({ message: 'Kanal eklendi.', id: Number(r.lastInsertRowid) });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.patch('/api/admin/channels/:id', auth, adminOnly, (req, res) => {
  try {
    const id = Number(req.params.id);
    const f = readChannelBody(req.body);
    const result = db.prepare(`UPDATE channels SET name=@name,logo=@logo,group_title=@group_title,url=@url,tvg_id=@tvg_id,stream_type=@stream_type,
      user_agent=@user_agent,referer=@referer,drm_type=@drm_type,drm_key=@drm_key,license_url=@license_url,health='unknown',updated_at=datetime('now') WHERE id=@id`).run({ ...f, id });
    if (!result.changes) return res.status(404).json({ error: 'Kanal bulunamadı.' });
    typeCache.clear();
    logAction(req, 'channel.updated', `channel=${id}`);
    res.json({ message: 'Kanal güncellendi.' });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.post('/api/admin/channels/bulk', auth, adminOnly, (req, res) => {
  const ids = (Array.isArray(req.body.ids) ? req.body.ids : []).map(Number).filter(Number.isInteger).slice(0, 5000);
  if (!ids.length) return res.status(400).json({ error: 'Kanal seçilmedi.' });
  const marks = ids.map(() => '?').join(',');
  if (req.body.action === 'delete') {
    const r = db.prepare(`DELETE FROM channels WHERE id IN (${marks})`).run(...ids);
    logAction(req, 'channel.bulk_deleted', `${r.changes} kanal`);
    return res.json({ message: `${r.changes} kanal silindi.` });
  }
  if (req.body.action === 'move') {
    const group = String(req.body.group || '').trim().slice(0, 120);
    if (!group) return res.status(400).json({ error: 'Kategori adı gerekli.' });
    const r = db.prepare(`UPDATE channels SET group_title=? WHERE id IN (${marks})`).run(group, ...ids);
    logAction(req, 'channel.bulk_moved', `${r.changes} kanal → ${group}`);
    return res.json({ message: `${r.changes} kanal taşındı.` });
  }
  res.status(400).json({ error: 'Geçersiz işlem.' });
});
app.delete('/api/admin/channels/:id', auth, adminOnly, (req, res) => {
  const id = Number(req.params.id);
  const result = db.prepare('DELETE FROM channels WHERE id=?').run(id);
  if (!result.changes) return res.status(404).json({ error: 'Kanal bulunamadı.' });
  logAction(req, 'channel.deleted', `channel=${id}`);
  res.json({ message: 'Kanal silindi.' });
});
app.post('/api/admin/channels/:channelId/test', auth, adminOnly, async (req, res) => {
  const channel = getChannelOr404(req, res); if (!channel) return;
  const r = await probeChannel(channel); saveHealth(channel.id, r);
  res.json(r);
});
app.post('/api/admin/health/scan', auth, adminOnly, (req, res) => {
  if (scan.running) return res.status(409).json({ error: 'Tarama zaten çalışıyor.' });
  const group = String(req.body.group || '').trim();
  const only = req.body.only === 'unknown' ? "AND health='unknown'" : req.body.only === 'fail' ? "AND health='fail'" : '';
  const ids = db.prepare(`SELECT id FROM channels WHERE (?='' OR group_title=?) ${only} LIMIT 5000`).all(group, group).map(r => r.id);
  if (!ids.length) return res.status(400).json({ error: 'Taranacak kanal yok.' });
  runScan(ids).catch(e => { scan.running = false; console.error('Tarama hatası:', e.message); });
  logAction(req, 'health.scan_started', `${ids.length} kanal`);
  res.json({ message: `${ids.length} kanal taranıyor.`, total: ids.length });
});
app.post('/api/admin/health/cancel', auth, adminOnly, (_req, res) => { scan.cancel = true; res.json({ message: 'Tarama durduruluyor.' }); });
app.post('/api/admin/health/purge', auth, adminOnly, (req, res) => {
  const r = db.prepare("DELETE FROM channels WHERE health='fail'").run();
  logAction(req, 'health.purged', `${r.changes} kanal`);
  res.json({ message: `${r.changes} çalışmayan kanal silindi.` });
});
app.get('/api/admin/export.m3u', auth, adminOnly, (_req, res) => {
  const rows = db.prepare('SELECT * FROM channels ORDER BY group_title COLLATE NOCASE,name COLLATE NOCASE').all();
  const q = v => String(v).replace(/"/g, "'");
  const out = ['#EXTM3U'];
  for (const c of rows) {
    out.push(`#EXTINF:-1 tvg-id="${q(c.tvg_id)}" tvg-name="${q(c.tvg_name || c.name)}" tvg-logo="${q(c.logo)}" group-title="${q(c.group_title)}",${c.name}`);
    if (c.user_agent) out.push(`#EXTVLCOPT:http-user-agent=${c.user_agent}`);
    if (c.referer) out.push(`#EXTVLCOPT:http-referrer=${c.referer}`);
    if (c.drm_type) out.push(`#KODIPROP:inputstream.adaptive.license_type=${c.drm_type}`);
    if (c.drm_key) out.push(`#KODIPROP:inputstream.adaptive.license_key=${c.drm_key}`);
    out.push(c.url);
  }
  res.set({ 'Content-Type': 'audio/x-mpegurl; charset=utf-8', 'Content-Disposition': 'attachment; filename="nova-kanallar.m3u"' }).send(out.join('\n') + '\n');
});
app.get('/api/admin/logs', auth, adminOnly, (req, res) => {
  const q = `%${String(req.query.q || '').trim().slice(0, 60)}%`;
  const limit = Math.min(500, Math.max(10, Number(req.query.limit) || 100));
  const logs = db.prepare('SELECT id,actor_name,action,details,ip,created_at FROM audit_logs WHERE action LIKE ? OR actor_name LIKE ? OR details LIKE ? ORDER BY id DESC LIMIT ?').all(q, q, q, limit);
  res.json({ logs });
});

app.get('/', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'API endpoint bulunamadı.' });
  next();
});
app.use((err, _req, res, _next) => {
  console.error(err);
  if (res.headersSent) return res.end();
  res.status(500).json({ error: 'Beklenmeyen sunucu hatası.' });
});

const server = app.listen(PORT, HOST, () => {
  console.log(`Nova IPTV ${APP_VERSION} hazır: http://${HOST}:${PORT}`);
  console.log(`Veritabanı: ${path.join(__dirname, 'data', 'iptv.db')}`);
});
function pruneAssets() {
  const now = Date.now();
  for (const [id, item] of proxyAssets) {
    if (item.expiresAt < now) { proxyAssets.delete(id); if (assetIndex.get(item.key) === id) assetIndex.delete(item.key); }
  }
  // Çok uzun çalışan süreçlerde proxy map'in sınırsız büyümesini önle.
  if (proxyAssets.size > 100000) {
    const entries = [...proxyAssets.entries()].sort((a, b) => a[1].expiresAt - b[1].expiresAt);
    for (const [id, item] of entries.slice(0, proxyAssets.size - 75000)) {
      proxyAssets.delete(id); if (assetIndex.get(item.key) === id) assetIndex.delete(item.key);
    }
  }
}
function pruneDatabase() {
  try {
    db.prepare("DELETE FROM audit_logs WHERE created_at < datetime('now', ?)").run(`-${AUDIT_RETENTION_DAYS} days`);
    db.prepare('DELETE FROM epg_programs WHERE stop_at < ?').run(new Date(Date.now() - 24 * 3600 * 1000).toISOString());
  } catch (e) { console.error('Temizlik hatası:', e.message); }
}
let refreshing = false;
async function autoRefresh() {
  if (refreshing || getSetting.get('is_installed')?.value !== 'true') return;
  refreshing = true;
  try {
    const playlist = getSetting.get('playlist_url')?.value;
    const epg = getSetting.get('epg_url')?.value;
    if (playlist) console.log(`Otomatik yenileme: ${await importPlaylist(playlist)} kanal`);
    if (epg) console.log(`Otomatik yenileme: ${await importEpg(epg)} EPG programı`);
  } catch (e) { console.error('Otomatik yenileme hatası:', e.message); }
  finally { refreshing = false; }
}
const pruneTimer = setInterval(pruneAssets, 5 * 60 * 1000);
pruneTimer.unref();
pruneDatabase();
const dbTimer = setInterval(pruneDatabase, 6 * 3600 * 1000);
dbTimer.unref();
if (AUTO_REFRESH_HOURS > 0) {
  const refreshTimer = setInterval(autoRefresh, AUTO_REFRESH_HOURS * 3600 * 1000);
  refreshTimer.unref();
  console.log(`Otomatik M3U/EPG yenileme: her ${AUTO_REFRESH_HOURS} saat`);
}

function shutdown() {
  clearInterval(pruneTimer); clearInterval(dbTimer);
  server.close(() => {
    try { db.close(); } catch {}
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
