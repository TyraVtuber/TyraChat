/* TyraChat relay · Cloudflare Worker

   Rutas:
     POST /webhook                    → URL que se pone en la app de Kick (Habilitar webhooks)
     GET  /ws?channel=<slug>          → WebSocket al que se conecta TyraChat
     GET  /config                     → qué tiene configurado este relay (lo lee la página)
     GET  /auth/<plataforma>/start    → inicio de sesión con un clic (twitch, kick, youtube)
     GET  /auth/<plataforma>/callback
     POST /auth/<plataforma>/refresh  → renovar la sesión sin volver a conectar
     POST /auth/<plataforma>/token    → Astra cambia aquí su código por la sesión, y la renueva
     GET  /yt/ws?ch=@canal            → chat de YouTube en vivo sin claves (una lectura compartida por canal)
     GET  /yt/proxy?url=…  (y POST)   → pasarela para versiones antiguas de la página
     GET  /yt/api/...  /yt/live       → lectura de YouTube con la API key del relay
     GET  /kick/emotes/<slug>         → emotes del canal de Kick
     GET  /kick/channel/<slug>        → datos públicos del canal de Kick (categoría actual o reciente)
     GET  /yt/stats?v=<id>            → espectadores de un directo de YouTube (TyraPulse)
     GET  /                           → comprobación rápida ("TyraChat relay OK")
*/
import { DurableObject } from 'cloudflare:workers';
const VERSION = '2.2.0';
const enc = new TextEncoder();
const dec = new TextDecoder();

const PROVIDERS = {
  twitch: {
    auth: 'https://id.twitch.tv/oauth2/authorize',
    token: 'https://id.twitch.tv/oauth2/token',
    id: e => e.TWITCH_CLIENT_ID, secret: e => e.TWITCH_CLIENT_SECRET,
    scope: 'chat:read chat:edit channel:read:redemptions moderator:manage:banned_users moderator:manage:chat_messages moderator:manage:chat_settings channel:manage:vips channel:manage:moderators channel:manage:redemptions',
    extra: { force_verify: 'true' }, pkce: false,
    panel: 'channel:manage:broadcast',
    pulse: 'clips:edit channel:manage:broadcast moderator:read:followers',
    astra: 'channel:manage:broadcast clips:edit moderator:read:followers user:write:chat channel:read:redemptions moderator:manage:banned_users moderator:manage:chat_messages moderator:manage:chat_settings',
    stream: 'channel:read:stream_key'
  },
  kick: {
    auth: 'https://id.kick.com/oauth/authorize',
    token: 'https://id.kick.com/oauth/token',
    id: e => e.KICK_CLIENT_ID, secret: e => e.KICK_CLIENT_SECRET,
    scope: 'user:read channel:read chat:write events:subscribe moderation:ban moderation:chat_message:manage channel:rewards:read channel:rewards:write',
    extra: {}, pkce: true,
    panel: 'user:read channel:read channel:write',
    pulse: 'user:read channel:read events:subscribe',
    astra: 'user:read channel:read channel:write channel:rewards:read events:subscribe chat:write moderation:ban moderation:chat_message:manage',
    stream: 'streamkey:read'
  },
  youtube: {
    auth: 'https://accounts.google.com/o/oauth2/v2/auth',
    token: 'https://oauth2.googleapis.com/token',
    id: e => e.GOOGLE_CLIENT_ID, secret: e => e.GOOGLE_CLIENT_SECRET,
    scope: 'https://www.googleapis.com/auth/youtube.force-ssl',
    extra: { access_type: 'offline', prompt: 'consent', include_granted_scopes: 'true' }, pkce: true,
    panel: 'https://www.googleapis.com/auth/youtube.force-ssl',
    astra: 'https://www.googleapis.com/auth/youtube.force-ssl'
  }
};
const YT_PATHS = new Set(['videos', 'channels', 'search', 'liveChat/messages']);

// --- utils
const origins = env => String(env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim().replace(/\/+$/, '')).filter(Boolean);
function originAllowed(env, origin) {
  if (!origin) return false;
  const list = origins(env);
  if (!list.length) return true;
  return list.includes(origin);
}
function cors(env, req, extra) {
  const o = req.headers.get('Origin') || '';
  const h = {
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin'
  };
  h['Access-Control-Allow-Origin'] = o && originAllowed(env, o) ? o : (origins(env).length ? 'null' : '*');
  return Object.assign(h, extra || {});
}
const json = (env, req, data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: cors(env, req, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }) });
const b64url = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));

// el state va cifrado (return url + verifier de pkce)
async function stateKey(env) {
  const seed = env.STATE_SECRET || [env.TWITCH_CLIENT_SECRET, env.KICK_CLIENT_SECRET, env.GOOGLE_CLIENT_SECRET].filter(Boolean).join('|') || 'tyrachat';
  const raw = await crypto.subtle.digest('SHA-256', enc.encode('tyrachat-state:' + seed));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function seal(env, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await stateKey(env), enc.encode(JSON.stringify(obj)));
  return b64url(iv) + '.' + b64url(ct);
}
async function unseal(env, s) {
  const [iv, ct] = String(s || '').split('.');
  if (!iv || !ct) throw new Error('state');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64url(iv) }, await stateKey(env), unb64url(ct));
  return JSON.parse(dec.decode(pt));
}
function backTo(ret, params) {
  const u = new URL(ret);
  u.hash = new URLSearchParams(params).toString();
  return Response.redirect(u.toString(), 302);
}

const sha256 = async text => b64url(await crypto.subtle.digest('SHA-256', enc.encode(text)));

// --- oauth
/* Astra es un programa y no una página, así que vuelve a una dirección del propio equipo. Por ahí solo pasa un código
   cifrado, que no sirve sin la clave que Astra inventó al empezar (PKCE): la sesión nunca aparece en el navegador. */
const APP_RETURN = /^http:\/\/(?:localhost|127\.0\.0\.1):\d{2,5}\/callback$/;
const APP_CODE_TIME = 5 * 60000;
function appStart(p, q) {
  const r = q.get('redirect_uri') || '', h = q.get('code_challenge') || '', n = q.get('state') || '';
  if (!APP_RETURN.test(r) || !/^[\w-]{43}$/.test(h) || q.get('code_challenge_method') !== 'S256' || !/^[\w-]{16,128}$/.test(n)) return null;
  return { p, r, n, h, t: Date.now() };
}
/* Vexo también pide permiso para leer la clave de transmisión, y así nadie tiene que copiarla. Kick rechaza el inicio de
   sesión si ese permiso no está marcado en la página de la aplicación, por eso allí hay que activarlo con KICK_STREAM_KEY. */
const streamScope = (env, p) => (p === 'kick' && String(env.KICK_STREAM_KEY || '').toLowerCase() !== 'on' ? '' : PROVIDERS[p].stream || '');
function backToApp(st, params) {
  return Response.redirect(st.r + '?' + new URLSearchParams({ ...params, state: st.n }), 302);
}

async function authStart(env, req, url, p) {
  const P = PROVIDERS[p];
  if (!P || !P.id(env) || !P.secret(env)) return new Response('Proveedor no configurado en el servidor', { status: 404 });
  if (url.searchParams.get('profile') === 'astra') {
    const st = appStart(p, url.searchParams);
    const extra = url.searchParams.get('stream') === '1' ? streamScope(env, p) : '';
    return st ? toProvider(env, url, p, st, extra ? P.astra + ' ' + extra : P.astra) : new Response('Faltan datos para iniciar sesión desde Astra', { status: 400 });
  }
  const ret = url.searchParams.get('return') || '';
  let retOrigin = '';
  try { const r = new URL(ret); if (!/^https?:$/.test(r.protocol)) throw 0; retOrigin = r.origin; } catch { return new Response('Falta la página de vuelta (return)', { status: 400 }); }
  if (!origins(env).length && !/^(https:|http:\/\/localhost|http:\/\/127\.0\.0\.1)/.test(retOrigin))
    return new Response('La página de vuelta debe ser https o localhost', { status: 400 });
  if (!originAllowed(env, retOrigin)) return new Response('Esta página no está autorizada en ALLOWED_ORIGINS del servidor: ' + retOrigin, { status: 403 });
  const st = { p, r: ret, n: (url.searchParams.get('nonce') || '').slice(0, 64), t: Date.now() };
  // cada panel pide solo los permisos que usa: TyraPanel (título y categoría), TyraPulse (clips y estadísticas)
  const prof = url.searchParams.get('profile');
  const scope = (prof === 'panel' || prof === 'pulse') && P[prof] ? P[prof] : P.scope;
  return toProvider(env, url, p, st, scope);
}
async function toProvider(env, url, p, st, scope) {
  const P = PROVIDERS[p];
  const q = { client_id: P.id(env), redirect_uri: url.origin + '/auth/' + p + '/callback', response_type: 'code', scope, ...P.extra };
  if (P.pkce) {
    st.v = b64url(crypto.getRandomValues(new Uint8Array(48)));
    q.code_challenge = await sha256(st.v);
    q.code_challenge_method = 'S256';
  }
  q.state = await seal(env, st);
  return Response.redirect(P.auth + '?' + new URLSearchParams(q), 302);
}
async function authCallback(env, req, url, p) {
  const P = PROVIDERS[p];
  if (!P) return new Response('Proveedor desconocido', { status: 404 });
  let st;
  try { st = await unseal(env, url.searchParams.get('state')); } catch { return new Response('Inicio de sesión caducado o no válido. Vuelve a intentarlo desde TyraChat.', { status: 400 }); }
  if (st.p !== p || Date.now() - st.t > 15 * 60000) return new Response('Inicio de sesión caducado. Vuelve a intentarlo desde TyraChat.', { status: 400 });
  const err = url.searchParams.get('error');
  if (st.h) {
    if (err) return backToApp(st, { error: err });
    return backToApp(st, { code: await seal(env, { p, h: st.h, v: st.v, c: url.searchParams.get('code') || '', t: Date.now() }) });
  }
  if (err) return backTo(st.r, { tc: p, nonce: st.n, error: url.searchParams.get('error_description') || err });
  const { ok, j } = await askTokens(env, p, { grant_type: 'authorization_code', code: url.searchParams.get('code') || '', ...codeFields(url, p, st.v) });
  if (!ok) return backTo(st.r, { tc: p, nonce: st.n, error: 'No se pudo completar: ' + tokenError(j) });
  return backTo(st.r, {
    tc: p, nonce: st.n, access_token: j.access_token, refresh_token: j.refresh_token || '',
    expires_in: String(j.expires_in || ''), scope: scopeText(j)
  });
}
const codeFields = (url, p, verifier) => ({ redirect_uri: url.origin + '/auth/' + p + '/callback', ...(verifier ? { code_verifier: verifier } : {}) });
const scopeText = j => (Array.isArray(j.scope) ? j.scope.join(' ') : (j.scope || ''));
const tokenError = j => j.error_description || j.message || j.error || 'la plataforma no respondió';
async function askTokens(env, p, fields) {
  const P = PROVIDERS[p];
  try {
    const r = await fetch(P.token, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: new URLSearchParams({ ...fields, client_id: P.id(env), client_secret: P.secret(env) })
    });
    const j = await r.json().catch(() => ({}));
    return { ok: r.ok && !!j.access_token, status: r.status, j };
  } catch { return { ok: false, status: 0, j: {} }; }
}
// Un 401 quiere decir que hay que volver a iniciar sesión; un 502, que se puede volver a intentar.
const tokenFailure = (env, req, { status, j }) => json(env, req, { error: tokenError(j) }, status === 400 || status === 401 ? 401 : 502);
async function authToken(env, req, url, p) {
  const P = PROVIDERS[p];
  if (!P.id(env) || !P.secret(env)) return json(env, req, { error: 'proveedor no configurado' }, 404);
  if (req.headers.get('Origin')) return json(env, req, { error: 'solo para Astra' }, 403);
  const body = await req.text();
  if (body.length > 8000) return json(env, req, { error: 'demasiado grande' }, 413);
  const q = new URLSearchParams(body);
  let fields;
  if (q.get('grant_type') === 'refresh_token' && q.get('refresh_token')) {
    fields = { grant_type: 'refresh_token', refresh_token: q.get('refresh_token') };
  } else {
    let code;
    try { code = await unseal(env, q.get('code')); } catch { code = {}; }
    const valid = code.c && code.p === p && Date.now() - code.t < APP_CODE_TIME && (await sha256(q.get('code_verifier') || '')) === code.h;
    if (!valid) return json(env, req, { error: 'El código no es válido o ha caducado' }, 400);
    fields = { grant_type: 'authorization_code', code: code.c, ...codeFields(url, p, code.v) };
  }
  const answer = await askTokens(env, p, fields);
  if (!answer.ok) return tokenFailure(env, req, answer);
  const j = answer.j;
  // La API de Twitch también pide saber de qué aplicación es la sesión. No es un secreto.
  return json(env, req, { access_token: j.access_token, refresh_token: j.refresh_token || '', expires_in: j.expires_in || 0, scope: scopeText(j), client_id: P.id(env) });
}
async function authRefresh(env, req, p) {
  const P = PROVIDERS[p];
  if (!P || !P.id(env) || !P.secret(env)) return json(env, req, { error: 'proveedor no configurado' }, 404);
  const o = req.headers.get('Origin');
  if (o && !originAllowed(env, o)) return json(env, req, { error: 'origen no autorizado' }, 403);
  const { refresh_token } = await req.json().catch(() => ({}));
  if (!refresh_token) return json(env, req, { error: 'falta refresh_token' }, 400);
  const answer = await askTokens(env, p, { grant_type: 'refresh_token', refresh_token });
  if (!answer.ok) return tokenFailure(env, req, answer);
  const j = answer.j;
  return json(env, req, { access_token: j.access_token, refresh_token: j.refresh_token || '', expires_in: j.expires_in || 0 });
}

// --- kick
// Clave pública oficial de Kick (docs.kick.com → Webhooks). Se intenta descargar la vigente
// y, si falla, se usa esta.
const KICK_PEM = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAq/+l1WnlRrGSolDMA+A8
6rAhMbQGmQ2SapVcGM3zq8ANXjnhDWocMqfWcTd95btDydITa10kDvHzw9WQOqp2
MZI7ZyrfzJuz5nhTPCiJwTwnEtWft7nV14BYRDHvlfqPUaZ+1KR4OCaO/wWIk/rQ
L/TjY0M70gse8rlBkbo2a8rKhu69RQTRsoaf4DVhDPEeSeI5jVrRDGAMGL3cGuyY
6CLKGdjVEM78g3JfYOvDU/RvfqD7L89TZ3iN94jrmWdGz34JNlEI5hqK8dd7C5EF
BEbZ5jgB8s8ReQV8H+MkuffjdAj3ajDDX3DOJMIut1lBrUVD1AaSrGCKHooWoL2e
twIDAQAB
-----END PUBLIC KEY-----`;
const ALG = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
function pemToDer(pem) {
  const bin = atob(String(pem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}
const importPem = pem => crypto.subtle.importKey('spki', pemToDer(pem), ALG, false, ['verify']);
let keyPromise = null;
function getKey() {
  if (!keyPromise) {
    keyPromise = (async () => {
      try {
        const r = await fetch('https://api.kick.com/public/v1/public-key');
        const j = await r.json();
        const pem = j && j.data && (j.data.public_key || j.data.publicKey);
        if (pem) return await importPem(pem);
      } catch {}
      return importPem(KICK_PEM);
    })().catch(e => { keyPromise = null; throw e; });
  }
  return keyPromise;
}
async function kickVerify(env, req, raw) {
  if (String(env.KICK_VERIFY || 'on').toLowerCase() === 'off') return true;
  const id = req.headers.get('Kick-Event-Message-Id'), ts = req.headers.get('Kick-Event-Message-Timestamp'), sig = req.headers.get('Kick-Event-Signature');
  if (!id || !ts || !sig) return false;
  let sigBytes;
  try { sigBytes = Uint8Array.from(atob(sig), c => c.charCodeAt(0)); } catch { return false; }
  // lo firmado es "<message-id>.<timestamp>.<cuerpo crudo>"
  const head = enc.encode(id + '.' + ts + '.');
  const data = new Uint8Array(head.length + raw.length);
  data.set(head, 0); data.set(raw, head.length);
  try { return await crypto.subtle.verify(ALG, await getKey(), sigBytes, data); } catch { return false; }
}
const slugOk = s => /^[a-z0-9_-]{1,50}$/.test(s);
async function kickWebhook(env, req, ctx) {
  const raw = new Uint8Array(await req.arrayBuffer());
  if (!(await kickVerify(env, req, raw))) return new Response('firma no válida', { status: 401 });
  let data; try { data = JSON.parse(dec.decode(raw)); } catch { return new Response('JSON no válido', { status: 400 }); }
  const b = data.broadcaster || {};
  const slug = String(b.channel_slug || b.username || '').toLowerCase();
  if (!slugOk(slug)) return new Response('ok');      // 200 igual, para que Kick no cancele la suscripción
  const msg = JSON.stringify({ type: req.headers.get('Kick-Event-Type') || '', id: req.headers.get('Kick-Event-Message-Id') || '', data });
  const room = env.ROOMS.get(env.ROOMS.idFromName(slug));
  ctx.waitUntil(room.fetch('https://room/broadcast', { method: 'POST', body: msg }).catch(() => {}));
  return new Response('ok');
}

/* Una "sala" por canal. Para Kick reparte los webhooks; para YouTube lee el chat
   una sola vez y lo reparte a todos los que lo están mirando (TyraChat, mods, OBS).
   Usa la API de hibernación: no gasta mientras nadie escribe. */
export class Room extends DurableObject {
  constructor(state, env) {
    super(state, env);
    this.recent = [];
    this.yt = null;
    // TyraChat manda "ping" cada 30 s; se responde sin despertar al objeto
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === '/broadcast') {
      const msg = await req.text();
      try {
        const m = JSON.parse(msg);
        if (m.id && this.recent.includes(m.id)) return new Response('dup');   // Kick reintenta si tarda
        if (m.id) { this.recent.push(m.id); if (this.recent.length > 200) this.recent.shift(); }
      } catch {}
      for (const ws of this.ctx.getWebSockets()) { try { ws.send(msg); } catch {} }
      return new Response('ok');
    }
    if (url.pathname === '/yt/ws') return this.ytJoin(url.searchParams.get('ch') || '');
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1]);
    pair[1].send(JSON.stringify({ type: 'hello', v: VERSION }));
    return new Response(null, { status: 101, webSocket: pair[0] });
  }
  webSocketMessage(ws, msg) { if (msg === 'ping') { try { ws.send('pong'); } catch {} } }
  webSocketClose(ws, code, reason) { try { ws.close(code, reason); } catch {} }
  webSocketError(ws) { try { ws.close(1011, 'error'); } catch {} }

  // --- youtube
  async ytJoin(ch) {
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1], ['yt']);
    if (!this.yt || this.yt.target !== ch) {
      this.yt = ytFresh(ch);
      await this.ctx.storage.put('yt', ch);
    }
    const y = this.yt;
    pair[1].send(JSON.stringify({ type: 'yt-hello', v: VERSION, state: y.state, title: y.title, videoId: y.videoId, history: y.history }));
    if ((await this.ctx.storage.getAlarm()) == null) await this.ctx.storage.setAlarm(Date.now() + 20);
    return new Response(null, { status: 101, webSocket: pair[0] });
  }
  ytSend(obj) {
    const msg = JSON.stringify(obj);
    for (const ws of this.ctx.getWebSockets('yt')) { try { ws.send(msg); } catch {} }
  }
  ytSet(state) {
    const y = this.yt;
    if (y.state === state && y.sent === state + y.videoId) return;
    y.state = state; y.sent = state + y.videoId;
    this.ytSend({ type: 'yt-status', state, title: y.title, videoId: y.videoId });
  }
  async alarm() {
    if (!this.ctx.getWebSockets('yt').length) { this.yt = null; return; }    // nadie mirando: se para
    if (!this.yt) {
      const ch = await this.ctx.storage.get('yt');
      if (!ch) return;
      this.yt = ytFresh(ch);
    }
    const y = this.yt;
    let wait;
    try { wait = await this.ytStep(); }
    catch {
      y.fails++;
      if (y.fails === 3) { y.sent = 'error'; this.ytSend({ type: 'yt-status', state: 'error', title: y.title, videoId: y.videoId }); }
      if (y.fails >= 5) { y.state = 'search'; y.fails = 0; }
      wait = Math.min(30000, 2000 * Math.max(1, y.fails));
    }
    await this.ctx.storage.setAlarm(Date.now() + wait);
  }
  async ytStep() {
    const y = this.yt;
    if (y.state !== 'live') {
      const found = await ytFindLive(y.target);
      // sin directo, o youtube aún apunta al que ya terminó: se espera en silencio
      if (!found.vid || y.ended.has(found.vid)) { y.videoId = ''; this.ytSet('offline'); return 60000; }
      if (found.title) y.title = found.title;
      y.videoId = found.vid;
      const chat = await ytOpenChat(found.vid);
      if (!chat) { this.ytSet('nochat'); return 60000; }
      Object.assign(y, chat, { fails: 0, first: true });
      this.ytSet('live');
      return 200;
    }
    const r = await fetch('https://www.youtube.com/youtubei/v1/live_chat/get_live_chat?prettyPrint=false' + (y.key ? '&key=' + encodeURIComponent(y.key) : ''), {
      method: 'POST',
      headers: { ...YT_HEADERS, 'Content-Type': 'application/json', Origin: 'https://www.youtube.com' },
      body: JSON.stringify({ context: { client: { clientName: 'WEB', clientVersion: y.ver, hl: 'es', gl: 'US' } }, continuation: y.cont })
    });
    if (r.status === 429) { y.fails++; return 15000; }
    if (!r.ok) throw new Error('youtube ' + r.status);
    const j = await r.json();
    const lc = j.continuationContents && j.continuationContents.liveChatContinuation;
    const next = lc && ytCont(lc.continuations);
    if (!lc || !next) {
      if (y.alt) { y.cont = y.alt; y.alt = ''; return 200; }
      if (y.videoId) y.ended.add(y.videoId);
      this.ytSet('ended');
      y.state = 'search'; y.history = [];
      return 30000;
    }
    y.cont = next.cont; y.alt = ''; y.fails = 0;
    let acts = (lc.actions || []).filter(ytUseful);
    if (y.first) { acts = acts.slice(-15); y.first = false; }
    if (acts.length) {
      acts = JSON.parse(JSON.stringify(acts, ytSlim));
      for (const a of acts) {
        if (a.addChatItemAction) y.history.push(a);
        const del = a.removeChatItemAction || a.markChatItemAsDeletedAction;
        if (del) y.history = y.history.filter(h => ytItemId(h) !== del.targetItemId);
      }
      if (y.history.length > 25) y.history = y.history.slice(-25);
      this.ytSend({ type: 'yt', actions: acts });
    }
    return Math.min(Math.max(next.wait || 3000, 2500), 8000);
  }
}
// --- youtube
const YT_HEADERS = { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36', 'Accept-Language': 'es-ES,es;q=0.9,en;q=0.8', Cookie: 'SOCS=CAI; CONSENT=YES+1' };
const YT_TARGET = /^(v:[\w-]{11}|c:UC[\w-]{22}|@[^\s/?#]{1,100})$/u;
const ytFresh = target => ({ target, state: 'search', sent: '', title: '', videoId: '', key: '', ver: '', cont: '', alt: '', fails: 0, first: true, history: [], ended: new Set() });
const YT_DROP = new Set(['trackingParams', 'contextMenuEndpoint', 'contextMenuAccessibility', 'clientId', 'loggingDirectives', 'commandMetadata', 'webCommandMetadata', 'beforeContentButtons', 'engagementPanelTargetId']);
const ytSlim = (k, v) => (YT_DROP.has(k) ? undefined : v);
const YT_ITEMS = ['liveChatTextMessageRenderer', 'liveChatPaidMessageRenderer', 'liveChatPaidStickerRenderer', 'liveChatMembershipItemRenderer', 'liveChatSponsorshipsGiftPurchaseAnnouncementRenderer'];
function ytUseful(a) {
  if (a.addChatItemAction) { const it = a.addChatItemAction.item || {}; return YT_ITEMS.some(k => it[k]); }
  return !!(a.removeChatItemAction || a.markChatItemAsDeletedAction || a.removeChatItemByAuthorAction || a.markChatItemsByAuthorAsDeletedAction);
}
function ytItemId(a) {
  const it = (a.addChatItemAction && a.addChatItemAction.item) || {};
  for (const k of YT_ITEMS) if (it[k]) return it[k].id;
  return '';
}
function ytCont(list) {
  const c = (list || [])[0] || {};
  const d = c.invalidationContinuationData || c.timedContinuationData || c.reloadContinuationData;
  return d && d.continuation ? { cont: d.continuation, wait: Number(d.timeoutMs) || 0 } : null;
}
const htmlDecode = s => String(s || '').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
async function ytFindLive(target) {
  if (target.startsWith('v:')) return { vid: target.slice(2), title: '' };
  const path = target.startsWith('c:') ? 'channel/' + target.slice(2) : '@' + encodeURIComponent(target.slice(1));
  const r = await fetch('https://www.youtube.com/' + path + '/live', { headers: YT_HEADERS, redirect: 'follow' });
  if (!r.ok && r.status !== 404) throw new Error('youtube ' + r.status);
  const html = await r.text();
  const m = /<link rel="canonical" href="https:\/\/www\.youtube\.com\/watch\?v=([\w-]{11})"/.exec(html);
  const t = /<meta name="title" content="([^"]*)"/.exec(html);
  return { vid: m ? m[1] : '', title: t ? htmlDecode(t[1]) : '' };
}
async function ytOpenChat(vid) {
  const r = await fetch('https://www.youtube.com/live_chat?is_popout=1&v=' + vid, { headers: YT_HEADERS });
  if (!r.ok) throw new Error('youtube ' + r.status);
  const html = await r.text();
  const m = /(?:window\["ytInitialData"\]|var ytInitialData)\s*=\s*(\{[\s\S]+?\});\s*<\/script>/.exec(html);
  let data = null;
  try { data = m ? JSON.parse(m[1]) : null; } catch {}
  const lcr = data && data.contents && data.contents.liveChatRenderer;
  if (!lcr) return null;
  const def = ytCont(lcr.continuations);
  let all = '';
  try {
    const items = lcr.header.liveChatHeaderRenderer.viewSelector.sortFilterSubMenuRenderer.subMenuItems;
    all = items[items.length - 1].continuation.reloadContinuationData.continuation;
  } catch {}
  const cont = all || (def && def.cont) || '';
  if (!cont) return null;
  return {
    key: (/"INNERTUBE_API_KEY":"([^"]+)"/.exec(html) || [])[1] || '',
    ver: (/"INNERTUBE_CLIENT_VERSION":"([^"]+)"/.exec(html) || [])[1] || '2.20260101.00.00',
    cont, alt: all && def ? def.cont : ''
  };
}
// pasarela para relays/páginas antiguas: solo deja pasar estas URLs
const YT_WEB_OK = /^https:\/\/www\.youtube\.com\/(?:live_chat\?|youtubei\/v1\/live_chat\/get_live_chat\?|@[^/?#\s]{1,100}\/live$|channel\/UC[\w-]{22}\/live$)/;
async function ytWebProxy(env, req, url) {
  const o = req.headers.get('Origin');
  if (o && !originAllowed(env, o)) return json(env, req, { error: 'origen no autorizado' }, 403);
  const target = url.searchParams.get('url') || '';
  if (!YT_WEB_OK.test(target)) return json(env, req, { error: 'url no permitida' }, 400);
  const init = { method: 'GET', redirect: 'follow', headers: { ...YT_HEADERS } };
  if (req.method === 'POST') {
    if (!target.includes('/youtubei/')) return json(env, req, { error: 'método no permitido' }, 405);
    const body = await req.text();
    if (body.length > 20000) return json(env, req, { error: 'demasiado grande' }, 413);
    init.method = 'POST'; init.body = body;
    init.headers['Content-Type'] = 'application/json';
    init.headers.Origin = 'https://www.youtube.com';
  }
  const r = await fetch(target, init);
  return new Response(r.body, { status: r.status, headers: cors(env, req, { 'Content-Type': r.headers.get('Content-Type') || 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }) });
}
async function ytProxy(env, req, url) {
  if (!env.YOUTUBE_API_KEY) return json(env, req, { error: { message: 'El servidor no tiene YOUTUBE_API_KEY' } }, 404);
  const o = req.headers.get('Origin');
  if (o && !originAllowed(env, o)) return json(env, req, { error: { message: 'origen no autorizado' } }, 403);
  const path = url.pathname.slice('/yt/api/'.length);
  if (!YT_PATHS.has(path) || req.method !== 'GET') return json(env, req, { error: { message: 'ruta no permitida' } }, 400);
  const q = new URLSearchParams(url.search);
  q.delete('key'); q.delete('mine'); q.set('key', env.YOUTUBE_API_KEY);
  const r = await fetch('https://www.googleapis.com/youtube/v3/' + path + '?' + q);
  return new Response(r.body, { status: r.status, headers: cors(env, req, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }) });
}
async function ytLive(env, req, url) {
  const ch = (url.searchParams.get('channel') || '').trim();
  if (!/^(UC[\w-]{22}|@[^\s/?#]{1,100})$/.test(ch)) return json(env, req, { error: 'canal no válido' }, 400);
  const page = 'https://www.youtube.com/' + (ch[0] === '@' ? encodeURIComponent(ch).replace('%40', '@') : 'channel/' + ch) + '/live';
  try {
    const r = await fetch(page, { headers: { 'Accept-Language': 'es-ES,es;q=0.9,en;q=0.8', 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36', Cookie: 'SOCS=CAI; CONSENT=YES+1' } });
    const html = await r.text();
    const m = /<link rel="canonical" href="https:\/\/www\.youtube\.com\/watch\?v=([\w-]{11})"/.exec(html);
    return json(env, req, { videoId: m ? m[1] : null });
  } catch { return json(env, req, { videoId: null }); }
}

// --- youtube: espectadores de un directo, sin API ni cuota (lo mismo que pide la página del vídeo)
async function ytStats(env, req, url) {
  const o = req.headers.get('Origin');
  if (o && !originAllowed(env, o)) return json(env, req, { error: 'origen no autorizado' }, 403);
  const v = url.searchParams.get('v') || '';
  if (!/^[\w-]{11}$/.test(v)) return json(env, req, { error: 'vídeo no válido' }, 400);
  try {
    const r = await fetch('https://www.youtube.com/youtubei/v1/updated_metadata?prettyPrint=false', {
      method: 'POST',
      headers: { ...YT_HEADERS, 'Content-Type': 'application/json', Origin: 'https://www.youtube.com' },
      body: JSON.stringify({ context: { client: { clientName: 'WEB', clientVersion: '2.20260101.00.00', hl: 'en', gl: 'US' } }, videoId: v })
    });
    if (!r.ok) return json(env, req, { error: 'youtube ' + r.status }, 502);
    const j = await r.json();
    let viewers = null, live = false;
    for (const a of j.actions || []) {
      const vc = a.updateViewershipAction && a.updateViewershipAction.viewCount && a.updateViewershipAction.viewCount.videoViewCountRenderer;
      if (!vc) continue;
      live = !!vc.isLive;
      const raw = vc.originalViewCount || (vc.viewCount && (vc.viewCount.simpleText || (vc.viewCount.runs || []).map(x => x.text).join(''))) || '';
      const n = Number(String(raw).replace(/[^\d]/g, ''));
      if (raw !== '' && !isNaN(n)) viewers = n;
    }
    return new Response(JSON.stringify({ live, viewers }), { headers: cors(env, req, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=15' }) });
  } catch { return json(env, req, { error: 'youtube no responde' }, 502); }
}

// --- kick: datos públicos del canal (la API oficial a veces no trae la categoría si no estás en directo)
async function kickChannelPublic(env, req, slug) {
  if (!/^[\w-]{1,40}$/.test(slug)) return json(env, req, { error: 'canal no válido' }, 400);
  const o = req.headers.get('Origin');
  if (o && !originAllowed(env, o)) return json(env, req, { error: 'origen no autorizado' }, 403);
  const get = async path => {
    try {
      const r = await fetch('https://kick.com' + path, { headers: { Accept: 'application/json', 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36' } });
      return r.ok ? await r.json().catch(() => null) : null;
    } catch { return null; }
  };
  // la API web de Kick a veces rechaza una ruta y acepta otra: se prueban en orden
  const c = (await get('/api/v2/channels/' + slug)) || (await get('/api/v1/channels/' + slug));
  if (!c) return json(env, req, { error: 'kick no responde' }, 502);
  const pick = cat => cat && cat.id && cat.name ? { id: cat.id, name: cat.name, thumbnail: (cat.banner && (cat.banner.src || cat.banner.url || (typeof cat.banner === 'string' ? cat.banner : ''))) || cat.thumbnail || '' } : null;
  let live = c.livestream || null;
  let category = live && (pick((live.categories || [])[0]) || pick(live.category));
  if (!category) category = pick((c.recent_categories || [])[0]) || pick(c.category);
  let videos;
  const getVideos = async () => {
    if (videos === undefined) {
      const v = await get('/api/v2/channels/' + slug + '/videos');
      videos = Array.isArray(v) ? v : Array.isArray(c.previous_livestreams) ? c.previous_livestreams : [];
    }
    return videos;
  };
  if (!category) {
    // sin directo ni historial: la categoría del último video del canal
    const last = (await getVideos())[0];
    if (last) category = pick((last.categories || [])[0]) || pick(last.category);
  }
  // ?history=1 → títulos de tus directos anteriores (para las ideas de título del panel)
  let history;
  if (new URL(req.url).searchParams.get('history') === '1') {
    history = (await getVideos()).slice(0, 30).map(v => ({
      title: String(v.session_title || (v.video && v.video.title) || '').slice(0, 160),
      category: (((v.categories || [])[0]) || v.category || {}).name || ''
    })).filter(h => h.title);
  }
  const user = c.user || {};
  return new Response(JSON.stringify({
    live: !!live, title: (live && live.session_title) || '', category, tags: (live && live.tags) || [], avatar: user.profile_pic || user.profilepic || '', history,
    viewers: live ? Number(live.viewer_count || live.viewers || 0) : 0,
    followers: Number(c.followers_count != null ? c.followers_count : c.followersCount) || null,
    started: (live && (live.start_time || live.created_at)) || null, recent: (c.recent_categories || []).map(x => x && x.name).filter(Boolean).slice(0, 10) }), {
    headers: cors(env, req, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=30' })
  });
}
// --- kick emotes
async function kickEmotes(env, req, slug) {
  if (!/^[\w-]{1,40}$/.test(slug)) return json(env, req, { error: 'canal no válido' }, 400);
  const r = await fetch('https://kick.com/emotes/' + slug, { headers: { Accept: 'application/json', 'User-Agent': 'Mozilla/5.0 TyraChat' } });
  if (!r.ok) return json(env, req, { error: 'kick ' + r.status }, 502);
  return new Response(r.body, { status: 200, headers: cors(env, req, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=600' }) });
}

// --- router
export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(env, req) });
    try {
      if (path === '/') return new Response('TyraChat relay OK · v' + VERSION, { headers: cors(env, req, { 'Content-Type': 'text/plain; charset=utf-8' }) });
      if (path === '/config') {
        const has = p => !!(PROVIDERS[p].id(env) && PROVIDERS[p].secret(env));
        return json(env, req, {
          ok: true, name: 'TyraChat', version: VERSION,
          oauth: { twitch: has('twitch'), kick: has('kick'), youtube: has('youtube') },
          youtube: { proxy: !!env.YOUTUBE_API_KEY, live: true, inner: true, room: true },
          kick: { relay: true, emotes: true, channel: true }, panel: true, pulse: { ytStats: true, kickStats: true }, astra: true, streamKeys: { twitch: !!streamScope(env, 'twitch'), kick: !!streamScope(env, 'kick') },
          originsLocked: origins(env).length > 0
        });
      }
      if (path === '/webhook') return req.method === 'POST' ? kickWebhook(env, req, ctx) : new Response('Usa POST', { status: 405 });
      if (path === '/ws') {
        if ((req.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') return new Response('Se esperaba un WebSocket', { status: 426 });
        const ch = (url.searchParams.get('channel') || '').trim().toLowerCase();
        if (!slugOk(ch)) return new Response('Canal no válido', { status: 400 });
        return env.ROOMS.get(env.ROOMS.idFromName(ch)).fetch(req);
      }
      let m;
      if ((m = /^\/auth\/(twitch|kick|youtube)\/start$/.exec(path))) return authStart(env, req, url, m[1]);
      if ((m = /^\/auth\/(twitch|kick|youtube)\/callback$/.exec(path))) return authCallback(env, req, url, m[1]);
      if ((m = /^\/auth\/(twitch|kick|youtube)\/refresh$/.exec(path)) && req.method === 'POST') return authRefresh(env, req, m[1]);
      if ((m = /^\/auth\/(twitch|kick|youtube)\/token$/.exec(path)) && req.method === 'POST') return authToken(env, req, url, m[1]);
      if (path === '/yt/ws') {
        if ((req.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') return new Response('Se esperaba un WebSocket', { status: 426 });
        const o = req.headers.get('Origin');
        if (o && !originAllowed(env, o)) return new Response('origen no autorizado', { status: 403 });
        const ch = (url.searchParams.get('ch') || '').trim();
        if (!YT_TARGET.test(ch)) return new Response('Canal no válido', { status: 400 });
        const key = ch.startsWith('@') ? ch.toLowerCase() : ch;
        return env.ROOMS.get(env.ROOMS.idFromName('yt|' + key)).fetch(new Request(url.origin + '/yt/ws?ch=' + encodeURIComponent(key), req));
      }
      if (path === '/yt/proxy') return ytWebProxy(env, req, url);
      if (path.startsWith('/yt/api/')) return ytProxy(env, req, url);
      if (path === '/yt/live') return ytLive(env, req, url);
      if (path === '/yt/stats') return ytStats(env, req, url);
      if ((m = /^\/kick\/emotes\/([^/]+)$/.exec(path))) return kickEmotes(env, req, decodeURIComponent(m[1]).toLowerCase());
      if ((m = /^\/kick\/channel\/([^/]+)$/.exec(path))) return kickChannelPublic(env, req, decodeURIComponent(m[1]).toLowerCase());
      return new Response('No encontrado', { status: 404, headers: cors(env, req) });
    } catch (e) {
      return json(env, req, { error: 'Error del servidor: ' + (e && e.message || e) }, 500);
    }
  }
};
