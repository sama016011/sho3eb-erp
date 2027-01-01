// Sho3eb ERP - WhatsApp Web gateway (trial mode). Links a WhatsApp number as a "linked device" by QR code and exposes a small
// HTTP API behind the server's HTTPS link at /wa/*. One session per company; each session is protected by its own token
// (the first start call registers the token, later calls must present it). Unofficial: use a test number.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import pino from 'pino';
import QRCode from 'qrcode';
import * as B from '@whiskeysockets/baileys';
const M = (B.default && B.default.useMultiFileAuthState) ? B.default : B; // CommonJS build (v6) or ESM build (v7)
const makeWASocket = (typeof M.default === 'function' ? M.default : null) || M.makeWASocket || (typeof B.default === 'function' ? B.default : null);
const { useMultiFileAuthState, DisconnectReason, fetchLatestBaileysVersion } = M;
const ROOT = process.env.WA_ROOT || '/opt/sho3eb/wa';
const PORT = +process.env.WA_PORT || 3100;
const AUTH = path.join(ROOT, 'auth');
const TOK = path.join(ROOT, 'tokens.json');
fs.mkdirSync(AUTH, { recursive: true });
const log = pino({ level: 'silent' });
let tokens = {}; try { tokens = JSON.parse(fs.readFileSync(TOK, 'utf8')); } catch (e) {}
const saveTokens = () => fs.writeFileSync(TOK, JSON.stringify(tokens), { mode: 0o600 });
const S = {}; // sid -> {sock,state,qr,me,err,sent,failed,since}
const okSid = s => /^[a-z0-9][a-z0-9_-]{1,60}$/i.test(s);
const jid = to => String(to || '').replace(/\D/g, '') + '@s.whatsapp.net';
async function start(sid) {
  const cur = S[sid]; if (cur && cur.sock && ['open', 'qr', 'connecting'].includes(cur.state)) return cur;
  const st = S[sid] = Object.assign(cur || { sent: 0, failed: 0 }, { state: 'connecting', qr: null, err: null, since: Date.now() });
  const dir = path.join(AUTH, sid); fs.mkdirSync(dir, { recursive: true });
  const { state, saveCreds } = await useMultiFileAuthState(dir);
  let version; try { version = (await fetchLatestBaileysVersion()).version; } catch (e) {}
  const sock = makeWASocket({ version, auth: state, logger: log, printQRInTerminal: false, browser: ['Sho3eb ERP', 'Chrome', '1.0'], markOnlineOnConnect: false, syncFullHistory: false });
  st.sock = sock;
  sock.ev.on('creds.update', saveCreds);
  sock.ev.on('connection.update', async u => {
    if (u.qr) { st.state = 'qr'; try { st.qr = await QRCode.toDataURL(u.qr, { margin: 1, width: 320 }); } catch (e) { st.qr = null; } }
    if (u.connection === 'open') { st.state = 'open'; st.qr = null; st.me = sock.user ? { id: sock.user.id, name: sock.user.name || '' } : null; }
    if (u.connection === 'close') {
      const code = u.lastDisconnect && u.lastDisconnect.error && u.lastDisconnect.error.output ? u.lastDisconnect.error.output.statusCode : 0;
      st.sock = null;
      if (code === DisconnectReason.loggedOut) { st.state = 'logged_out'; st.me = null; try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) {} }
      else { st.state = 'reconnecting'; st.err = String(code || 'closed'); setTimeout(() => start(sid).catch(e => { st.state = 'error'; st.err = String(e.message || e); }), 4000); }
    }
  });
  return st;
}
// outbox on this server's database (password-reset codes, order messages…) — taken with the gateway's own secret
const API = process.env.WA_API || 'http://127.0.0.1:3000';
let SECRET = ''; try { SECRET = fs.readFileSync(path.join(ROOT, 'gw.secret'), 'utf8').trim(); } catch (e) {}
const sidOf = l => String(l || '').toLowerCase().replace(/[^a-z0-9_-]/g, '-').slice(0, 60);
async function dbRpc(fn, args) { const r = await fetch(API + '/rpc/' + fn, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(args) }); if (!r.ok) throw new Error(fn + ' ' + r.status); return r.json(); }
let pumping = false;
async function pump() {
  if (!SECRET || pumping) return; pumping = true;
  try {
    const rows = await dbRpc('erp_wa_outbox_take', { _secret: SECRET, _limit: 10 }) || [];
    for (const m of rows) {
      const st = S[sidOf(m.link)]; let ok = false, err = '';
      if (st && st.state === 'open' && st.sock) { try { await st.sock.sendMessage(jid(m.to_phone), { text: m.body }); ok = true; st.sent++; } catch (e) { err = String(e.message || e); st.failed++; } }
      else err = 'session ' + sidOf(m.link) + ' not connected';
      await dbRpc('erp_wa_outbox_done', { _secret: SECRET, _id: m.id, _ok: ok, _err: err }).catch(() => {});
      await new Promise(r => setTimeout(r, 1500));
    }
  } catch (e) {} finally { pumping = false; }
}
setInterval(pump, 4000);
// resume linked sessions after a restart
for (const sid of fs.readdirSync(AUTH)) { if (okSid(sid) && fs.existsSync(path.join(AUTH, sid, 'creds.json'))) start(sid).catch(() => {}); }
const send = (res, code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'content-type,x-wa-token', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS' }); res.end(JSON.stringify(obj)); };
const body = req => new Promise((ok, no) => { let b = ''; req.on('data', c => { b += c; if (b.length > 25e6) { no(new Error('too large')); req.destroy(); } }); req.on('end', () => { try { ok(b ? JSON.parse(b) : {}); } catch (e) { no(e); } }); });
http.createServer(async (req, res) => {
  try {
    if (req.method === 'OPTIONS') return send(res, 204, {});
    const u = new URL(req.url, 'http://x'); const p = u.pathname.replace(/^\/wa/, '');
    if (p === '/' || p === '/health') return send(res, 200, { ok: true, service: 'sho3eb-wa', sessions: Object.keys(S).length, outbox: !!SECRET });
    const m = p.match(/^\/s\/([^/]+)\/(start|status|send|send-file|logout)$/); if (!m) return send(res, 404, { ok: false, err: 'not found' });
    const [, sid, act] = m; if (!okSid(sid)) return send(res, 400, { ok: false, err: 'bad session' });
    const tok = String(req.headers['x-wa-token'] || ''); if (tok.length < 16) return send(res, 401, { ok: false, err: 'token required' });
    if (!tokens[sid]) { if (act !== 'start') return send(res, 401, { ok: false, err: 'session not registered' }); tokens[sid] = tok; saveTokens(); }
    else if (tokens[sid] !== tok) return send(res, 403, { ok: false, err: 'bad token' });
    if (act === 'start') { const st = await start(sid); return send(res, 200, { ok: true, state: st.state }); }
    const st = S[sid];
    if (act === 'status') return send(res, 200, { ok: true, state: st ? st.state : 'stopped', qr: st && st.state === 'qr' ? st.qr : null, me: st ? st.me : null, sent: st ? st.sent : 0, failed: st ? st.failed : 0, err: st ? st.err : null });
    if (act === 'logout') { if (st && st.sock) { try { await st.sock.logout(); } catch (e) {} } try { fs.rmSync(path.join(AUTH, sid), { recursive: true, force: true }); } catch (e) {} delete S[sid]; return send(res, 200, { ok: true }); }
    if (!st || st.state !== 'open' || !st.sock) return send(res, 409, { ok: false, err: 'not connected', state: st ? st.state : 'stopped' });
    const b = await body(req); const to = jid(b.to); if (to.length < 18) return send(res, 400, { ok: false, err: 'bad number' });
    try {
      let r;
      if (act === 'send') r = await st.sock.sendMessage(to, { text: String(b.text || '').slice(0, 6000) });
      else r = await st.sock.sendMessage(to, { document: Buffer.from(String(b.b64 || ''), 'base64'), mimetype: b.mime || 'application/pdf', fileName: b.name || 'file.pdf', caption: b.caption ? String(b.caption).slice(0, 1000) : undefined });
      st.sent++; return send(res, 200, { ok: true, id: r && r.key ? r.key.id : null });
    } catch (e) { st.failed++; return send(res, 500, { ok: false, err: String(e.message || e) }); }
  } catch (e) { return send(res, 500, { ok: false, err: String(e.message || e) }); }
}).listen(PORT, '127.0.0.1', () => console.log('sho3eb-wa listening on 127.0.0.1:' + PORT));
