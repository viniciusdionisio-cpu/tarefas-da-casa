// Tarefas da casa: servidor (Cloudflare Worker + banco D1)
import PAGINA from './pagina.html';
import APP from './app.txt';
import SW from './sw.txt';
const te = new TextEncoder();
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const un64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const junta = (...a) => { const r = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { r.set(x, i); i += x.length; } return r; };
const P256 = { name: 'ECDH', namedCurve: 'P-256' }, SIG = { name: 'ECDSA', namedCurve: 'P-256' };

async function hkdf(salt, ikm, info, n) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, n * 8));
}
// Cifra a mensagem como o padrão Web Push pede (RFC 8291, aes128gcm)
async function cifra(texto, p256dh, auth) {
  const ua = un64(p256dh), par = await crypto.subtle.generateKey(P256, true, ['deriveBits']);
  const as = new Uint8Array(await crypto.subtle.exportKey('raw', par.publicKey));
  const pub = await crypto.subtle.importKey('raw', ua, P256, false, []);
  const seg = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, par.privateKey, 256));
  const ikm = await hkdf(un64(auth), seg, junta(te.encode('WebPush: info\0'), ua, as), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, te.encode('Content-Encoding: aes128gcm\0'), 16);
  const iv = await hkdf(salt, ikm, te.encode('Content-Encoding: nonce\0'), 12);
  const k = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const c = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, junta(te.encode(texto), new Uint8Array([2]))));
  return junta(salt, new Uint8Array([0, 0, 16, 0, 65]), as, c);
}
async function vapid(endpoint, origem, chave, publica) {
  const j = o => b64u(te.encode(JSON.stringify(o)));
  const t = j({ typ: 'JWT', alg: 'ES256' }) + '.' + j({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 43200, sub: origem });
  const k = await crypto.subtle.importKey('jwk', JSON.parse(chave), SIG, false, ['sign']);
  return `vapid t=${t}.${b64u(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k, te.encode(t)))}, k=${publica}`;
}
const PUSH_OK = /(^|\.)(push\.apple\.com|fcm\.googleapis\.com|push\.services\.mozilla\.com|notify\.windows\.com)$/;
async function empurra(DB, m, origem, subs, msg) {
  return Promise.all(subs.map(async s => {
    try {
      const d = JSON.parse(s.data);
      const r = await fetch(s.endpoint, { method: 'POST', body: await cifra(JSON.stringify(msg), d.p256dh, d.auth),
        headers: { Authorization: await vapid(s.endpoint, origem, m.vpriv, m.vpub), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '86400', Urgency: 'high' } });
      if (r.status == 404 || r.status == 410) await DB.prepare('DELETE FROM subs WHERE endpoint=?').bind(s.endpoint).run();
      if (!r.ok) console.log('push', r.status, await r.text());
      return r.status;
    } catch (e) { console.log('push', String(e)); return 0; }
  }));
}

let pronto;
const tabelas = DB => pronto ??= DB.batch([
  'CREATE TABLE IF NOT EXISTS docs(path TEXT PRIMARY KEY, col TEXT NOT NULL, at INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL)',
  'CREATE INDEX IF NOT EXISTS docs_col ON docs(col, at)',
  'CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)',
  'CREATE TABLE IF NOT EXISTS subs(endpoint TEXT PRIMARY KEY, quem INTEGER NOT NULL, data TEXT NOT NULL)',
].map(q => DB.prepare(q))).catch(e => { pronto = null; throw e; });
const meta = async DB => Object.fromEntries((await DB.prepare('SELECT k,v FROM meta').all()).results.map(r => [r.k, r.v]));
const poe = (DB, path, d) => DB.prepare('INSERT INTO docs(path,col,at,data) VALUES(?,?,?,?) ON CONFLICT(path) DO UPDATE SET at=excluded.at,data=excluded.data').bind(path, path.split('/')[0], Math.round(+d.at) || 0, JSON.stringify(d));
const SEG = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Robots-Tag': 'noindex', 'X-Frame-Options': 'DENY' };
const resp = (b, tipo, st = 200, cache = 'no-store') => new Response(b, { status: st, headers: { ...SEG, 'Content-Type': tipo, 'Cache-Control': cache } });
const json = (o, st) => resp(JSON.stringify(o), 'application/json', st);
const html = (b, st) => resp(b, 'text/html; charset=utf-8', st);
const aviso = (t, p, extra = '') => `<!DOCTYPE html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Tarefas da casa</title><body style="margin:0;min-height:100dvh;display:grid;place-content:center;justify-items:center;text-align:center;padding:24px;box-sizing:border-box;background:#37c5cf;color:#3b1230;font:18px/1.5 system-ui,sans-serif"><img src="/icone-180.png" alt="" width="120" style="border-radius:28px"><h1 style="line-height:1.1">${t}</h1><p style="max-width:34ch;margin:0 0 20px">${p}</p>${extra}</body></html>`;
const CAMINHO = /^(tarefas|feitas|avisos|fazendo|pedidos|config)\/[\w.:-]{1,120}$/;

async function atende(req, env, ctx) {
  const DB = env.DB, u = new URL(req.url), p = u.pathname;
  if (p == '/icone-180.png') return resp(un64(ICONE), 'image/png', 200, 'public, max-age=604800');
  if (!DB) return html(aviso('Falta o banco de dados', 'O servidor está no ar, mas o banco D1 não foi ligado com o nome DB.'), 500);
  await tabelas(DB);
  if (p == '/' && req.method == 'GET') {
    const m = await meta(DB);
    return html(m.token ? aviso('Abra pelo seu link', 'Esta casa já foi criada. Use o ícone do celular ou o link que você recebeu.')
      : aviso('Tarefas da casa', 'Toque para criar a casa. Depois é só instalar no celular.', '<form method="post" action="/"><button style="font:700 18px system-ui;border:0;border-radius:16px;padding:16px 28px;background:#ff7460;color:#3b1230">Criar a casa</button></form>'));
  }
  if (p == '/' && req.method == 'POST') {
    const token = b64u(crypto.getRandomValues(new Uint8Array(18)));
    await DB.prepare("INSERT OR IGNORE INTO meta(k,v) VALUES('token',?)").bind(token).run();
    if ((await meta(DB)).token != token) return Response.redirect(u.origin + '/', 303);
    const par = await crypto.subtle.generateKey(SIG, true, ['sign', 'verify']);
    await DB.batch([
      DB.prepare("INSERT INTO meta(k,v) VALUES('vpub',?)").bind(b64u(await crypto.subtle.exportKey('raw', par.publicKey))),
      DB.prepare("INSERT INTO meta(k,v) VALUES('vpriv',?)").bind(JSON.stringify(await crypto.subtle.exportKey('jwk', par.privateKey))),
      DB.prepare("INSERT INTO meta(k,v) VALUES('ver','1')"),
      ...Object.entries(INICIO).map(([k, d]) => poe(DB, k, d)),
    ]);
    return Response.redirect(u.origin + '/c/' + token + '/', 303);
  }
  const c = p.match(/^\/c\/([\w-]{24})(\/.*)?$/);
  if (!c) return html(aviso('Página não encontrada', 'Confira o link.'), 404);
  const m = await meta(DB);
  if (!m.token || c[1] != m.token) return html(aviso('Link inválido', 'Peça um link novo para quem criou a casa.'), 404);
  const r = c[2];
  if (!r) return Response.redirect(u.origin + p + '/', 302);
  if (r == '/') return html(PAGINA.replace('<!--APP-->', () => '<script>\n' + APP + '</script>'));
  if (r == '/sw.js') return resp(SW, 'text/javascript; charset=utf-8');
  if (r == '/manifest.json') return json({ name: 'Tarefas da casa', short_name: 'Tarefas', lang: 'pt-BR', id: p.replace('manifest.json', ''), start_url: './', scope: './', display: 'standalone', background_color: '#37c5cf', theme_color: '#37c5cf', icons: [{ src: '/icone-180.png', sizes: '180x180', type: 'image/png' }] });
  if (r == '/api/dados' && req.method == 'GET') {
    if (u.searchParams.get('v') == m.ver) return json({ v: +m.ver });
    const q = await DB.prepare("SELECT path,data FROM docs WHERE (col='feitas' AND at>?) OR (col='avisos' AND at>?) OR col NOT IN ('feitas','avisos')").bind(Date.now() - 75 * 864e5, Date.now() - 30 * 864e5).all();
    return json({ v: +m.ver, vpub: m.vpub, docs: Object.fromEntries(q.results.map(x => [x.path, JSON.parse(x.data)])) });
  }
  if (r == '/api/velhas' && req.method == 'GET') {
    const q = await DB.prepare("SELECT path,data FROM docs WHERE col='feitas' AND at>=? AND at<? ORDER BY at DESC LIMIT 1000").bind(+u.searchParams.get('de') || 0, +u.searchParams.get('ate') || 0).all();
    return json({ docs: Object.fromEntries(q.results.map(x => [x.path, JSON.parse(x.data)])) });
  }
  if (req.method != 'POST') return json({ erro: 'não existe' }, 404);
  const o = req.headers.get('Origin');
  if (o && o != u.origin) return json({ erro: 'origem' }, 403);
  let b; try { b = await req.json(); } catch { return json({ erro: 'json' }, 400); }
  if (r == '/api/grava') {
    const { op, path, data } = b || {};
    if (!CAMINHO.test(path || '') || !['set', 'update', 'delete'].includes(op)) return json({ erro: 'pedido' }, 400);
    let d = data;
    if (op != 'delete') {
      if (!d || typeof d != 'object' || Array.isArray(d)) return json({ erro: 'dados' }, 400);
      if (op == 'update') {
        const a = await DB.prepare('SELECT data FROM docs WHERE path=?').bind(path).first();
        if (!a) return json({ erro: 'não existe mais' }, 409);
        d = { ...JSON.parse(a.data), ...d };
      }
      if (JSON.stringify(d).length > 8000) return json({ erro: 'grande demais' }, 400);
    }
    const ops = [op == 'delete' ? DB.prepare('DELETE FROM docs WHERE path=?').bind(path) : poe(DB, path, d)];
    const novo = op == 'set' && path.startsWith('avisos/');
    if (novo) ops.push(DB.prepare("DELETE FROM docs WHERE col='avisos' AND at<?").bind(Date.now() - 30 * 864e5));
    ops.push(DB.prepare("UPDATE meta SET v=CAST(v AS INTEGER)+1 WHERE k='ver' RETURNING v"));
    const q = await DB.batch(ops);
    if (novo) {
      const subs = (await DB.prepare('SELECT endpoint,data FROM subs WHERE quem<>?').bind(+d.quem || 0).all()).results;
      const t = String(d.txt || ''), i = t.indexOf(':');
      ctx.waitUntil(empurra(DB, m, u.origin, subs, { t: (i > 0 ? t.slice(0, i) : t).trim(), b: (i > 0 ? t.slice(i + 1) : '').trim().slice(0, 900) }));
    }
    return json({ v: +q[q.length - 1].results[0].v });
  }
  if (r == '/api/inscreve' || r == '/api/teste') {
    let e; try { e = new URL(b.endpoint); } catch { return json({ erro: 'endereço' }, 400); }
    if (e.protocol != 'https:' || !PUSH_OK.test(e.hostname)) return json({ erro: 'endereço' }, 400);
    if (r == '/api/teste') {
      const s = (await DB.prepare('SELECT endpoint,data FROM subs WHERE endpoint=?').bind(b.endpoint).all()).results;
      const st = await empurra(DB, m, u.origin, s, { t: '🔔 Deu certo!', b: 'As notificações estão ligadas neste celular.' });
      return json({ ok: st[0] >= 200 && st[0] < 300, st: st[0] || 0 });
    }
    if (![1, 2].includes(b.quem) || un64(String(b.p256dh)).length != 65 || un64(String(b.auth)).length != 16) return json({ erro: 'chaves' }, 400);
    await DB.prepare('INSERT INTO subs(endpoint,quem,data) VALUES(?,?,?) ON CONFLICT(endpoint) DO UPDATE SET quem=excluded.quem,data=excluded.data').bind(b.endpoint, b.quem, JSON.stringify({ p256dh: b.p256dh, auth: b.auth })).run();
    return json({ ok: true });
  }
  return json({ erro: 'não existe' }, 404);
}
export default { async fetch(req, env, ctx) { try { return await atende(req, env, ctx); } catch (e) { console.log(e.stack || e); return json({ erro: 'servidor' }, 500); } } };
const ICONE = 'iVBORw0KGgoAAAANSUhEUgAAALQAAAC0BAMAAADP4xsBAAAAGFBMVEX+6qI3xc/brpIbmKUbmKMamKTYaluFKDhmbdt/AAAC/UlEQVR42u2az67SQBTGv05boomJvSawM2mID0BC2GOirhFhTy7xGXwX/5D7JOYuXGri0hXpE0i3Gm57F6XQaWfsmc40GnO6YOiU+XH6cc6ZM1O8K/R1CDCa0YxmNKMZzWhGM5rRjGY0oxnNaEYzWnuE/aEXb/pCz+Av+kGHMfKRAdqjb2utAXiPdsWJvz31/r6xt7r4DYOTJH7Z7dsLUsicY+he62Wp4MY1unTpFIOJY3TpdTkwA4C78sI3W/S66lQbAHefTg7y3RJdifAUGLgUpBKEOYC37tCzepwtXKHDuHqWAhi5Qss25gCwdYMOtbFpi24ImwKgxHs7elXvyAHAu24dGBjIcfwsXlxuxtrqiqjHXbL/eFbEXpDl5e0OQHZTKmKNrspR5Axnc2PFO7KiuSUrIsgRfls0CVkRQY7wxGn1pA251Batr8NyS3S4AHoqJ2vk2FQRQZZjXjQbWZHBwhzdSJtC/fmhOXrZSGQxADyrK6IveQTdO14BGMwb3dqSR1eprlWdxy8X8mVc/kEj6UNl9zBW3mKl99eDs3VPfxgIEs5NHHhkojUhWKoBuaWjZxRb07b5XbSWNJ0lEd3kqKeoaxqauvCs5pFgQUH7nRLekB4yJn9lOPCmBen4U823L5qxdHbKI1nSyCoGVmdSlZDJvYn8GUM0qfBIrLTOeFuL0YxmdAd0TPn22IHVQm7j7nuqPO3+XXTwctUTOnwdeete0EXFuOoD/dxgY9KwxIlUF8dwUOKEcvW9lxpHJc7codaZTIwcVk9KqTnQGc3oy1J6YjzFEtHTiT/VwfP3Nmi/fLEtcYKxugCJ1XnHe4fm9fGVUqlAfzeiGK5e0IqKSR4APPnZhvY0w1uTYh6lVOeL/wW/FppnQA7Qc6LVUX/RmHZHRe4FSfr7GWM79H5/VipLiA9rvKlmpSHVRTXcWLmrfaDWfNLwr/otcv1joAY6jRQ2xPLfBw6PKUsqofnyXJtZmkZHardtaM3TLqMZzWhGM5rRjGb0f4e+B6NzgeT2nnJ8AAAAAElFTkSuQmCC';
// codigo|nome|emoji|pontos|repete (d = dia, w = semana, m = mes)
const INICIO = Object.fromEntries(`cama|Arrumar a cama|🛏️|5|d
cafe|Fazer o café|☕|5|d
almoco|Fazer o almoço|🍳|20|d
janta|Fazer a janta|🍚|20|d
louca|Lavar a louça|🍽️|10|d
fogao|Limpar a pia e o fogão|🧽|10|d
varrer|Varrer a casa|🧹|10|d
lixo|Tirar o lixo|🗑️|5|d
pano|Passar pano no chão|🪣|20|w
banheiro|Lavar o banheiro|🚽|30|w
roupa|Lavar e estender a roupa|🧺|20|w
dobrar|Dobrar e guardar a roupa|👕|15|w
lencol|Trocar a roupa de cama|🛏️|15|w
po|Tirar o pó dos móveis|🏠|15|w
quintal|Limpar o quintal|🌱|25|w
mercado|Fazer as compras do mercado|🛒|25|w
geladeira|Limpar a geladeira|🧊|30|m
janelas|Limpar janelas e vidros|🪟|30|m
armario|Organizar os armários|📦|25|m
contas|Pagar as contas da casa|💸|15|m`.split('\n').map(l => { const [i, nome, e, pts, rep] = l.split('|'); return ['tarefas/' + i, { nome, e, pts: +pts, rep, dia: '', hora: '', quem: 0 }]; }));
INICIO['config/casa'] = {"n1": "Vinicius", "n2": "Esposa", "e1": "🧔", "e2": "👩", "f1": "", "f2": "", "premio": ""};
