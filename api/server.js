// API de autenticação + painel do sheikh — Al Ansar Centro Islâmico de POA
// Rotas: POST /api/auth/signup | POST /api/auth/login | GET /api/auth/me | POST /api/auth/logout
//        POST /api/auth/forgot-password | POST /api/auth/reset-password | GET /api/health
//        GET  /api/sheikh/me | GET /api/sheikh/stats | GET /api/sheikh/team
//        POST /api/sheikh/posts | POST /api/sheikh/videos | POST /api/sheikh/invitations | POST /api/sheikh/uploads
//        PUT  /api/sheikh/posts/:id | DELETE /api/sheikh/posts/:id | PUT /api/sheikh/videos/:id | DELETE /api/sheikh/videos/:id
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import nodemailer from 'nodemailer';

const PORT = Number(process.env.PORT || 3000);
const DB_HOST = process.env.DB_HOST || 't3p8aiqyr0onoqukn1mgxurw';
const DB_PORT = Number(process.env.DB_PORT || 5432);
const DB_NAME = process.env.DB_NAME || 'alansar';
const DB_USER = process.env.DB_USER || 'alansar';
const DB_PASSWORD = process.env.DB_PASSWORD;
const JWT_SECRET = process.env.JWT_SECRET;
const SESSION_DAYS = 7;
const COOKIE_NAME = 'alansar_session';
const BCRYPT_ROUNDS = 10;
const BODY_LIMIT = 64 * 1024;
const RESET_TTL_MINUTES = 30;
const SMTP_HOST = process.env.SMTP_HOST || '';
const SMTP_PORT = Number(process.env.SMTP_PORT || 587);
const SMTP_USER = process.env.SMTP_USER || '';
const SMTP_PASS = process.env.SMTP_PASS || '';
const SMTP_FROM = process.env.SMTP_FROM || SMTP_USER;
const APP_URL = (process.env.APP_URL || 'http://212.85.20.104:8083').replace(/\/+$/, '');

if (!DB_PASSWORD) { console.error('[api] DB_PASSWORD é obrigatório'); process.exit(1); }
if (!JWT_SECRET) { console.error('[api] JWT_SECRET é obrigatório'); process.exit(1); }

const pool = new pg.Pool({
  host: DB_HOST,
  port: DB_PORT,
  database: DB_NAME,
  user: DB_USER,
  password: DB_PASSWORD,
  max: 5,
  idleTimeoutMillis: 10000,
  connectionTimeoutMillis: 5000,
});
pool.on('error', (err) => console.error('[api] erro inesperado no pool:', err.message));

// ---------------------------------------------------------------- rate limit (em memória)
const buckets = new Map();
function rateLimit(key, max, windowMs) {
  const now = Date.now();
  let b = buckets.get(key);
  if (!b || now > b.resetAt) { b = { count: 0, resetAt: now + windowMs }; buckets.set(key, b); }
  b.count += 1;
  return b.count <= max;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, b] of buckets) if (now > b.resetAt) buckets.delete(k);
}, 60000).unref();

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) return fwd.split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

// ---------------------------------------------------------------- helpers
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
// hash dummy para igualar tempo de resposta quando o e-mail não existe (evita enumeração de usuários)
const DUMMY_HASH = bcrypt.hashSync('alansar-timing-equalizer', BCRYPT_ROUNDS);

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

function readBody(req, maxBytes = BODY_LIMIT) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error('payload_too_large'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function parseCookies(req) {
  const header = req.headers.cookie;
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function sessionCookie(token, maxAgeSeconds) {
  return `${COOKIE_NAME}=${token}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; SameSite=Lax`;
}

function signUser(user) {
  return jwt.sign(
    { sub: String(user.id), email: user.email, name: user.name, role: user.role },
    JWT_SECRET,
    { expiresIn: `${SESSION_DAYS}d` }
  );
}

function publicUser(row) {
  return { id: Number(row.id), name: row.name, email: row.email, role: row.role };
}

// ---------------------------------------------------------------- handlers
async function handleSignup(req, res) {
  if (!rateLimit(`signup:${clientIp(req)}`, 5, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas tentativas. Aguarde alguns minutos.' });
  }
  let body;
  try { body = JSON.parse((await readBody(req)) || '{}'); } catch { return sendJson(res, 400, { error: 'json_invalido' }); }

  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' ? body.password : '';

  if (name.length < 2 || name.length > 100) return sendJson(res, 422, { error: 'nome_invalido', message: 'Informe seu nome completo.' });
  if (!EMAIL_RE.test(email) || email.length > 255) return sendJson(res, 422, { error: 'email_invalido', message: 'Informe um e-mail válido.' });
  if (password.length < 8 || password.length > 72) return sendJson(res, 422, { error: 'senha_invalida', message: 'A senha deve ter no mínimo 8 caracteres.' });

  const exists = await pool.query('SELECT 1 FROM users WHERE email = $1', [email]);
  if (exists.rowCount > 0) return sendJson(res, 409, { error: 'email_em_uso', message: 'Este e-mail já está cadastrado. Faça login.' });

  const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
  const inserted = await pool.query(
    'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, name, email, role',
    [name, email, hash]
  );
  const user = publicUser(inserted.rows[0]);
  res.setHeader('Set-Cookie', sessionCookie(signUser(user), SESSION_DAYS * 86400));
  sendJson(res, 201, { ok: true, user });
}

async function handleLogin(req, res) {
  if (!rateLimit(`login:${clientIp(req)}`, 10, 5 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas tentativas. Aguarde alguns minutos.' });
  }
  let body;
  try { body = JSON.parse((await readBody(req)) || '{}'); } catch { return sendJson(res, 400, { error: 'json_invalido' }); }

  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  if (!EMAIL_RE.test(email) || password.length === 0) {
    return sendJson(res, 422, { error: 'credenciais_invalidas', message: 'Informe e-mail e senha.' });
  }

  const found = await pool.query(
    'SELECT id, name, email, password_hash, role, is_active FROM users WHERE email = $1',
    [email]
  );
  if (found.rowCount === 0) {
    await bcrypt.compare(password, DUMMY_HASH); // iguala tempo de resposta (evita enumeração)
    return sendJson(res, 401, { error: 'credenciais_invalidas', message: 'E-mail ou senha incorretos.' });
  }
  const row = found.rows[0];
  const ok = await bcrypt.compare(password, row.password_hash);
  if (!ok) return sendJson(res, 401, { error: 'credenciais_invalidas', message: 'E-mail ou senha incorretos.' });
  if (!row.is_active) return sendJson(res, 403, { error: 'conta_desativada', message: 'Esta conta está desativada. Fale com a administração.' });

  const user = publicUser(row);
  res.setHeader('Set-Cookie', sessionCookie(signUser(user), SESSION_DAYS * 86400));
  sendJson(res, 200, { ok: true, user });
}

function handleMe(req, res) {
  const token = parseCookies(req)[COOKIE_NAME];
  if (!token) return sendJson(res, 401, { error: 'nao_autenticado' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    sendJson(res, 200, { ok: true, user: { id: Number(payload.sub), name: payload.name, email: payload.email, role: payload.role } });
  } catch {
    sendJson(res, 401, { error: 'sessao_invalida' });
  }
}

function handleLogout(req, res) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax`);
  sendJson(res, 200, { ok: true });
}

// ---------------------------------------------------------------- recuperação de senha
const TOKEN_RE = /^[a-f0-9]{32,128}$/i;

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

let mailer = null;
function getMailer() {
  if (!SMTP_HOST) return null;
  if (!mailer) {
    mailer = nodemailer.createTransport({
      host: SMTP_HOST,
      port: SMTP_PORT,
      secure: SMTP_PORT === 465,
      auth: SMTP_USER ? { user: SMTP_USER, pass: SMTP_PASS } : undefined,
    });
  }
  return mailer;
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function sendRecoveryEmail(email, name, link) {
  const transport = getMailer();
  if (!transport) {
    console.warn('[api] SMTP não configurado — link de recuperação NÃO enviado para', email);
    return false;
  }
  const firstName = escapeHtml((name || '').trim().split(' ')[0] || 'irmão(ã)');
  const safeLink = escapeHtml(link);
  const text = `Assalamu alaikum ${firstName},\n\nRecebemos um pedido para redefinir sua senha na Al Ansar.\n\nAcesse o link abaixo para criar uma nova senha (válido por ${RESET_TTL_MINUTES} minutos):\n${link}\n\nSe você não pediu, ignore este e-mail — sua senha permanece a mesma.\n\n— Al Ansar Centro Islâmico de Porto Alegre`;
  const html = `<!DOCTYPE html><html lang="pt-BR"><body style="margin:0;padding:24px;background:#FBF9F5;font-family:Arial,Helvetica,sans-serif;color:#1B1C1A;">
<div style="max-width:480px;margin:0 auto;background:#FFFFFF;border:1px solid #BFC9C2;border-radius:16px;padding:32px;">
<p style="font-size:13px;font-weight:700;color:#00412F;margin:0;">Al Ansar • Centro Islâmico de Porto Alegre</p>
<h1 style="font-size:22px;margin:12px 0 8px;">Recuperação de senha</h1>
<p style="font-size:15px;line-height:22px;color:#3F4944;margin:0;">Assalamu alaikum ${firstName}. Recebemos um pedido para redefinir sua senha. Clique no botão abaixo para criar uma nova senha. O link expira em ${RESET_TTL_MINUTES} minutos.</p>
<a href="${safeLink}" style="display:inline-block;margin-top:20px;padding:12px 28px;background:#00412F;color:#FFFFFF;border-radius:9999px;text-decoration:none;font-size:14px;font-weight:700;">Criar nova senha</a>
<p style="font-size:13px;color:#6F7974;margin-top:24px;">Se você não fez este pedido, ignore este e-mail — sua senha permanece a mesma.</p>
</div></body></html>`;
  await transport.sendMail({
    from: `"Al Ansar" <${SMTP_FROM}>`,
    to: email,
    subject: 'Recuperação de senha — Al Ansar',
    text,
    html,
  });
  return true;
}

async function handleForgotPassword(req, res) {
  if (!rateLimit(`forgot:${clientIp(req)}`, 5, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas tentativas. Aguarde alguns minutos.' });
  }
  let body;
  try { body = JSON.parse((await readBody(req)) || '{}'); } catch { return sendJson(res, 400, { error: 'json_invalido' }); }

  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  if (!EMAIL_RE.test(email) || email.length > 255) {
    return sendJson(res, 422, { error: 'email_invalido', message: 'Informe um e-mail válido.' });
  }

  const found = await pool.query('SELECT id, name FROM users WHERE email = $1 AND is_active = true', [email]);
  if (found.rowCount > 0) {
    const user = found.rows[0];
    const token = crypto.randomBytes(24).toString('hex');
    await pool.query(
      'INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, now() + make_interval(mins => $3::int))',
      [user.id, hashToken(token), RESET_TTL_MINUTES]
    );
    const link = `${APP_URL}/conta.html#reset-token=${token}`;
    try {
      await sendRecoveryEmail(email, user.name, link);
    } catch (err) {
      console.error('[api] falha ao enviar e-mail de recuperação:', err.message);
    }
  }
  // Resposta idêntica exista ou não o e-mail cadastrado (evita enumeração de usuários)
  sendJson(res, 200, { ok: true, message: 'Se este e-mail estiver cadastrado, enviaremos um link de recuperação em instantes. Verifique também a caixa de spam.' });
}

async function handleResetPassword(req, res) {
  if (!rateLimit(`reset:${clientIp(req)}`, 10, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas tentativas. Aguarde alguns minutos.' });
  }
  let body;
  try { body = JSON.parse((await readBody(req)) || '{}'); } catch { return sendJson(res, 400, { error: 'json_invalido' }); }

  const token = typeof body.token === 'string' ? body.token.trim() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  if (!TOKEN_RE.test(token)) {
    return sendJson(res, 400, { error: 'token_invalido', message: 'Link de recuperação inválido. Solicite um novo.' });
  }
  if (password.length < 8 || password.length > 72) {
    return sendJson(res, 422, { error: 'senha_invalida', message: 'A nova senha deve ter no mínimo 8 caracteres.' });
  }

  const tokenHash = hashToken(token);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const found = await client.query(
      'SELECT id, user_id, expires_at, used_at FROM password_reset_tokens WHERE token_hash = $1 FOR UPDATE',
      [tokenHash]
    );
    if (found.rowCount === 0) {
      await client.query('ROLLBACK');
      return sendJson(res, 400, { error: 'token_invalido', message: 'Link de recuperação inválido. Solicite um novo.' });
    }
    const row = found.rows[0];
    if (row.used_at) {
      await client.query('ROLLBACK');
      return sendJson(res, 400, { error: 'token_usado', message: 'Este link já foi usado. Solicite um novo.' });
    }
    if (new Date(row.expires_at).getTime() < Date.now()) {
      await client.query('ROLLBACK');
      return sendJson(res, 400, { error: 'token_expirado', message: 'Este link expirou. Solicite um novo.' });
    }
    const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    await client.query('UPDATE users SET password_hash = $1 WHERE id = $2', [hash, row.user_id]);
    // invalida todos os tokens pendentes do usuário (inclusive o recém-usado)
    await client.query('UPDATE password_reset_tokens SET used_at = now() WHERE user_id = $1 AND used_at IS NULL', [row.user_id]);
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
  sendJson(res, 200, { ok: true, message: 'Senha redefinida com sucesso. Faça login com a nova senha.' });
}

// ---------------------------------------------------------------- painel do sheikh
const UPLOADS_DIR = process.env.UPLOADS_DIR || '/data/uploads';
const IMAGE_MAX_BYTES = 8 * 1024 * 1024; // 8 MB
const VIDEO_MAX_BYTES = 60 * 1024 * 1024; // 60 MB
const UPLOAD_BODY_LIMIT = 85 * 1024 * 1024; // base64 de 60 MB ≈ 80 MB
const UPLOAD_URL_RE = /^\/uploads\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(jpe?g|png|webp|mp4|webm)$/;
const POST_CATEGORIES = ['Surah', 'Hadit', 'Estudos', 'Arabe'];
const YOUTUBE_ID_RE = /^[0-9A-Za-z_-]{11}$/;
const YOUTUBE_CANONICAL_RE = /^https:\/\/www\.youtube\.com\/watch\?v=[0-9A-Za-z_-]{11}$/;

// Aceita youtube.com/watch, youtu.be, shorts, embed e nocookie; retorna URL canônica watch?v=ID ou null.
function parseYouTubeUrl(raw) {
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  if (!value) return null;
  if (YOUTUBE_CANONICAL_RE.test(value)) return value;
  let u;
  try { u = new URL(value); } catch { return null; }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  const host = u.hostname.toLowerCase().replace(/^www\./, '');
  let id = null;
  if (host === 'youtu.be') {
    id = u.pathname.slice(1).split('/')[0];
  } else if (host === 'youtube.com' || host === 'm.youtube.com' || host === 'youtube-nocookie.com') {
    if (u.pathname === '/watch') id = u.searchParams.get('v');
    else {
      const parts = u.pathname.split('/').filter(Boolean);
      if ((parts[0] === 'shorts' || parts[0] === 'embed' || parts[0] === 'v') && parts[1]) id = parts[1];
    }
  }
  if (!id || !YOUTUBE_ID_RE.test(id)) return null;
  return `https://www.youtube.com/watch?v=${id}`;
}
const MIME_EXT = {
  'image/jpeg': 'jpg',
  'image/png': 'png',
  'image/webp': 'webp',
  'video/mp4': 'mp4',
  'video/webm': 'webm',
};

function httpError(status, error, message) {
  return Object.assign(new Error(message || error), { status, error });
}

// Verifica cookie de sessão + papel sheikh/admin + linha em sheikhs. Lança httpError em falha.
async function requireSheikh(req) {
  const token = parseCookies(req)[COOKIE_NAME];
  if (!token) throw httpError(401, 'nao_autenticado', 'Faça login para acessar o painel.');
  let payload;
  try { payload = jwt.verify(token, JWT_SECRET); } catch { throw httpError(401, 'sessao_invalida', 'Sessão inválida. Faça login novamente.'); }
  if (payload.role !== 'sheikh' && payload.role !== 'admin') {
    throw httpError(403, 'sem_permissao', 'Acesso restrito ao painel do Sheikh.');
  }
  const found = await pool.query('SELECT * FROM sheikhs WHERE user_id = $1', [Number(payload.sub)]);
  if (found.rowCount === 0) throw httpError(403, 'sheikh_nao_cadastrado', 'Seu usuário ainda não está cadastrado como Sheikh.');
  return {
    user: { id: Number(payload.sub), name: payload.name, email: payload.email, role: payload.role },
    sheikh: found.rows[0],
  };
}

// Magic bytes para não confiar apenas no mimeType declarado
function checkMagic(buf, mimeType) {
  if (buf.length < 12) return false;
  if (mimeType === 'image/jpeg') return buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  if (mimeType === 'image/png') return buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
  if (mimeType === 'image/webp') return buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP';
  if (mimeType === 'video/mp4') return buf.slice(4, 8).toString('ascii') === 'ftyp';
  if (mimeType === 'video/webm') return buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3;
  return false;
}

async function handleSheikhMe(req, res) {
  const { user, sheikh } = await requireSheikh(req);
  sendJson(res, 200, {
    ok: true,
    user,
    sheikh: {
      id: Number(sheikh.id),
      full_name: sheikh.full_name,
      bio: sheikh.bio,
      photo_url: sheikh.photo_url,
      whatsapp_number: sheikh.whatsapp_number,
      whatsapp_group_url: sheikh.whatsapp_group_url,
      pix_key: sheikh.pix_key,
      pix_key_type: sheikh.pix_key_type,
      can_publish_posts: sheikh.can_publish_posts,
      can_publish_videos: sheikh.can_publish_videos,
      is_active: sheikh.is_active,
    },
  });
}

async function handleSheikhStats(req, res) {
  await requireSheikh(req);
  const stats = await pool.query(
    `SELECT
       (SELECT COUNT(*) FROM posts WHERE status = 'published')::int +
       (SELECT COUNT(*) FROM videos WHERE status = 'published')::int AS publicacoes,
       (SELECT COUNT(*) FROM sheikhs WHERE is_active = true)::int AS sheikhs_ativos,
       (SELECT COUNT(*) FROM likes)::int AS reacoes`
  );
  sendJson(res, 200, { ok: true, stats: stats.rows[0] });
}

async function handleSheikhTeam(req, res) {
  const { sheikh } = await requireSheikh(req);
  const rows = await pool.query(
    `SELECT s.id, s.full_name, s.is_active, s.can_publish_posts, s.can_publish_videos,
            u.name AS user_name, u.email AS user_email
     FROM sheikhs s JOIN users u ON u.id = s.user_id
     ORDER BY s.id`
  );
  const team = rows.rows.map((r) => ({
    id: Number(r.id),
    full_name: r.full_name,
    is_active: r.is_active,
    can_publish_posts: r.can_publish_posts,
    can_publish_videos: r.can_publish_videos,
    user_name: r.user_name,
    user_email: r.user_email,
    is_principal: Number(r.id) === Number(sheikh.id),
  }));

  const pending = await pool.query(
    `SELECT email, full_name, permissions, expires_at
     FROM sheikh_invitations
     WHERE status = 'pending' AND expires_at > now()
     ORDER BY created_at`
  );
  const invitations = pending.rows.map((r) => ({
    email: r.email,
    full_name: r.full_name || r.email,
    permissions: r.permissions,
    expires_at: r.expires_at,
  }));

  sendJson(res, 200, { ok: true, team, invitations });
}

// ---------------------------------------------------------------- cartão público do Sheikh (página inicial)
const PIX_KEY_TYPES = ['email', 'telefone', 'celular', 'cpf', 'cnpj', 'aleatoria'];
const IMAGE_UPLOAD_URL_RE = /^\/uploads\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(jpe?g|png|webp)$/;

// Dados públicos do Sheikh principal (ativo, menor id) para o cartão da página inicial. Não requer autenticação.
async function handlePublicSheikh(req, res) {
  if (!rateLimit(`public-sheikh:${clientIp(req)}`, 60, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas requisições. Aguarde alguns minutos.' });
  }
  const found = await pool.query(
    `SELECT full_name, photo_url, whatsapp_number, whatsapp_group_url, pix_key, pix_key_type
     FROM sheikhs WHERE is_active = true ORDER BY id ASC LIMIT 1`
  );
  const row = found.rows[0];
  sendJson(res, 200, {
    ok: true,
    sheikh: row
      ? {
          full_name: row.full_name,
          photo_url: row.photo_url,
          whatsapp_number: row.whatsapp_number,
          whatsapp_group_url: row.whatsapp_group_url,
          pix_key: row.pix_key,
          pix_key_type: row.pix_key_type,
        }
      : null,
  });
}

// ------------------------- Feed público (página inicial) -------------------------
// GET /api/public/posts?limit=24&type=all|video|post — posts/vídeos published mais
// recentes, com agregados anônimos de likes e estrelas. Sem autenticação.

const PUBLIC_POSTS_LIMIT = 60; // máx por request
const POST_TYPE_RE = /^(all|video|post)$/;

async function handlePublicPosts(req, res) {
  if (!rateLimit(`public-posts:${clientIp(req)}`, PUBLIC_POSTS_LIMIT, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas requisições. Aguarde alguns minutos.' });
  }
  const limitRaw = Number(req.query.get('limit') || 24);
  const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(PUBLIC_POSTS_LIMIT, Math.floor(limitRaw))) : 24;
  const typeParam = (req.query.get('type') || 'all').toLowerCase();
  const type = POST_TYPE_RE.test(typeParam) ? typeParam : 'all';

  const result = { ok: true, type, limit, posts: [], videos: [] };

  if (type !== 'video') {
    const postsRes = await pool.query(
      `SELECT p.id, p.sheikh_id, p.title, p.category, p.body, p.image_url, p.youtube_url, p.created_at,
              s.full_name AS sheikh_name, s.photo_url AS sheikh_photo,
              (SELECT COUNT(*) FROM likes l WHERE l.target_type = 'post' AND l.target_id = p.id)::int AS likes,
              (SELECT COUNT(*) FROM ratings r WHERE r.target_type = 'post' AND r.target_id = p.id)::int AS rating_count,
              (SELECT COALESCE(ROUND(AVG(r.stars)::numeric, 1), 0) FROM ratings r WHERE r.target_type = 'post' AND r.target_id = p.id)::float AS avg_stars
       FROM posts p
       LEFT JOIN sheikhs s ON s.id = p.sheikh_id
       WHERE p.status = 'published'
       ORDER BY p.created_at DESC, p.id DESC
       LIMIT $1`,
      [limit]
    );
    result.posts = postsRes.rows.map((row) => {
      const canonical = parseYouTubeUrl(row.youtube_url);
      const videoId = canonical ? canonical.slice('https://www.youtube.com/watch?v='.length) : null;
      return {
        id: Number(row.id),
        title: row.title,
        category: row.category,
        body: row.body,
        image_url: row.image_url,
        youtube: canonical
          ? { url: canonical, video_id: videoId, thumbnail: `https://i.ytimg.com/vi/${videoId}/hqdefault.jpg` }
          : null,
        created_at: row.created_at,
        sheikh_name: row.sheikh_name,
        sheikh_photo: row.sheikh_photo,
        likes: row.likes,
        rating_count: row.rating_count,
        avg_stars: row.avg_stars,
      };
    });
  }

  if (type !== 'post') {
    const videosRes = await pool.query(
      `SELECT v.id, v.sheikh_id, v.title, v.description, v.video_url, v.cover_url, v.duration_seconds, v.created_at,
              s.full_name AS sheikh_name
       FROM videos v
       LEFT JOIN sheikhs s ON s.id = v.sheikh_id
       WHERE v.status = 'published'
       ORDER BY v.created_at DESC, v.id DESC
       LIMIT $1`,
      [limit]
    );
    result.videos = videosRes.rows.map((row) => {
      const canonical = parseYouTubeUrl(row.video_url);
      const videoId = canonical ? canonical.slice('https://www.youtube.com/watch?v='.length) : null;
      return {
        id: Number(row.id),
        title: row.title,
        description: row.description,
        video_url: canonical || row.video_url,
        video_id: videoId,
        cover_url: row.cover_url || (videoId ? `https://i.ytimg.com/vi/${videoId}/hqdefault.jpg` : null),
        duration_seconds: row.duration_seconds,
        created_at: row.created_at,
        sheikh_name: row.sheikh_name,
      };
    });
  }

  sendJson(res, 200, result);
}

// ------------------------- Posts do Sheikh (painel) -------------------------
// GET /api/sheikh/posts — lista os posts do Sheikh autenticado (todos os status).

async function handleSheikhListPosts(req, res) {
  const { sheikh } = await requireSheikh(req);
  const rows = await pool.query(
    `SELECT p.id, p.title, p.category, p.body, p.image_url, p.youtube_url, p.status, p.created_at,
            (SELECT COUNT(*) FROM likes l WHERE l.target_type = 'post' AND l.target_id = p.id)::int AS likes,
            (SELECT COUNT(*) FROM ratings r WHERE r.target_type = 'post' AND r.target_id = p.id)::int AS rating_count
     FROM posts p
     WHERE p.sheikh_id = $1
     ORDER BY p.created_at DESC, p.id DESC
     LIMIT 100`,
    [sheikh.id]
  );
  sendJson(res, 200, {
    ok: true,
    posts: rows.rows.map((row) => {
      const canonical = parseYouTubeUrl(row.youtube_url);
      return {
        id: Number(row.id),
        title: row.title,
        category: row.category,
        body: row.body,
        image_url: row.image_url,
        youtube_url: canonical || row.youtube_url,
        status: row.status,
        created_at: row.created_at,
        likes: row.likes,
        rating_count: row.rating_count,
      };
    }),
  });
}

// GET /api/sheikh/videos — lista os vídeos do Sheikh autenticado (todos os status).

async function handleSheikhListVideos(req, res) {
  const { sheikh } = await requireSheikh(req);
  const rows = await pool.query(
    `SELECT v.id, v.title, v.description, v.video_url, v.cover_url, v.duration_seconds, v.status, v.created_at,
            (SELECT COUNT(*) FROM likes l WHERE l.target_type = 'video' AND l.target_id = v.id)::int AS likes,
            (SELECT COUNT(*) FROM ratings r WHERE r.target_type = 'video' AND r.target_id = v.id)::int AS rating_count
     FROM videos v
     WHERE v.sheikh_id = $1
     ORDER BY v.created_at DESC, v.id DESC
     LIMIT 100`,
    [sheikh.id]
  );
  sendJson(res, 200, {
    ok: true,
    videos: rows.rows.map((row) => {
      const canonical = parseYouTubeUrl(row.video_url);
      const videoId = canonical ? canonical.slice('https://www.youtube.com/watch?v='.length) : null;
      return {
        id: Number(row.id),
        title: row.title,
        description: row.description,
        video_url: canonical || row.video_url,
        video_id: videoId,
        cover_url: row.cover_url || (videoId ? `https://i.ytimg.com/vi/${videoId}/hqdefault.jpg` : null),
        duration_seconds: row.duration_seconds,
        status: row.status,
        created_at: row.created_at,
        likes: row.likes,
        rating_count: row.rating_count,
      };
    }),
  });
}

// Atualiza os dados do cartão público do Sheikh: nome, bio, foto, WhatsApp, grupo e Pix (+tipo da chave).
async function handleSheikhUpdateProfile(req, res) {
  if (!rateLimit(`sheikh-profile:${clientIp(req)}`, 10, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas tentativas. Aguarde alguns minutos.' });
  }
  const { user } = await requireSheikh(req);
  let body;
  try { body = JSON.parse((await readBody(req)) || '{}'); } catch { return sendJson(res, 400, { error: 'json_invalido' }); }

  const fullName = typeof body.fullName === 'string' ? body.fullName.trim() : '';
  if (fullName.length < 2 || fullName.length > 120) {
    return sendJson(res, 422, { error: 'nome_invalido', message: 'Informe o nome exibido (2 a 120 caracteres).' });
  }

  const bio = typeof body.bio === 'string' ? body.bio.trim() : '';
  if (bio.length > 2000) return sendJson(res, 422, { error: 'bio_invalida', message: 'A bio deve ter no máximo 2.000 caracteres.' });

  const photoUrl = typeof body.photoUrl === 'string' && body.photoUrl.trim() ? body.photoUrl.trim() : null;
  if (photoUrl && !IMAGE_UPLOAD_URL_RE.test(photoUrl)) {
    return sendJson(res, 422, { error: 'foto_invalida', message: 'Foto inválida. Anexe uma imagem JPG, PNG ou WEBP.' });
  }

  const whatsappRaw = typeof body.whatsappNumber === 'string' ? body.whatsappNumber.trim() : '';
  const whatsappDigits = whatsappRaw.replace(/\D/g, '');
  if (whatsappRaw && (whatsappDigits.length < 10 || whatsappDigits.length > 15)) {
    return sendJson(res, 422, { error: 'whatsapp_invalido', message: 'Número de WhatsApp inválido. Use DDD + número (10 a 15 dígitos).' });
  }

  const groupUrl = typeof body.whatsappGroupUrl === 'string' ? body.whatsappGroupUrl.trim() : '';
  if (groupUrl) {
    let u;
    try { u = new URL(groupUrl); } catch { u = null; }
    if (!u || (u.protocol !== 'https:' && u.protocol !== 'http:')) {
      return sendJson(res, 422, { error: 'grupo_invalido', message: 'Link do grupo inválido. Use um link como https://chat.whatsapp.com/...' });
    }
  }

  const pixKey = typeof body.pixKey === 'string' ? body.pixKey.trim() : '';
  if (pixKey.length > 255) return sendJson(res, 422, { error: 'pix_invalido', message: 'Chave Pix muito longa (máximo 255 caracteres).' });

  const pixKeyType = typeof body.pixKeyType === 'string' ? body.pixKeyType.trim() : '';
  if (pixKeyType && !PIX_KEY_TYPES.includes(pixKeyType)) {
    return sendJson(res, 422, { error: 'tipo_pix_invalido', message: 'Tipo de chave Pix inválido.' });
  }

  const updated = await pool.query(
    `UPDATE sheikhs
     SET full_name = $2, bio = $3, photo_url = $4, whatsapp_number = $5,
         whatsapp_group_url = $6, pix_key = $7, pix_key_type = $8, updated_at = now()
     WHERE user_id = $1
     RETURNING id, full_name, bio, photo_url, whatsapp_number, whatsapp_group_url, pix_key, pix_key_type`,
    [user.id, fullName, bio || null, photoUrl, whatsappDigits || null, groupUrl || null, pixKey || null, pixKeyType || null]
  );

  sendJson(res, 200, {
    ok: true,
    sheikh: {
      id: Number(updated.rows[0].id),
      full_name: updated.rows[0].full_name,
      bio: updated.rows[0].bio,
      photo_url: updated.rows[0].photo_url,
      whatsapp_number: updated.rows[0].whatsapp_number,
      whatsapp_group_url: updated.rows[0].whatsapp_group_url,
      pix_key: updated.rows[0].pix_key,
      pix_key_type: updated.rows[0].pix_key_type,
    },
  });
}

async function handleSheikhCreatePost(req, res) {
  if (!rateLimit(`sheikh-post:${clientIp(req)}`, 20, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas publicações. Aguarde alguns minutos.' });
  }
  const { sheikh } = await requireSheikh(req);
  if (!sheikh.can_publish_posts) throw httpError(403, 'sem_permissao', 'Seu perfil não pode publicar posts.');
  let body;
  try { body = JSON.parse((await readBody(req)) || '{}'); } catch { return sendJson(res, 400, { error: 'json_invalido' }); }

  const title = typeof body.title === 'string' ? body.title.trim() : '';
  const category = typeof body.category === 'string' && body.category.trim() ? body.category.trim() : null;
  const text = typeof body.body === 'string' ? body.body.trim() : '';
  const imageUrl = typeof body.imageUrl === 'string' && body.imageUrl.trim() ? body.imageUrl.trim() : null;
  const youtubeRaw = typeof body.youtubeUrl === 'string' ? body.youtubeUrl.trim() : '';
  const youtubeUrl = parseYouTubeUrl(youtubeRaw);

  if (title.length < 2 || title.length > 200) return sendJson(res, 422, { error: 'titulo_invalido', message: 'Informe um título com 2 a 200 caracteres.' });
  if (text.length < 1 || text.length > 10000) return sendJson(res, 422, { error: 'texto_invalido', message: 'Escreva o texto da publicação (até 10.000 caracteres).' });
  if (category && !POST_CATEGORIES.includes(category)) return sendJson(res, 422, { error: 'categoria_invalida', message: 'Categoria inválida.' });
  if (imageUrl && !UPLOAD_URL_RE.test(imageUrl)) return sendJson(res, 422, { error: 'imagem_invalida', message: 'Imagem inválida. Anexe uma imagem pelos uploads do painel.' });
  if (youtubeRaw && !youtubeUrl) return sendJson(res, 422, { error: 'youtube_invalido', message: 'Link do YouTube inválido. Use um link como https://www.youtube.com/watch?v=... ou https://youtu.be/...' });

  const inserted = await pool.query(
    `INSERT INTO posts (sheikh_id, title, category, body, image_url, youtube_url)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING id, title, category, body, image_url, youtube_url, status, created_at`,
    [sheikh.id, title, category, text, imageUrl, youtubeUrl]
  );
  sendJson(res, 201, { ok: true, post: inserted.rows[0] });
}

async function handleSheikhCreateVideo(req, res) {
  if (!rateLimit(`sheikh-video:${clientIp(req)}`, 10, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitos vídeos. Aguarde alguns minutos.' });
  }
  const { sheikh } = await requireSheikh(req);
  if (!sheikh.can_publish_videos) throw httpError(403, 'sem_permissao', 'Seu perfil não pode publicar vídeos.');
  let body;
  try { body = JSON.parse((await readBody(req)) || '{}'); } catch { return sendJson(res, 400, { error: 'json_invalido' }); }

  const title = typeof body.title === 'string' ? body.title.trim() : '';
  const description = typeof body.description === 'string' && body.description.trim() ? body.description.trim() : null;
  const videoUrl = typeof body.videoUrl === 'string' ? body.videoUrl.trim() : '';
  const coverUrl = typeof body.coverUrl === 'string' && body.coverUrl.trim() ? body.coverUrl.trim() : null;
  const durationSeconds = body.durationSeconds === undefined || body.durationSeconds === null || body.durationSeconds === ''
    ? null
    : Number(body.durationSeconds);

  if (title.length < 2 || title.length > 200) return sendJson(res, 422, { error: 'titulo_invalido', message: 'Informe um título com 2 a 200 caracteres.' });
  const youtubeVideoUrl = parseYouTubeUrl(videoUrl);
  let finalVideoUrl = null;
  if (youtubeVideoUrl) {
    finalVideoUrl = youtubeVideoUrl;
  } else if (videoUrl && UPLOAD_URL_RE.test(videoUrl) && /\.(mp4|webm)$/i.test(videoUrl)) {
    finalVideoUrl = videoUrl;
  }
  if (!finalVideoUrl) {
    return sendJson(res, 422, { error: 'video_invalido', message: 'Vídeo inválido. Anexe um MP4 ou WEBM pelos uploads do painel, ou cole um link do YouTube.' });
  }
  if (coverUrl && !UPLOAD_URL_RE.test(coverUrl)) return sendJson(res, 422, { error: 'capa_invalida', message: 'Capa inválida. Anexe uma imagem JPG, PNG ou WEBP.' });
  if (durationSeconds !== null && (!Number.isInteger(durationSeconds) || durationSeconds < 1 || durationSeconds > 86400)) {
    return sendJson(res, 422, { error: 'duracao_invalida', message: 'Duração inválida.' });
  }

  const inserted = await pool.query(
    `INSERT INTO videos (sheikh_id, title, description, video_url, cover_url, duration_seconds)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING id, title, description, video_url, cover_url, duration_seconds, status, created_at`,
    [sheikh.id, title, description, finalVideoUrl, coverUrl, durationSeconds]
  );
  sendJson(res, 201, { ok: true, video: inserted.rows[0] });
}

// ---------------------------------------------------------------- edição / exclusão de publicações
const SHEIKH_RESOURCE_RE = /^\/api\/sheikh\/(posts|videos)\/(\d+)$/;

// Remove o arquivo enviado apenas se nenhum outro registro (post, vídeo, capa ou foto de sheikh) o referenciar mais.
async function maybeDeleteUpload(url) {
  if (!url || !UPLOAD_URL_RE.test(url)) return;
  const refs = await pool.query(
    `SELECT 1 FROM posts WHERE image_url = $1
      UNION ALL SELECT 1 FROM videos WHERE cover_url = $1 OR video_url = $1
      UNION ALL SELECT 1 FROM sheikhs WHERE photo_url = $1
      LIMIT 1`,
    [url]
  );
  if (refs.rowCount > 0) return;
  try {
    await fs.promises.unlink(path.join(UPLOADS_DIR, path.basename(url)));
  } catch { /* arquivo já não existe */ }
}

async function handleSheikhUpdatePost(req, res, id) {
  if (!rateLimit(`sheikh-post-edit:${clientIp(req)}`, 20, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas edições. Aguarde alguns minutos.' });
  }
  const { sheikh } = await requireSheikh(req);
  if (!sheikh.can_publish_posts) throw httpError(403, 'sem_permissao', 'Seu perfil não pode publicar posts.');
  let body;
  try { body = JSON.parse((await readBody(req)) || '{}'); } catch { return sendJson(res, 400, { error: 'json_invalido' }); }

  const title = typeof body.title === 'string' ? body.title.trim() : '';
  const category = typeof body.category === 'string' && body.category.trim() ? body.category.trim() : null;
  const text = typeof body.body === 'string' ? body.body.trim() : '';
  const imageUrl = typeof body.imageUrl === 'string' && body.imageUrl.trim() ? body.imageUrl.trim() : null;
  const youtubeRaw = typeof body.youtubeUrl === 'string' ? body.youtubeUrl.trim() : '';
  const youtubeUrl = parseYouTubeUrl(youtubeRaw);

  if (title.length < 2 || title.length > 200) return sendJson(res, 422, { error: 'titulo_invalido', message: 'Informe um título com 2 a 200 caracteres.' });
  if (text.length < 1 || text.length > 10000) return sendJson(res, 422, { error: 'texto_invalido', message: 'Escreva o texto da publicação (até 10.000 caracteres).' });
  if (category && !POST_CATEGORIES.includes(category)) return sendJson(res, 422, { error: 'categoria_invalida', message: 'Categoria inválida.' });
  if (imageUrl && !UPLOAD_URL_RE.test(imageUrl)) return sendJson(res, 422, { error: 'imagem_invalida', message: 'Imagem inválida. Anexe uma imagem pelos uploads do painel.' });
  if (youtubeRaw && !youtubeUrl) return sendJson(res, 422, { error: 'youtube_invalido', message: 'Link do YouTube inválido. Use um link como https://www.youtube.com/watch?v=... ou https://youtu.be/...' });

  const current = await pool.query('SELECT image_url FROM posts WHERE id = $1 AND sheikh_id = $2', [id, sheikh.id]);
  if (current.rowCount === 0) return sendJson(res, 404, { error: 'nao_encontrado', message: 'Publicação não encontrada.' });

  const updated = await pool.query(
    `UPDATE posts SET title = $2, category = $3, body = $4, image_url = $5, youtube_url = $6, updated_at = now()
     WHERE id = $1 AND sheikh_id = $7
     RETURNING id, title, category, body, image_url, youtube_url, status, created_at`,
    [id, title, category, text, imageUrl, youtubeUrl, sheikh.id]
  );
  if (imageUrl !== current.rows[0].image_url) await maybeDeleteUpload(current.rows[0].image_url);
  sendJson(res, 200, { ok: true, post: updated.rows[0] });
}

async function handleSheikhDeletePost(req, res, id) {
  if (!rateLimit(`sheikh-post-delete:${clientIp(req)}`, 20, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas exclusões. Aguarde alguns minutos.' });
  }
  const { sheikh } = await requireSheikh(req);
  const current = await pool.query('SELECT image_url FROM posts WHERE id = $1 AND sheikh_id = $2', [id, sheikh.id]);
  if (current.rowCount === 0) return sendJson(res, 404, { error: 'nao_encontrado', message: 'Publicação não encontrada.' });
  await pool.query('DELETE FROM posts WHERE id = $1', [id]);
  await pool.query("DELETE FROM likes WHERE target_type = 'post' AND target_id = $1", [id]);
  await pool.query("DELETE FROM ratings WHERE target_type = 'post' AND target_id = $1", [id]);
  await maybeDeleteUpload(current.rows[0].image_url);
  sendJson(res, 200, { ok: true, deleted: true });
}

async function handleSheikhUpdateVideo(req, res, id) {
  if (!rateLimit(`sheikh-video-edit:${clientIp(req)}`, 10, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas edições. Aguarde alguns minutos.' });
  }
  const { sheikh } = await requireSheikh(req);
  if (!sheikh.can_publish_videos) throw httpError(403, 'sem_permissao', 'Seu perfil não pode publicar vídeos.');
  let body;
  try { body = JSON.parse((await readBody(req)) || '{}'); } catch { return sendJson(res, 400, { error: 'json_invalido' }); }

  const title = typeof body.title === 'string' ? body.title.trim() : '';
  const description = typeof body.description === 'string' && body.description.trim() ? body.description.trim() : null;
  const videoUrl = typeof body.videoUrl === 'string' ? body.videoUrl.trim() : '';
  const coverUrl = typeof body.coverUrl === 'string' && body.coverUrl.trim() ? body.coverUrl.trim() : null;
  const durationSeconds = body.durationSeconds === undefined || body.durationSeconds === null || body.durationSeconds === ''
    ? null
    : Number(body.durationSeconds);

  if (title.length < 2 || title.length > 200) return sendJson(res, 422, { error: 'titulo_invalido', message: 'Informe um título com 2 a 200 caracteres.' });
  const youtubeVideoUrl = parseYouTubeUrl(videoUrl);
  let finalVideoUrl = null;
  if (youtubeVideoUrl) {
    finalVideoUrl = youtubeVideoUrl;
  } else if (videoUrl && UPLOAD_URL_RE.test(videoUrl) && /\.(mp4|webm)$/i.test(videoUrl)) {
    finalVideoUrl = videoUrl;
  }
  if (!finalVideoUrl) {
    return sendJson(res, 422, { error: 'video_invalido', message: 'Vídeo inválido. Anexe um MP4 ou WEBM pelos uploads do painel, ou cole um link do YouTube.' });
  }
  if (coverUrl && !UPLOAD_URL_RE.test(coverUrl)) return sendJson(res, 422, { error: 'capa_invalida', message: 'Capa inválida. Anexe uma imagem JPG, PNG ou WEBP.' });
  if (durationSeconds !== null && (!Number.isInteger(durationSeconds) || durationSeconds < 1 || durationSeconds > 86400)) {
    return sendJson(res, 422, { error: 'duracao_invalida', message: 'Duração inválida.' });
  }

  const current = await pool.query('SELECT video_url, cover_url FROM videos WHERE id = $1 AND sheikh_id = $2', [id, sheikh.id]);
  if (current.rowCount === 0) return sendJson(res, 404, { error: 'nao_encontrado', message: 'Vídeo não encontrado.' });

  const updated = await pool.query(
    `UPDATE videos SET title = $2, description = $3, video_url = $4, cover_url = $5, duration_seconds = $6, updated_at = now()
     WHERE id = $1 AND sheikh_id = $7
     RETURNING id, title, description, video_url, cover_url, duration_seconds, status, created_at`,
    [id, title, description, finalVideoUrl, coverUrl, durationSeconds, sheikh.id]
  );
  if (finalVideoUrl !== current.rows[0].video_url) await maybeDeleteUpload(current.rows[0].video_url);
  if (coverUrl !== current.rows[0].cover_url) await maybeDeleteUpload(current.rows[0].cover_url);
  sendJson(res, 200, { ok: true, video: updated.rows[0] });
}

async function handleSheikhDeleteVideo(req, res, id) {
  if (!rateLimit(`sheikh-video-delete:${clientIp(req)}`, 10, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitas exclusões. Aguarde alguns minutos.' });
  }
  const { sheikh } = await requireSheikh(req);
  const current = await pool.query('SELECT video_url, cover_url FROM videos WHERE id = $1 AND sheikh_id = $2', [id, sheikh.id]);
  if (current.rowCount === 0) return sendJson(res, 404, { error: 'nao_encontrado', message: 'Vídeo não encontrado.' });
  await pool.query('DELETE FROM videos WHERE id = $1', [id]);
  await pool.query("DELETE FROM likes WHERE target_type = 'video' AND target_id = $1", [id]);
  await pool.query("DELETE FROM ratings WHERE target_type = 'video' AND target_id = $1", [id]);
  await maybeDeleteUpload(current.rows[0].video_url);
  await maybeDeleteUpload(current.rows[0].cover_url);
  sendJson(res, 200, { ok: true, deleted: true });
}

async function handleSheikhInvite(req, res) {
  if (!rateLimit(`sheikh-invite:${clientIp(req)}`, 10, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitos convites. Aguarde alguns minutos.' });
  }
  const { user } = await requireSheikh(req);
  let body;
  try { body = JSON.parse((await readBody(req)) || '{}'); } catch { return sendJson(res, 400, { error: 'json_invalido' }); }

  const fullName = typeof body.fullName === 'string' ? body.fullName.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const role = typeof body.role === 'string' ? body.role : '';

  if (fullName.length < 2 || fullName.length > 120) return sendJson(res, 422, { error: 'nome_invalido', message: 'Informe o nome do Sheikh (2 a 120 caracteres).' });
  if (!EMAIL_RE.test(email) || email.length > 255) return sendJson(res, 422, { error: 'email_invalido', message: 'Informe um e-mail válido.' });
  const permissions = role === 'videos_posts'
    ? { posts: true, videos: true }
    : role === 'posts_only'
      ? { posts: true, videos: false }
      : null;
  if (!permissions) return sendJson(res, 422, { error: 'perfil_invalido', message: 'Perfil de permissão inválido.' });

  const existing = await pool.query('SELECT 1 FROM sheikhs s JOIN users u ON u.id = s.user_id WHERE u.email = $1', [email]);
  if (existing.rowCount > 0) return sendJson(res, 409, { error: 'sheikh_ja_cadastrado', message: 'Este e-mail já pertence a um Sheikh da equipe.' });

  const pending = await pool.query(
    "SELECT 1 FROM sheikh_invitations WHERE email = $1 AND status = 'pending' AND expires_at > now()",
    [email]
  );
  if (pending.rowCount > 0) return sendJson(res, 409, { error: 'convite_pendente', message: 'Já existe um convite pendente para este e-mail.' });

  const token = crypto.randomBytes(24).toString('hex');
  const inserted = await pool.query(
    `INSERT INTO sheikh_invitations (email, token, permissions, invited_by, full_name)
     VALUES ($1, $2, $3::jsonb, $4, $5)
     RETURNING expires_at`,
    [email, token, JSON.stringify(permissions), user.id, fullName]
  );
  sendJson(res, 201, {
    ok: true,
    invitation: { token, full_name: fullName, email, permissions, expires_at: inserted.rows[0].expires_at },
  });
}

async function handleSheikhUpload(req, res) {
  if (!rateLimit(`sheikh-upload:${clientIp(req)}`, 30, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'limite_atte', message: 'Muitos uploads. Aguarde alguns minutos.' });
  }
  await requireSheikh(req);
  let body;
  try { body = JSON.parse((await readBody(req, UPLOAD_BODY_LIMIT)) || '{}'); } catch (err) {
    if (err && err.status === 413) return sendJson(res, 413, { error: 'payload_too_large', message: 'Arquivo grande demais. Envie até 60 MB.' });
    return sendJson(res, 400, { error: 'json_invalido' });
  }

  const mimeType = typeof body.mimeType === 'string' ? body.mimeType : '';
  const ext = MIME_EXT[mimeType];
  if (!ext) return sendJson(res, 422, { error: 'tipo_invalido', message: 'Formato não suportado. Use JPG, PNG, WEBP, MP4 ou WEBM.' });

  const data = typeof body.data === 'string' ? body.data : '';
  if (!data) return sendJson(res, 422, { error: 'arquivo_vazio', message: 'Nenhum arquivo enviado.' });
  let buf;
  try { buf = Buffer.from(data, 'base64'); } catch { return sendJson(res, 422, { error: 'arquivo_ilegivel' }); }

  const maxBytes = mimeType.startsWith('video/') ? VIDEO_MAX_BYTES : IMAGE_MAX_BYTES;
  if (buf.length === 0) return sendJson(res, 422, { error: 'arquivo_vazio', message: 'Nenhum arquivo enviado.' });
  if (buf.length > maxBytes) {
    return sendJson(res, 413, { error: 'arquivo_grande', message: mimeType.startsWith('video/') ? 'Vídeo grande demais. Envie até 60 MB.' : 'Imagem grande demais. Envie até 8 MB.' });
  }
  if (!checkMagic(buf, mimeType)) return sendJson(res, 422, { error: 'tipo_invalido', message: 'O conteúdo do arquivo não corresponde ao formato declarado.' });

  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
  const fileName = `${crypto.randomUUID()}.${ext}`;
  fs.writeFileSync(path.join(UPLOADS_DIR, fileName), buf);
  sendJson(res, 201, { ok: true, url: `/uploads/${fileName}`, size: buf.length });
}

function handleHealth(req, res) {
  sendJson(res, 200, { ok: true, service: 'alansar-auth-api' });
}

// ---------------------------------------------------------------- servidor
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const path = url.pathname;
  req.query = url.searchParams;
  try {
    if (req.method === 'GET' && path === '/api/health') return handleHealth(req, res);
    if (req.method === 'POST' && path === '/api/auth/signup') return await handleSignup(req, res);
    if (req.method === 'POST' && path === '/api/auth/login') return await handleLogin(req, res);
    if (req.method === 'GET' && path === '/api/auth/me') return handleMe(req, res);
    if (req.method === 'POST' && path === '/api/auth/logout') return handleLogout(req, res);
    if (req.method === 'POST' && path === '/api/auth/forgot-password') return await handleForgotPassword(req, res);
    if (req.method === 'POST' && path === '/api/auth/reset-password') return await handleResetPassword(req, res);
    if (req.method === 'GET' && path === '/api/public/sheikh') return await handlePublicSheikh(req, res);
    if (req.method === 'GET' && path === '/api/public/posts') return await handlePublicPosts(req, res);
    if (req.method === 'GET' && path === '/api/sheikh/posts') return await handleSheikhListPosts(req, res);
    if (req.method === 'GET' && path === '/api/sheikh/videos') return await handleSheikhListVideos(req, res);
    if (req.method === 'GET' && path === '/api/sheikh/me') return await handleSheikhMe(req, res);
    if (req.method === 'PUT' && path === '/api/sheikh/profile') return await handleSheikhUpdateProfile(req, res);
    if (req.method === 'GET' && path === '/api/sheikh/stats') return await handleSheikhStats(req, res);
    if (req.method === 'GET' && path === '/api/sheikh/team') return await handleSheikhTeam(req, res);
    if (req.method === 'POST' && path === '/api/sheikh/posts') return await handleSheikhCreatePost(req, res);
    if (req.method === 'POST' && path === '/api/sheikh/videos') return await handleSheikhCreateVideo(req, res);
    if (req.method === 'POST' && path === '/api/sheikh/invitations') return await handleSheikhInvite(req, res);
    if (req.method === 'POST' && path === '/api/sheikh/uploads') return await handleSheikhUpload(req, res);
    const resourceMatch = path.match(SHEIKH_RESOURCE_RE);
    if (resourceMatch) {
      const [, kind, rawId] = resourceMatch;
      const id = Number(rawId);
      if (req.method === 'PUT' && kind === 'posts') return await handleSheikhUpdatePost(req, res, id);
      if (req.method === 'DELETE' && kind === 'posts') return await handleSheikhDeletePost(req, res, id);
      if (req.method === 'PUT' && kind === 'videos') return await handleSheikhUpdateVideo(req, res, id);
      if (req.method === 'DELETE' && kind === 'videos') return await handleSheikhDeleteVideo(req, res, id);
    }
    sendJson(res, 404, { error: 'nao_encontrado' });
  } catch (err) {
    if (err && err.status) {
      if (!res.headersSent) sendJson(res, err.status, { error: err.error || 'erro', message: err.message });
      else res.end();
      return;
    }
    console.error('[api] erro:', err);
    if (!res.headersSent) sendJson(res, 500, { error: 'erro_interno', message: 'Erro interno. Tente novamente.' });
    else res.end();
  }
});

server.listen(PORT, () => console.log(`[api] alansar-auth-api ouvindo na porta ${PORT}`));