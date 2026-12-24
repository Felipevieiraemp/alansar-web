// API de autenticação — Al Ansar Centro Islâmico de POA
// Rotas: POST /api/auth/signup | POST /api/auth/login | GET /api/auth/me | POST /api/auth/logout
//        POST /api/auth/forgot-password | POST /api/auth/reset-password | GET /api/health
import http from 'node:http';
import crypto from 'node:crypto';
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

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > BODY_LIMIT) {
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

function handleHealth(req, res) {
  sendJson(res, 200, { ok: true, service: 'alansar-auth-api' });
}

// ---------------------------------------------------------------- servidor
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const path = url.pathname;
  try {
    if (req.method === 'GET' && path === '/api/health') return handleHealth(req, res);
    if (req.method === 'POST' && path === '/api/auth/signup') return await handleSignup(req, res);
    if (req.method === 'POST' && path === '/api/auth/login') return await handleLogin(req, res);
    if (req.method === 'GET' && path === '/api/auth/me') return handleMe(req, res);
    if (req.method === 'POST' && path === '/api/auth/logout') return handleLogout(req, res);
    if (req.method === 'POST' && path === '/api/auth/forgot-password') return await handleForgotPassword(req, res);
    if (req.method === 'POST' && path === '/api/auth/reset-password') return await handleResetPassword(req, res);
    sendJson(res, 404, { error: 'nao_encontrado' });
  } catch (err) {
    console.error('[api] erro:', err);
    if (!res.headersSent) sendJson(res, 500, { error: 'erro_interno', message: 'Erro interno. Tente novamente.' });
    else res.end();
  }
});

server.listen(PORT, () => console.log(`[api] alansar-auth-api ouvindo na porta ${PORT}`));