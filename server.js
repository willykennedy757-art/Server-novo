'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const { WebSocketServer, WebSocket } = require('ws');
const { Pool } = require('pg');

const PORT = Number(process.env.PORT || 8080);
const WS_PATH = process.env.WS_PATH || '/signal';
const ROOM_TTL_MS = 3 * 60 * 1000;
const MAX_WS_PAYLOAD = 128 * 1024;
const MAX_HTTP_BODY = 512 * 1024;
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const AUTH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
const MIRACODE_PATTERN = /^MIRA-[A-F0-9]{10}$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const scrypt = promisify(crypto.scrypt);

const DATABASE_URL = process.env.DATABASE_URL || '';
const AUTH_SECRET = process.env.AUTH_SECRET || '';
const pool = DATABASE_URL ? new Pool({
  connectionString: DATABASE_URL,
  max: 10,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 8_000,
  ...(process.env.PGSSL === 'require' ? { ssl: { rejectUnauthorized: process.env.PGSSL_REJECT_UNAUTHORIZED !== 'false' } } : {}),
}) : null;

const rooms = new Map();
const wsRate = new Map();
const httpRate = new Map();

function sendJson(res, status, payload) {
  if (res.writableEnded) return;
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}

function sendText(res, status, text) {
  if (res.writableEnded) return;
  res.writeHead(status, {
    'content-type': 'text/plain; charset=utf-8',
    'content-length': Buffer.byteLength(text),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(text);
}

function apiError(status, message, code) {
  const error = new Error(message);
  error.status = status;
  if (code) error.code = code;
  error.expose = true;
  return error;
}

function clientIp(req) {
  const forwarded = TRUST_PROXY ? req.headers['x-forwarded-for']?.split(',')[0]?.trim() : '';
  return forwarded || req.socket.remoteAddress || 'unknown';
}

function allowRate(map, key, maximum, windowMs) {
  const now = Date.now();
  const old = map.get(key) || [];
  const recent = old.filter(time => now - time < windowMs);
  if (recent.length >= maximum) {
    map.set(key, recent);
    return false;
  }
  recent.push(now);
  map.set(key, recent);
  if (map.size > 6000) {
    for (const [entry, values] of map) {
      if (!values.some(time => now - time < windowMs)) map.delete(entry);
    }
  }
  return true;
}

function setCors(req, res) {
  const configured = (process.env.CORS_ORIGIN || '*').split(',').map(value => value.trim()).filter(Boolean);
  const origin = req.headers.origin;
  let allowed = '*';
  if (!configured.includes('*')) {
    if (origin && configured.includes(origin)) allowed = origin;
    else if (origin) return false;
    else allowed = configured[0] || '*';
  }
  res.setHeader('access-control-allow-origin', allowed);
  res.setHeader('access-control-allow-methods', 'GET,POST,PATCH,DELETE,OPTIONS');
  res.setHeader('access-control-allow-headers', 'Authorization,Content-Type');
  res.setHeader('access-control-max-age', '600');
  res.setHeader('vary', 'Origin');
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'no-referrer');
  return true;
}

async function readJson(req) {
  const contentType = String(req.headers['content-type'] || '').toLowerCase();
  if (!contentType.startsWith('application/json')) {
    throw apiError(415, 'Envie os dados no formato JSON.');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_HTTP_BODY) throw apiError(413, 'A requisição ultrapassou o limite permitido.');
    chunks.push(chunk);
  }
  if (!size) return {};
  try {
    const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('invalid object');
    return value;
  } catch {
    throw apiError(400, 'JSON inválido.');
  }
}

function requireDatabase() {
  if (!pool) throw apiError(503, 'O banco de dados ainda não foi configurado neste servidor.');
}

function normalizeMiracode(value) {
  return String(value || '').trim().toUpperCase().replace(/\s+/g, '');
}

function normalizeName(value) {
  return String(value || '').normalize('NFC').trim().replace(/\s+/g, ' ');
}

function validateName(value) {
  const name = normalizeName(value);
  if (name.length < 2 || name.length > 24 || !/^[\p{L}\p{N} _.'-]+$/u.test(name)) {
    throw apiError(400, 'O nome deve ter de 2 a 24 caracteres e não pode conter símbolos inválidos.');
  }
  return name;
}

function validatePassword(value, field = 'A senha') {
  const password = String(value || '');
  if (password.length < 8 || password.length > 128) {
    throw apiError(400, `${field} deve ter entre 8 e 128 caracteres.`);
  }
  return password;
}

function makeMiracode() {
  return `MIRA-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
}

function makeHandle(name, id) {
  const base = name.normalize('NFKD').replace(/[\u0300-\u036f]/g, '')
    .toLowerCase().replace(/[^a-z0-9]+/g, '.')
    .replace(/^\.+|\.+$/g, '').slice(0, 16) || 'portador';
  return `${base}.${id.replace(/-/g, '').slice(0, 5)}`;
}

async function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 32 * 1024 * 1024 });
  return { salt, hash: Buffer.from(derived).toString('hex') };
}

async function verifyPassword(password, salt, expectedHash) {
  const derived = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 32 * 1024 * 1024 });
  const actual = Buffer.from(derived);
  const expected = Buffer.from(expectedHash, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function issueToken(userId) {
  const payload = Buffer.from(JSON.stringify({
    sub: userId,
    exp: Math.floor(Date.now() / 1000) + AUTH_TOKEN_TTL_SECONDS,
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  return `${payload}.${signature}`;
}

function readToken(req) {
  const header = String(req.headers.authorization || '');
  const match = /^Bearer\s+(.+)$/i.exec(header);
  if (!match) throw apiError(401, 'Entre na sua conta para continuar.');
  const parts = match[1].split('.');
  if (parts.length !== 2) throw apiError(401, 'Sessão inválida. Entre novamente.');
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(parts[0]).digest();
  let provided;
  try { provided = Buffer.from(parts[1], 'base64url'); } catch { throw apiError(401, 'Sessão inválida.'); }
  if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
    throw apiError(401, 'Sessão inválida. Entre novamente.');
  }
  let payload;
  try { payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')); }
  catch { throw apiError(401, 'Sessão inválida.'); }
  if (!payload.sub || !Number.isFinite(payload.exp) || payload.exp <= Math.floor(Date.now() / 1000)) {
    throw apiError(401, 'Sua sessão expirou. Entre novamente.');
  }
  return String(payload.sub);
}

function publicUser(row) {
  return {
    uid: row.id,
    friendCode: row.miracode,
    miracode: row.miracode,
    name: row.name,
    handle: row.handle,
    about: row.about || '',
    miraculousId: row.miraculous_id || null,
    avatarUrl: row.avatar_url || null,
    createdAt: row.created_at,
  };
}

async function requireUser(req) {
  requireDatabase();
  if (!AUTH_SECRET || AUTH_SECRET.length < 32) throw apiError(503, 'A autenticação do servidor ainda não foi configurada.');
  const userId = readToken(req);
  const result = await pool.query(
    'SELECT id, miracode, name, handle, about, miraculous_id, avatar_url, created_at FROM users WHERE id = $1',
    [userId],
  );
  if (!result.rowCount) throw apiError(401, 'Conta não encontrada. Entre novamente.');
  return result.rows[0];
}

function validHttpsUrl(value, label = 'O endereço') {
  if (value == null || value === '') return null;
  if (typeof value !== 'string' || value.length > 2048) throw apiError(400, `${label} é inválido.`);
  let url;
  try { url = new URL(value); } catch { throw apiError(400, `${label} é inválido.`); }
  if (url.protocol !== 'https:') throw apiError(400, `${label} precisa usar HTTPS.`);
  return url.toString();
}

async function userIsBlocked(a, b) {
  const result = await pool.query(
    `SELECT 1 FROM user_blocks
     WHERE (blocker_id = $1 AND blocked_id = $2)
        OR (blocker_id = $2 AND blocked_id = $1)
     LIMIT 1`, [a, b],
  );
  return result.rowCount > 0;
}

async function userByMiracode(code) {
  const miracode = normalizeMiracode(code);
  if (!MIRACODE_PATTERN.test(miracode)) throw apiError(400, 'Miracode inválido. Use o formato MIRA-XXXXXXXXXX.');
  const result = await pool.query(
    'SELECT id, miracode, name, handle, about, miraculous_id, avatar_url, created_at FROM users WHERE miracode = $1',
    [miracode],
  );
  if (!result.rowCount) throw apiError(404, 'Nenhuma conta foi encontrada com esse Miracode.');
  return result.rows[0];
}

async function createAccount(body) {
  const name = validateName(body.name);
  const password = validatePassword(body.password);
  const confirmation = String(body.confirmPassword || '');
  if (password !== confirmation) throw apiError(400, 'As senhas não coincidem.');
  const id = crypto.randomUUID();
  const handle = makeHandle(name, id);
  const pass = await hashPassword(password);
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const miracode = makeMiracode();
    try {
      const result = await pool.query(
        `INSERT INTO users (id, miracode, name, handle, password_salt, password_hash)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, miracode, name, handle, about, miraculous_id, avatar_url, created_at`,
        [id, miracode, name, handle, pass.salt, pass.hash],
      );
      const user = publicUser(result.rows[0]);
      return { user, token: issueToken(id) };
    } catch (error) {
      if (error.code === '23505' && attempt < 4) continue;
      throw error;
    }
  }
  throw apiError(503, 'Não foi possível gerar um Miracode agora. Tente novamente.');
}

async function loginAccount(body) {
  const miracode = normalizeMiracode(body.miracode || body.friendCode || body.identifier);
  if (!MIRACODE_PATTERN.test(miracode)) throw apiError(400, 'Informe seu Miracode no formato MIRA-XXXXXXXXXX.');
  const password = String(body.password || '');
  if (!password || password.length > 128) throw apiError(400, 'Informe sua senha.');
  const result = await pool.query(
    'SELECT id, miracode, name, handle, about, miraculous_id, avatar_url, created_at, password_salt, password_hash FROM users WHERE miracode = $1',
    [miracode],
  );
  if (!result.rowCount) throw apiError(401, 'Miracode ou senha incorretos.');
  const row = result.rows[0];
  if (!(await verifyPassword(password, row.password_salt, row.password_hash))) {
    throw apiError(401, 'Miracode ou senha incorretos.');
  }
  return { user: publicUser(row), token: issueToken(row.id) };
}

const DB_SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY,
  miracode VARCHAR(15) NOT NULL UNIQUE,
  name VARCHAR(24) NOT NULL,
  handle VARCHAR(32) NOT NULL,
  about VARCHAR(160) NOT NULL DEFAULT '',
  miraculous_id VARCHAR(32),
  avatar_url TEXT,
  password_salt VARCHAR(64) NOT NULL,
  password_hash VARCHAR(128) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS users_name_idx ON users (LOWER(name));
CREATE TABLE IF NOT EXISTS posts (
  id UUID PRIMARY KEY,
  author_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  content VARCHAR(3000) NOT NULL DEFAULT '',
  image_url TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (LENGTH(BTRIM(content)) > 0 OR image_url IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS posts_feed_idx ON posts (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS posts_author_idx ON posts (author_id, created_at DESC);
CREATE TABLE IF NOT EXISTS post_likes (
  post_id UUID NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (post_id, user_id)
);
CREATE TABLE IF NOT EXISTS post_comments (
  id UUID PRIMARY KEY,
  post_id UUID NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  author_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body VARCHAR(700) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS post_comments_post_idx ON post_comments (post_id, created_at ASC);
CREATE TABLE IF NOT EXISTS friend_requests (
  id UUID PRIMARY KEY,
  sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  receiver_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status VARCHAR(12) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (sender_id, receiver_id),
  CHECK (sender_id <> receiver_id)
);
CREATE INDEX IF NOT EXISTS friend_requests_receiver_idx ON friend_requests (receiver_id, status, created_at DESC);
CREATE TABLE IF NOT EXISTS user_blocks (
  blocker_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  blocked_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (blocker_id, blocked_id),
  CHECK (blocker_id <> blocked_id)
);
CREATE TABLE IF NOT EXISTS user_reports (
  id UUID PRIMARY KEY,
  reporter_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reported_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  post_id UUID REFERENCES posts(id) ON DELETE SET NULL,
  reason VARCHAR(32) NOT NULL,
  details VARCHAR(500) NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (reported_user_id IS NOT NULL OR post_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS user_reports_created_idx ON user_reports (created_at DESC);
`;

async function initializeDatabase() {
  if (!pool) return;
  if (AUTH_SECRET.length < 32) {
    throw new Error('Defina AUTH_SECRET com pelo menos 32 caracteres antes de conectar o banco de dados.');
  }
  await pool.query(DB_SCHEMA);
  await pool.query('SELECT 1');
  console.log('Banco PostgreSQL conectado; tabelas do Mirafriends verificadas.');
}

async function handleApi(req, res, url) {
  const path = url.pathname;
  const method = req.method || 'GET';
  const ip = clientIp(req);
  const isAuthRoute = path === '/api/auth/register' || path === '/api/auth/login';
  const maxRequests = isAuthRoute ? 8 : (path.startsWith('/api/users/search') ? 30 : 120);
  const windowMs = isAuthRoute ? 15 * 60_000 : 60_000;
  if (!allowRate(httpRate, `${path.startsWith('/api/auth/') ? 'auth' : 'api'}:${ip}`, maxRequests, windowMs)) {
    return sendJson(res, 429, { error: 'Muitas tentativas. Aguarde um pouco e tente novamente.' });
  }

  if (method === 'GET' && path === '/api') {
    return sendJson(res, 200, {
      service: 'Mirafriends Social API',
      version: '1.0.0',
      features: ['accounts', 'miracode-search', 'profiles', 'posts', 'likes', 'comments', 'friends', 'blocks', 'reports', 'p2p-signaling'],
    });
  }

  if (method === 'POST' && path === '/api/auth/register') {
    requireDatabase();
    if (!AUTH_SECRET || AUTH_SECRET.length < 32) throw apiError(503, 'A autenticação do servidor ainda não foi configurada.');
    const body = await readJson(req);
    const result = await createAccount(body);
    return sendJson(res, 201, result);
  }

  if (method === 'POST' && path === '/api/auth/login') {
    requireDatabase();
    if (!AUTH_SECRET || AUTH_SECRET.length < 32) throw apiError(503, 'A autenticação do servidor ainda não foi configurada.');
    const body = await readJson(req);
    const result = await loginAccount(body);
    return sendJson(res, 200, result);
  }

  const user = await requireUser(req);

  if (method === 'POST' && path === '/api/auth/change-password') {
    const body = await readJson(req);
    const currentPassword = String(body.currentPassword || '');
    const newPassword = validatePassword(body.newPassword, 'A nova senha');
    if (newPassword !== String(body.confirmPassword || '')) throw apiError(400, 'As novas senhas não coincidem.');
    const current = await pool.query('SELECT password_salt, password_hash FROM users WHERE id = $1', [user.id]);
    if (!current.rowCount || !(await verifyPassword(currentPassword, current.rows[0].password_salt, current.rows[0].password_hash))) {
      throw apiError(401, 'A senha atual está incorreta.');
    }
    const pass = await hashPassword(newPassword);
    await pool.query('UPDATE users SET password_salt = $1, password_hash = $2, updated_at = NOW() WHERE id = $3', [pass.salt, pass.hash, user.id]);
    return sendJson(res, 200, { ok: true, message: 'Senha alterada.' });
  }

  if (method === 'DELETE' && path === '/api/auth/account') {
    const body = await readJson(req);
    const password = String(body.password || '');
    const current = await pool.query('SELECT password_salt, password_hash FROM users WHERE id = $1', [user.id]);
    if (!current.rowCount || !(await verifyPassword(password, current.rows[0].password_salt, current.rows[0].password_hash))) {
      throw apiError(401, 'Senha incorreta. A conta não foi excluída.');
    }
    await pool.query('DELETE FROM users WHERE id = $1', [user.id]);
    return sendJson(res, 200, { ok: true, message: 'Conta excluída.' });
  }

  if (method === 'GET' && path === '/api/auth/me') {
    return sendJson(res, 200, { user: publicUser(user) });
  }

  if (method === 'PATCH' && path === '/api/users/me') {
    const body = await readJson(req);
    const fields = [];
    const values = [];
    let index = 1;
    if (Object.hasOwn(body, 'name')) {
      fields.push(`name = $${index++}`); values.push(validateName(body.name));
    }
    if (Object.hasOwn(body, 'about')) {
      const about = String(body.about || '').trim();
      if (about.length > 160) throw apiError(400, 'A descrição pode ter até 160 caracteres.');
      fields.push(`about = $${index++}`); values.push(about);
    }
    if (Object.hasOwn(body, 'miraculousId')) {
      const miraculousId = body.miraculousId == null || body.miraculousId === '' ? null : String(body.miraculousId);
      if (miraculousId && !/^[a-z0-9_-]{1,32}$/i.test(miraculousId)) throw apiError(400, 'Miraculous inválido.');
      fields.push(`miraculous_id = $${index++}`); values.push(miraculousId);
    }
    if (Object.hasOwn(body, 'avatarUrl')) {
      fields.push(`avatar_url = $${index++}`); values.push(validHttpsUrl(body.avatarUrl, 'A foto de perfil'));
    }
    if (Object.hasOwn(body, 'handle')) {
      const handle = String(body.handle || '').trim().replace(/^@/, '').toLowerCase();
      if (handle.length < 3 || handle.length > 24 || !/^[a-z0-9._]+$/.test(handle)) throw apiError(400, 'O usuário deve ter de 3 a 24 caracteres e usar letras, números, ponto ou sublinhado.');
      fields.push(`handle = $${index++}`); values.push(handle);
    }
    if (!fields.length) throw apiError(400, 'Nenhuma alteração válida foi enviada.');
    fields.push('updated_at = NOW()');
    values.push(user.id);
    const result = await pool.query(
      `UPDATE users SET ${fields.join(', ')} WHERE id = $${index}
       RETURNING id, miracode, name, handle, about, miraculous_id, avatar_url, created_at`, values,
    );
    return sendJson(res, 200, { user: publicUser(result.rows[0]) });
  }

  if (method === 'GET' && path === '/api/users/search') {
    const found = await userByMiracode(url.searchParams.get('miracode'));
    if (await userIsBlocked(user.id, found.id)) throw apiError(404, 'Nenhuma conta foi encontrada com esse Miracode.');
    return sendJson(res, 200, { user: publicUser(found) });
  }

  const userPath = /^\/api\/users\/([^/]+)$/.exec(path);
  if (method === 'GET' && userPath) {
    const found = await userByMiracode(decodeURIComponent(userPath[1]));
    if (await userIsBlocked(user.id, found.id)) throw apiError(404, 'Perfil não encontrado.');
    return sendJson(res, 200, { user: publicUser(found) });
  }

  if (method === 'GET' && path === '/api/posts') {
    const requestedLimit = Number(url.searchParams.get('limit') || 20);
    const limit = Math.max(1, Math.min(30, Number.isFinite(requestedLimit) ? Math.floor(requestedLimit) : 20));
    const beforeRaw = url.searchParams.get('before');
    let before = null;
    if (beforeRaw) {
      const parsed = new Date(beforeRaw);
      if (Number.isNaN(parsed.getTime())) throw apiError(400, 'Cursor de publicações inválido.');
      before = parsed.toISOString();
    }
    const result = await pool.query(
      `SELECT p.id, p.content, p.image_url, p.created_at,
        jsonb_build_object('uid', u.id, 'friendCode', u.miracode, 'miracode', u.miracode,
          'name', u.name, 'handle', u.handle, 'about', u.about,
          'miraculousId', u.miraculous_id, 'avatarUrl', u.avatar_url) AS author,
        (SELECT COUNT(*)::int FROM post_likes l WHERE l.post_id = p.id) AS likes_count,
        (SELECT COUNT(*)::int FROM post_comments c WHERE c.post_id = p.id) AS comments_count,
        EXISTS (SELECT 1 FROM post_likes l WHERE l.post_id = p.id AND l.user_id = $1) AS liked_by_me
       FROM posts p JOIN users u ON u.id = p.author_id
       WHERE ($2::timestamptz IS NULL OR p.created_at < $2)
         AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE
           (b.blocker_id = $1 AND b.blocked_id = p.author_id) OR
           (b.blocker_id = p.author_id AND b.blocked_id = $1))
       ORDER BY p.created_at DESC, p.id DESC LIMIT $3`, [user.id, before, limit],
    );
    const posts = result.rows.map(row => ({
      id: row.id, content: row.content, imageUrl: row.image_url,
      createdAt: row.created_at, author: row.author,
      likes: Number(row.likes_count), comments: Number(row.comments_count),
      likedByMe: row.liked_by_me,
    }));
    return sendJson(res, 200, { posts, nextBefore: result.rows.length ? result.rows[result.rows.length - 1].created_at : null });
  }

  if (method === 'POST' && path === '/api/posts') {
    const body = await readJson(req);
    const content = String(body.content || '').trim();
    const imageUrl = validHttpsUrl(body.imageUrl, 'A imagem');
    if (content.length > 3000) throw apiError(400, 'A publicação pode ter até 3000 caracteres.');
    if (!content && !imageUrl) throw apiError(400, 'Escreva algo ou adicione um link de imagem.');
    const id = crypto.randomUUID();
    const result = await pool.query(
      `INSERT INTO posts (id, author_id, content, image_url) VALUES ($1, $2, $3, $4)
       RETURNING id, content, image_url, created_at`, [id, user.id, content, imageUrl],
    );
    return sendJson(res, 201, { post: {
      id, content: result.rows[0].content, imageUrl: result.rows[0].image_url,
      createdAt: result.rows[0].created_at, author: publicUser(user), likes: 0, comments: 0, likedByMe: false,
    } });
  }

  const postRoute = /^\/api\/posts\/([0-9a-f-]+)(?:\/(like|comments))?$/.exec(path);
  if (postRoute) {
    const postId = postRoute[1];
    if (!UUID_PATTERN.test(postId)) throw apiError(400, 'Identificador de publicação inválido.');
    const action = postRoute[2] || '';
    const foundPost = await pool.query('SELECT id, author_id, content, image_url FROM posts WHERE id = $1', [postId]);
    if (!foundPost.rowCount) throw apiError(404, 'Publicação não encontrada.');
    if (await userIsBlocked(user.id, foundPost.rows[0].author_id)) throw apiError(404, 'Publicação não encontrada.');

    if (!action && method === 'DELETE') {
      const result = await pool.query('DELETE FROM posts WHERE id = $1 AND author_id = $2 RETURNING id', [postId, user.id]);
      if (!result.rowCount) throw apiError(403, 'Você só pode remover suas próprias publicações.');
      return sendJson(res, 200, { ok: true });
    }

    if (!action && method === 'PATCH') {
      const body = await readJson(req);
      const content = Object.hasOwn(body, 'content') ? String(body.content || '').trim() : foundPost.rows[0].content;
      const imageUrl = Object.hasOwn(body, 'imageUrl') ? validHttpsUrl(body.imageUrl, 'A imagem') : foundPost.rows[0].image_url;
      if (content.length > 3000 || (!content && !imageUrl)) throw apiError(400, 'A publicação precisa ter texto ou imagem e respeitar o limite de 3000 caracteres.');
      const result = await pool.query(
        `UPDATE posts SET content = $1, image_url = $2, updated_at = NOW()
         WHERE id = $3 AND author_id = $4 RETURNING id, content, image_url, created_at`,
        [content, imageUrl, postId, user.id],
      );
      if (!result.rowCount) throw apiError(403, 'Você só pode editar suas próprias publicações.');
      const row = result.rows[0];
      return sendJson(res, 200, { post: { id: row.id, content: row.content, imageUrl: row.image_url, createdAt: row.created_at, author: publicUser(user) } });
    }

    if (action === 'like' && method === 'POST') {
      await pool.query('INSERT INTO post_likes (post_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING', [postId, user.id]);
      return sendJson(res, 200, { ok: true, liked: true });
    }
    if (action === 'like' && method === 'DELETE') {
      await pool.query('DELETE FROM post_likes WHERE post_id = $1 AND user_id = $2', [postId, user.id]);
      return sendJson(res, 200, { ok: true, liked: false });
    }
    if (action === 'comments' && method === 'GET') {
      const result = await pool.query(
        `SELECT c.id, c.body, c.created_at,
          jsonb_build_object('uid', u.id, 'friendCode', u.miracode, 'name', u.name,
            'handle', u.handle, 'miraculousId', u.miraculous_id, 'avatarUrl', u.avatar_url) AS author
         FROM post_comments c JOIN users u ON u.id = c.author_id
         WHERE c.post_id = $1 ORDER BY c.created_at ASC LIMIT 100`, [postId],
      );
      return sendJson(res, 200, { comments: result.rows.map(row => ({ id: row.id, body: row.body, createdAt: row.created_at, author: row.author })) });
    }
    if (action === 'comments' && method === 'POST') {
      const body = await readJson(req);
      const comment = String(body.body || '').trim();
      if (!comment || comment.length > 700) throw apiError(400, 'O comentário deve ter de 1 a 700 caracteres.');
      const id = crypto.randomUUID();
      const result = await pool.query(
        'INSERT INTO post_comments (id, post_id, author_id, body) VALUES ($1, $2, $3, $4) RETURNING created_at',
        [id, postId, user.id, comment],
      );
      return sendJson(res, 201, { comment: { id, body: comment, createdAt: result.rows[0].created_at, author: publicUser(user) } });
    }
  }

  const commentRoute = /^\/api\/comments\/([0-9a-f-]+)$/.exec(path);
  if (commentRoute && method === 'DELETE') {
    const commentId = commentRoute[1];
    if (!UUID_PATTERN.test(commentId)) throw apiError(400, 'Comentário inválido.');
    const result = await pool.query('DELETE FROM post_comments WHERE id = $1 AND author_id = $2 RETURNING id', [commentId, user.id]);
    if (!result.rowCount) throw apiError(404, 'Comentário não encontrado ou não pertence à sua conta.');
    return sendJson(res, 200, { ok: true });
  }

  if (method === 'GET' && path === '/api/friends') {
    const result = await pool.query(
      `SELECT u.id, u.miracode, u.name, u.handle, u.about, u.miraculous_id, u.avatar_url, u.created_at
       FROM friend_requests f JOIN users u ON u.id = CASE WHEN f.sender_id = $1 THEN f.receiver_id ELSE f.sender_id END
       WHERE (f.sender_id = $1 OR f.receiver_id = $1) AND f.status = 'accepted'
         AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE
           (b.blocker_id = $1 AND b.blocked_id = u.id) OR (b.blocker_id = u.id AND b.blocked_id = $1))
       ORDER BY u.name ASC`, [user.id],
    );
    return sendJson(res, 200, { friends: result.rows.map(publicUser) });
  }

  if (method === 'GET' && path === '/api/friends/requests') {
    const result = await pool.query(
      `SELECT f.id, f.created_at, u.id AS user_id, u.miracode, u.name, u.handle,
        u.about, u.miraculous_id, u.avatar_url, u.created_at AS user_created_at
       FROM friend_requests f JOIN users u ON u.id = f.sender_id
       WHERE f.receiver_id = $1 AND f.status = 'pending'
       ORDER BY f.created_at DESC LIMIT 100`, [user.id],
    );
    return sendJson(res, 200, { requests: result.rows.map(row => ({
      id: row.id, createdAt: row.created_at,
      user: publicUser({ id: row.user_id, miracode: row.miracode, name: row.name, handle: row.handle,
        about: row.about, miraculous_id: row.miraculous_id, avatar_url: row.avatar_url, created_at: row.user_created_at }),
    })) });
  }

  if (method === 'POST' && path === '/api/friends/requests') {
    const body = await readJson(req);
    const target = await userByMiracode(body.miracode || body.friendCode);
    if (target.id === user.id) throw apiError(400, 'Você não pode enviar um convite para sua própria conta.');
    if (await userIsBlocked(user.id, target.id)) throw apiError(403, 'Não foi possível enviar o convite.');
    const existing = await pool.query(
      `SELECT id, sender_id, receiver_id, status FROM friend_requests
       WHERE (sender_id = $1 AND receiver_id = $2) OR (sender_id = $2 AND receiver_id = $1)`, [user.id, target.id],
    );
    const relation = existing.rows[0];
    if (relation?.status === 'accepted') return sendJson(res, 200, { ok: true, status: 'friends' });
    if (relation?.status === 'pending' && relation.sender_id === user.id) return sendJson(res, 200, { ok: true, status: 'pending' });
    if (relation?.status === 'pending' && relation.receiver_id === user.id) {
      await pool.query("UPDATE friend_requests SET status = 'accepted', updated_at = NOW() WHERE id = $1", [relation.id]);
      return sendJson(res, 200, { ok: true, status: 'friends' });
    }
    await pool.query(
      `INSERT INTO friend_requests (id, sender_id, receiver_id, status)
       VALUES ($1, $2, $3, 'pending')
       ON CONFLICT (sender_id, receiver_id) DO UPDATE SET status = 'pending', updated_at = NOW()`,
      [crypto.randomUUID(), user.id, target.id],
    );
    return sendJson(res, 201, { ok: true, status: 'pending' });
  }

  const requestRoute = /^\/api\/friends\/requests\/([0-9a-f-]+)\/(accept|reject)$/.exec(path);
  if (requestRoute && method === 'POST') {
    const [, requestId, action] = requestRoute;
    if (!UUID_PATTERN.test(requestId)) throw apiError(400, 'Convite inválido.');
    const status = action === 'accept' ? 'accepted' : 'rejected';
    const result = await pool.query(
      `UPDATE friend_requests SET status = $1, updated_at = NOW()
       WHERE id = $2 AND receiver_id = $3 AND status = 'pending' RETURNING id`, [status, requestId, user.id],
    );
    if (!result.rowCount) throw apiError(404, 'Convite não encontrado ou já respondido.');
    return sendJson(res, 200, { ok: true, status });
  }

  const cancelRequestRoute = /^\/api\/friends\/requests\/([0-9a-f-]+)$/.exec(path);
  if (cancelRequestRoute && method === 'DELETE') {
    const requestId = cancelRequestRoute[1];
    if (!UUID_PATTERN.test(requestId)) throw apiError(400, 'Convite inválido.');
    const result = await pool.query('DELETE FROM friend_requests WHERE id = $1 AND sender_id = $2 AND status = \'pending\' RETURNING id', [requestId, user.id]);
    if (!result.rowCount) throw apiError(404, 'Convite não encontrado.');
    return sendJson(res, 200, { ok: true });
  }

  const removeFriendRoute = /^\/api\/friends\/([^/]+)$/.exec(path);
  if (removeFriendRoute && method === 'DELETE') {
    const target = await userByMiracode(decodeURIComponent(removeFriendRoute[1]));
    await pool.query(
      `DELETE FROM friend_requests WHERE status = 'accepted' AND
       ((sender_id = $1 AND receiver_id = $2) OR (sender_id = $2 AND receiver_id = $1))`, [user.id, target.id],
    );
    return sendJson(res, 200, { ok: true });
  }

  if (method === 'GET' && path === '/api/blocks') {
    const result = await pool.query(
      `SELECT u.id, u.miracode, u.name, u.handle, u.about, u.miraculous_id, u.avatar_url, u.created_at
       FROM user_blocks b JOIN users u ON u.id = b.blocked_id
       WHERE b.blocker_id = $1 ORDER BY b.created_at DESC`, [user.id],
    );
    return sendJson(res, 200, { blocked: result.rows.map(publicUser) });
  }

  if (method === 'POST' && path === '/api/blocks') {
    const body = await readJson(req);
    const target = await userByMiracode(body.miracode || body.friendCode);
    if (target.id === user.id) throw apiError(400, 'Você não pode bloquear sua própria conta.');
    await pool.query('INSERT INTO user_blocks (blocker_id, blocked_id) VALUES ($1, $2) ON CONFLICT DO NOTHING', [user.id, target.id]);
    await pool.query(
      'DELETE FROM friend_requests WHERE (sender_id = $1 AND receiver_id = $2) OR (sender_id = $2 AND receiver_id = $1)', [user.id, target.id],
    );
    return sendJson(res, 200, { ok: true });
  }

  const unblockRoute = /^\/api\/blocks\/([^/]+)$/.exec(path);
  if (unblockRoute && method === 'DELETE') {
    const target = await userByMiracode(decodeURIComponent(unblockRoute[1]));
    await pool.query('DELETE FROM user_blocks WHERE blocker_id = $1 AND blocked_id = $2', [user.id, target.id]);
    return sendJson(res, 200, { ok: true });
  }

  if (method === 'POST' && path === '/api/reports') {
    const body = await readJson(req);
    const reason = String(body.reason || 'other').toLowerCase();
    const allowedReasons = new Set(['spam', 'harassment', 'inappropriate', 'impersonation', 'other']);
    if (!allowedReasons.has(reason)) throw apiError(400, 'Categoria de denúncia inválida.');
    const details = String(body.details || '').trim();
    if (details.length > 500) throw apiError(400, 'A descrição da denúncia pode ter até 500 caracteres.');
    let reportedUserId = null;
    let postId = null;
    if (body.miracode || body.friendCode) {
      const target = await userByMiracode(body.miracode || body.friendCode);
      if (target.id === user.id) throw apiError(400, 'Você não pode denunciar a própria conta.');
      reportedUserId = target.id;
    }
    if (body.postId) {
      postId = String(body.postId);
      if (!UUID_PATTERN.test(postId)) throw apiError(400, 'Publicação inválida.');
      const found = await pool.query('SELECT author_id FROM posts WHERE id = $1', [postId]);
      if (!found.rowCount) throw apiError(404, 'Publicação não encontrada.');
      if (!reportedUserId) reportedUserId = found.rows[0].author_id;
    }
    if (!reportedUserId && !postId) throw apiError(400, 'Informe o Miracode da conta ou o ID da publicação denunciada.');
    await pool.query(
      'INSERT INTO user_reports (id, reporter_id, reported_user_id, post_id, reason, details) VALUES ($1, $2, $3, $4, $5, $6)',
      [crypto.randomUUID(), user.id, reportedUserId, postId, reason, details],
    );
    return sendJson(res, 201, { ok: true, message: 'Denúncia registrada.' });
  }

  return sendJson(res, 404, { error: 'Rota da API não encontrada.' });
}

function send(ws, value) {
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(value));
}

function cleanRoom(code) {
  const room = rooms.get(code);
  if (!room) return;
  clearTimeout(room.expiry);
  for (const socket of [room.host, room.guest]) {
    if (socket) socket.roomCode = null;
  }
  rooms.delete(code);
}

function makeInviteCode() {
  let code;
  do { code = `MF-LINK-${crypto.randomBytes(8).toString('hex').toUpperCase()}`; }
  while (rooms.has(code));
  return code;
}

function leave(ws) {
  const code = ws.roomCode;
  if (!code) return;
  const room = rooms.get(code);
  if (!room) { ws.roomCode = null; return; }
  const other = room.host === ws ? room.guest : room.host;
  send(other, { type: 'peer-left' });
  cleanRoom(code);
}

function handleSignalMessage(ws, message) {
  if (!message || typeof message !== 'object' || Array.isArray(message)) return;
  if (message.type === 'create') {
    if (ws.roomCode) return send(ws, { type: 'error', message: 'Este canal já está associado a um convite.' });
    const code = makeInviteCode();
    const room = { host: ws, guest: null, createdAt: Date.now(), expiry: null };
    room.expiry = setTimeout(() => {
      send(room.host, { type: 'error', message: 'O convite expirou. Gere um novo código.' });
      send(room.guest, { type: 'error', message: 'O convite expirou.' });
      cleanRoom(code);
    }, ROOM_TTL_MS);
    room.expiry.unref?.();
    rooms.set(code, room);
    ws.roomCode = code;
    ws.role = 'host';
    return send(ws, { type: 'created', code, expiresIn: ROOM_TTL_MS });
  }
  if (message.type === 'join') {
    const code = String(message.code || '').toUpperCase();
    const room = rooms.get(code);
    if (!/^MF-LINK-[A-F0-9]{16}$/.test(code) || !room || room.guest || room.host.readyState !== WebSocket.OPEN || Date.now() - room.createdAt > ROOM_TTL_MS) {
      return send(ws, { type: 'error', message: 'Convite inválido, expirado ou já utilizado.' });
    }
    if (ws.roomCode) return send(ws, { type: 'error', message: 'Este aparelho já está em outra negociação.' });
    room.guest = ws;
    ws.roomCode = code;
    ws.role = 'guest';
    send(ws, { type: 'joined' });
    send(room.host, { type: 'peer-joined' });
    return;
  }
  if (message.type === 'signal') {
    const code = ws.roomCode;
    const room = code && rooms.get(code);
    if (!room || !room.guest) return send(ws, { type: 'error', message: 'Não há outro aparelho neste convite.' });
    const signal = message.signal;
    if (!signal || typeof signal !== 'object' || Array.isArray(signal) || !['offer', 'answer', 'candidate'].includes(signal.kind)) return;
    if (signal.kind === 'offer') {
      if (ws !== room.host || signal.description?.type !== 'offer' || typeof signal.description?.sdp !== 'string' || signal.description.sdp.length > 64_000)
        return send(ws, { type: 'error', message: 'Oferta WebRTC inválida.' });
    } else if (signal.kind === 'answer') {
      if (ws !== room.guest || signal.description?.type !== 'answer' || typeof signal.description?.sdp !== 'string' || signal.description.sdp.length > 64_000)
        return send(ws, { type: 'error', message: 'Resposta WebRTC inválida.' });
    } else {
      const candidate = signal.candidate;
      if (!candidate || typeof candidate.candidate !== 'string' || candidate.candidate.length > 4096)
        return send(ws, { type: 'error', message: 'Candidato ICE inválido.' });
    }
    if (JSON.stringify(signal).length > MAX_WS_PAYLOAD - 1024) return send(ws, { type: 'error', message: 'Pacote de negociação muito grande.' });
    const other = room.host === ws ? room.guest : room.host;
    send(other, { type: 'signal', signal });
    return;
  }
  send(ws, { type: 'error', message: 'Comando desconhecido.' });
}

const server = http.createServer(async (req, res) => {
  const url = (() => { try { return new URL(req.url, 'http://localhost'); } catch { return null; } })();
  if (!url) return sendText(res, 400, 'Bad request');

  if (url.pathname.startsWith('/api')) {
    if (!setCors(req, res)) return sendJson(res, 403, { error: 'Origem não autorizada.' });
    if (req.method === 'OPTIONS') {
      res.writeHead(204, { 'cache-control': 'no-store' });
      return res.end();
    }
    try {
      await handleApi(req, res, url);
    } catch (error) {
      if (error.code === '23505') return sendJson(res, 409, { error: 'Esse dado já está cadastrado. Tente outro valor.' });
      if (error.code === '23503') return sendJson(res, 400, { error: 'A referência enviada não existe mais.' });
      const status = Number(error.status) || 500;
      if (status >= 500) console.error('API error:', error.message);
      return sendJson(res, status, { error: error.expose ? error.message : 'Erro interno do servidor.' });
    }
    return;
  }

  if (url.pathname === '/healthz') {
    let database = 'not-configured';
    if (pool) {
      try { await pool.query('SELECT 1'); database = 'connected'; }
      catch { database = 'unavailable'; }
    }
    return sendJson(res, 200, {
      ok: true,
      service: 'mirafriends-social-api-and-p2p-signaling',
      database,
      websocketPath: WS_PATH,
      inviteTtlSeconds: ROOM_TTL_MS / 1000,
      activeInvites: rooms.size,
    });
  }

  if (url.pathname === '/') {
    return sendJson(res, 200, {
      service: 'Mirafriends Server',
      status: 'online',
      health: '/healthz',
      api: '/api',
      websocket: WS_PATH,
    });
  }

  return sendText(res, 404, 'Not found');
});

const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_WS_PAYLOAD, perMessageDeflate: false });
server.on('upgrade', (req, socket, head) => {
  let pathname;
  try { pathname = new URL(req.url, 'http://localhost').pathname; }
  catch { socket.destroy(); return; }
  if (pathname !== WS_PATH) { socket.destroy(); return; }
  const forwarded = TRUST_PROXY ? req.headers['x-forwarded-for']?.split(',')[0]?.trim() : '';
  const ip = forwarded || req.socket.remoteAddress || 'unknown';
  if (!allowRate(wsRate, ip, 30, 60_000)) {
    socket.write('HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, ws => wss.emit('connection', ws, req));
});

wss.on('connection', ws => {
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('message', raw => {
    try { handleSignalMessage(ws, JSON.parse(raw.toString('utf8'))); }
    catch { send(ws, { type: 'error', message: 'Mensagem de sinalização inválida.' }); }
  });
  ws.on('close', () => leave(ws));
  ws.on('error', () => leave(ws));
});

const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false;
    ws.ping();
  }
}, 25_000);
heartbeat.unref?.();

async function start() {
  if (pool) await initializeDatabase();
  else console.warn('DATABASE_URL não definido: P2P ficará ativo, mas contas/publicações responderão 503.');
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`Mirafriends server listening on ${PORT}; HTTP API /api; WebSocket ${WS_PATH}; invite TTL 3 min.`);
  });
}

async function shutdown() {
  clearInterval(heartbeat);
  for (const code of rooms.keys()) cleanRoom(code);
  for (const ws of wss.clients) ws.close(1001, 'Servidor reiniciando');
  server.close(async () => {
    if (pool) await pool.end().catch(() => {});
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10_000).unref();
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

start().catch(error => {
  console.error('Falha ao iniciar o Mirafriends Server:', error.message);
  process.exit(1);
});
