import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const ROLES = Object.freeze({
  PLAYER: 0,
  VIP: 1,
  MODERATOR: 2,
  ADMIN: 3,
  OWNER: 4,
});
export const ROLE_NAMES = ['PLAYER', 'VIP', 'MODERATOR', 'ADMIN', 'OWNER'];

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, keyHex] = stored.split(':');
  const derived = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function b64u(buf) {
  return Buffer.from(buf).toString('base64url');
}

function signToken(payload, secret) {
  const header = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64u(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyToken(token, secret) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto.createHmac('sha256', secret).update(`${header}.${body}`).digest();
  let actual;
  try {
    actual = Buffer.from(sig, 'base64url');
  } catch {
    return null;
  }
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload.sub || typeof payload.exp !== 'number') return null;
    if (Date.now() >= payload.exp) return { expired: true };
    return payload;
  } catch {
    return null;
  }
}

export function createAdminServer(options = {}) {
  const dataDir = options.dataDir || path.resolve(process.cwd(), 'data');
  const dbPath = path.join(dataDir, 'db.json');
  const tokenSecret = options.tokenSecret || process.env.PAW_TOKEN_SECRET || crypto.randomBytes(32).toString('hex');
  const sessionTtlMs = options.sessionTtlMs ?? 3600 * 1000;
  const metaAppId = options.metaAppId || process.env.META_APP_ID || '';
  const metaAppSecret = options.metaAppSecret || process.env.META_APP_SECRET || '';
  const rateLimitMax = options.rateLimitMax ?? 120;
  const rateLimitWindowMs = options.rateLimitWindowMs ?? 60 * 1000;

  fs.mkdirSync(dataDir, { recursive: true });

  const defaultDb = () => ({
    players: {},
    bans: {},
    reports: [],
    moderationLogs: [],
    securityLogs: [],
    revokedTokens: {},
    servers: [
      { id: 'us-east-1', name: 'NA East Stump #1', region: 'us-east', players: 12, maxPlayers: 24, status: 'ONLINE' },
      { id: 'eu-west-1', name: 'EU West Arena #1', region: 'eu-west', players: 7, maxPlayers: 24, status: 'ONLINE' },
    ],
    settings: {
      maxPlayersPerRoom: 24,
      goreAllowed: true,
      maintenanceMode: false,
      voiceChatEnabled: true,
    },
  });

  let db = fs.existsSync(dbPath) ? JSON.parse(fs.readFileSync(dbPath, 'utf8')) : defaultDb();

  function saveDb() {
    const tmp = `${dbPath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
    fs.renameSync(tmp, dbPath);
  }

  // Bootstrap protected OWNER account from server config / env (never shipped in client)
  const ownerId = options.ownerAccountId || process.env.OWNER_ACCOUNT_ID || 'ps_owner_0001';
  const ownerUsername = options.ownerUsername || process.env.OWNER_USERNAME || 'StudioOwner';
  const ownerPassword = options.ownerPassword || process.env.OWNER_PASSWORD || crypto.randomBytes(24).toString('hex');
  if (!db.players[ownerId]) {
    db.players[ownerId] = {
      accountId: ownerId,
      username: ownerUsername,
      role: 'OWNER',
      passwordHash: hashPassword(ownerPassword),
      metaUserId: null,
      createdAt: new Date().toISOString(),
      history: [],
    };
    saveDb();
  }

  function addSecurityLog(event, actorId, ip, detail, severity = 'INFO') {
    db.securityLogs.unshift({
      id: `sec_${crypto.randomUUID().slice(0, 8)}`,
      ts: new Date().toISOString(),
      severity,
      event,
      actorId: actorId || 'anonymous',
      ip: ip || 'unknown',
      detail: String(detail || ''),
    });
    if (db.securityLogs.length > 500) db.securityLogs.length = 500;
    saveDb();
  }

  function addModLog(action, actorId, targetId, reason) {
    db.moderationLogs.unshift({
      id: `mod_${crypto.randomUUID().slice(0, 8)}`,
      ts: new Date().toISOString(),
      action,
      actorId,
      targetId,
      reason: String(reason || ''),
    });
    if (db.moderationLogs.length > 500) db.moderationLogs.length = 500;
    if (targetId && db.players[targetId]) {
      db.players[targetId].history.unshift({ ts: new Date().toISOString(), action, actorId, reason: String(reason || '') });
    }
    saveDb();
  }

  const rateBuckets = new Map();
  function checkRateLimit(key) {
    const now = Date.now();
    let b = rateBuckets.get(key);
    if (!b || now - b.start >= rateLimitWindowMs) {
      b = { start: now, count: 0 };
      rateBuckets.set(key, b);
    }
    b.count++;
    return b.count <= rateLimitMax;
  }

  function sanitizeStr(v, max = 120) {
    if (typeof v !== 'string') return '';
    return v.trim().slice(0, max);
  }

  function sendJson(res, status, data) {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': options.corsOrigin || '*',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    });
    res.end(body);
  }

  async function readBody(req) {
    const chunks = [];
    let total = 0;
    for await (const ch of req) {
      total += ch.length;
      if (total > 64 * 1024) throw new Error('PAYLOAD_TOO_LARGE');
      chunks.push(ch);
    }
    if (!chunks.length) return {};
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  }

  function activeBan(accountId) {
    const b = db.bans[accountId];
    if (!b) return null;
    if (b.expiresAt && Date.now() >= new Date(b.expiresAt).getTime()) {
      delete db.bans[accountId];
      saveDb();
      return null;
    }
    return b;
  }

  function authenticate(req) {
    const auth = req.headers.authorization || '';
    if (!auth.startsWith('Bearer ')) return { error: 'MISSING_TOKEN' };
    const token = auth.slice(7).trim();
    const decoded = verifyToken(token, tokenSecret);
    if (!decoded) return { error: 'INVALID_TOKEN' };
    if (decoded.expired) return { error: 'TOKEN_EXPIRED' };
    if (decoded.jti && db.revokedTokens[decoded.jti]) return { error: 'TOKEN_REVOKED' };
    // Always re-read authoritative player & role from server DB (never trust token claims for role!)
    const player = db.players[decoded.sub];
    if (!player) return { error: 'ACCOUNT_NOT_FOUND' };
    if (activeBan(player.accountId)) return { error: 'ACCOUNT_BANNED' };
    return { player, tokenPayload: decoded };
  }

  const server = http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') return sendJson(res, 204, {});
    const ip = req.socket?.remoteAddress || 'unknown';
    const urlObj = new URL(req.url, 'http://localhost');
    const pathname = urlObj.pathname;

    if (!checkRateLimit(`ip:${ip}`)) {
      addSecurityLog('RATE_LIMIT', 'anonymous', ip, `Exceeded limit on ${pathname}`, 'WARN');
      return sendJson(res, 429, { error: 'Rate limit exceeded' });
    }

    let body = {};
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      try {
        body = await readBody(req);
        if (typeof body !== 'object' || body === null || Array.isArray(body)) {
          return sendJson(res, 400, { error: 'Invalid JSON object' });
        }
      } catch (e) {
        return sendJson(res, e.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { error: 'Malformed request body' });
      }
    }

    // ---------- PUBLIC AUTH ENDPOINTS ----------
    if (req.method === 'GET' && pathname === '/api/health') {
      return sendJson(res, 200, { ok: true, maintenanceMode: db.settings.maintenanceMode });
    }

    if (req.method === 'POST' && pathname === '/api/auth/register') {
      const username = sanitizeStr(body.username, 32);
      const password = typeof body.password === 'string' ? body.password : '';
      if (username.length < 3 || password.length < 8) {
        return sendJson(res, 400, { error: 'Username (>=3) and password (>=8) required' });
      }
      if (Object.values(db.players).some(p => p.username.toLowerCase() === username.toLowerCase())) {
        return sendJson(res, 409, { error: 'Username already taken' });
      }
      const accountId = `ps_usr_${crypto.randomUUID().slice(0, 12)}`;
      // Never allow client-supplied role on registration
      db.players[accountId] = {
        accountId,
        username,
        role: 'PLAYER',
        passwordHash: hashPassword(password),
        metaUserId: null,
        createdAt: new Date().toISOString(),
        history: [],
      };
      saveDb();
      addSecurityLog('REGISTER', accountId, ip, `New player ${username}`);
      const jti = crypto.randomUUID();
      const token = signToken({ sub: accountId, jti, iat: Date.now(), exp: Date.now() + sessionTtlMs }, tokenSecret);
      return sendJson(res, 201, { token, player: { accountId, username, role: 'PLAYER' } });
    }

    if (req.method === 'POST' && pathname === '/api/auth/login') {
      const username = sanitizeStr(body.username, 32);
      const password = typeof body.password === 'string' ? body.password : '';
      const player = Object.values(db.players).find(p => p.username.toLowerCase() === username.toLowerCase());
      if (!player || !verifyPassword(password, player.passwordHash)) {
        addSecurityLog('AUTH_FAILED', username || 'unknown', ip, 'Invalid credentials', 'WARN');
        return sendJson(res, 401, { error: 'Invalid credentials' });
      }
      const ban = activeBan(player.accountId);
      if (ban) return sendJson(res, 403, { error: 'Account banned', ban });
      const jti = crypto.randomUUID();
      const token = signToken({ sub: player.accountId, jti, iat: Date.now(), exp: Date.now() + sessionTtlMs }, tokenSecret);
      addSecurityLog('LOGIN', player.accountId, ip, `Authenticated as ${player.role}`);
      return sendJson(res, 200, {
        token,
        player: { accountId: player.accountId, username: player.username, role: player.role },
      });
    }

    // Native Meta Quest Platform SDK nonce verification (requires META_APP_ID & META_APP_SECRET)
    if (req.method === 'POST' && pathname === '/api/auth/meta') {
      if (!metaAppId || !metaAppSecret) {
        return sendJson(res, 501, { error: 'Meta Platform authentication is not configured on this server' });
      }
      const metaUserId = sanitizeStr(body.metaUserId, 64);
      const nonce = sanitizeStr(body.nonce, 256);
      if (!metaUserId || !nonce) return sendJson(res, 400, { error: 'metaUserId and nonce required' });
      try {
        const verifyUrl = `https://graph.oculus.com/user_nonce_validate?access_token=OC|${encodeURIComponent(metaAppId)}|${encodeURIComponent(metaAppSecret)}&nonce=${encodeURIComponent(nonce)}&user_id=${encodeURIComponent(metaUserId)}`;
        const r = await fetch(verifyUrl, { method: 'POST' });
        const json = await r.json();
        if (!json?.is_valid) {
          addSecurityLog('META_AUTH_FAILED', metaUserId, ip, 'Invalid Meta nonce', 'WARN');
          return sendJson(res, 401, { error: 'Meta identity verification failed' });
        }
        let player = Object.values(db.players).find(p => p.metaUserId === metaUserId);
        if (!player) {
          const accountId = `ps_meta_${metaUserId}`;
          player = db.players[accountId] = {
            accountId,
            username: `Quest_${metaUserId.slice(-6)}`,
            role: 'PLAYER',
            passwordHash: null,
            metaUserId,
            createdAt: new Date().toISOString(),
            history: [],
          };
          saveDb();
        }
        const jti = crypto.randomUUID();
        const token = signToken({ sub: player.accountId, jti, iat: Date.now(), exp: Date.now() + sessionTtlMs }, tokenSecret);
        return sendJson(res, 200, { token, player: { accountId: player.accountId, username: player.username, role: player.role } });
      } catch {
        return sendJson(res, 502, { error: 'Failed to reach Meta verification service' });
      }
    }

    // ---------- AUTHENTICATED ROUTES ----------
    const authRes = authenticate(req);
    if (authRes.error) {
      addSecurityLog('AUTH_REJECTED', 'anonymous', ip, `${authRes.error} on ${pathname}`, 'WARN');
      return sendJson(res, 401, { error: authRes.error });
    }
    const actor = authRes.player;
    const actorRank = ROLES[actor.role] ?? 0;

    // Anti-impersonation: reject any attempt to supply a spoofed actorId
    if (body.actorId && body.actorId !== actor.accountId) {
      addSecurityLog('IMPERSONATION_ATTEMPT', actor.accountId, ip, `Attempted actorId=${body.actorId}`, 'CRITICAL');
      return sendJson(res, 403, { error: 'Identity mismatch rejected' });
    }

    if (req.method === 'GET' && pathname === '/api/me') {
      return sendJson(res, 200, { accountId: actor.accountId, username: actor.username, role: actor.role });
    }

    // Any authenticated player can report another player
    if (req.method === 'POST' && pathname === '/api/reports') {
      const targetId = sanitizeStr(body.targetId, 64);
      const reason = sanitizeStr(body.reason, 240);
      if (!targetId || !db.players[targetId] || reason.length < 3) {
        return sendJson(res, 400, { error: 'Valid targetId and reason (>=3 chars) required' });
      }
      const report = {
        id: `rep_${crypto.randomUUID().slice(0, 8)}`,
        ts: new Date().toISOString(),
        reporterId: actor.accountId,
        targetId,
        reason,
        status: 'OPEN',
        resolvedBy: null,
      };
      db.reports.unshift(report);
      saveDb();
      return sendJson(res, 201, { report });
    }

    // Active moderators list (authenticated)
    if (req.method === 'GET' && pathname === '/api/moderators/active') {
      const mods = Object.values(db.players)
        .filter(p => (ROLES[p.role] ?? 0) >= ROLES.MODERATOR)
        .map(p => ({ accountId: p.accountId, username: p.username, role: p.role }));
      return sendJson(res, 200, { moderators: mods });
    }

    // ---------- MODERATOR+ ROUTES (Rank >= 2) ----------
    if (actorRank < ROLES.MODERATOR) {
      addSecurityLog('PRIVILEGE_ESCALATION_BLOCKED', actor.accountId, ip, `${actor.role} tried ${req.method} ${pathname}`, 'CRITICAL');
      return sendJson(res, 403, { error: 'Moderator permission required' });
    }

    if (req.method === 'GET' && pathname === '/api/players') {
      const list = Object.values(db.players).map(p => ({
        accountId: p.accountId,
        username: p.username,
        role: p.role,
        banned: !!activeBan(p.accountId),
        createdAt: p.createdAt,
      }));
      return sendJson(res, 200, { players: list });
    }

    if (req.method === 'GET' && pathname.startsWith('/api/players/') && pathname.endsWith('/history')) {
      const targetId = pathname.split('/')[3];
      const target = db.players[targetId];
      if (!target) return sendJson(res, 404, { error: 'Player not found' });
      return sendJson(res, 200, { accountId: target.accountId, username: target.username, role: target.role, history: target.history });
    }

    if (req.method === 'POST' && pathname === '/api/moderation/kick') {
      const targetId = sanitizeStr(body.targetId, 64);
      const reason = sanitizeStr(body.reason, 200) || 'Disruptive behavior';
      const target = db.players[targetId];
      if (!target) return sendJson(res, 404, { error: 'Target player not found' });
      if ((ROLES[target.role] ?? 0) >= actorRank) {
        addSecurityLog('HIERARCHY_VIOLATION', actor.accountId, ip, `Tried to kick ${target.role}`, 'CRITICAL');
        return sendJson(res, 403, { error: 'Cannot kick equal or higher rank' });
      }
      addModLog('KICK', actor.accountId, targetId, reason);
      return sendJson(res, 200, { ok: true, action: 'KICK', targetId });
    }

    if (req.method === 'GET' && pathname === '/api/reports') {
      return sendJson(res, 200, { reports: db.reports });
    }

    if (req.method === 'POST' && pathname.startsWith('/api/reports/') && pathname.endsWith('/resolve')) {
      const repId = pathname.split('/')[3];
      const rep = db.reports.find(r => r.id === repId);
      if (!rep) return sendJson(res, 404, { error: 'Report not found' });
      rep.status = body.status === 'DISMISSED' ? 'DISMISSED' : 'RESOLVED';
      rep.resolvedBy = actor.accountId;
      saveDb();
      addModLog('RESOLVE_REPORT', actor.accountId, rep.targetId, `${rep.id} -> ${rep.status}`);
      return sendJson(res, 200, { report: rep });
    }

    if (req.method === 'GET' && pathname === '/api/moderation/logs') {
      return sendJson(res, 200, { logs: db.moderationLogs });
    }

    // ---------- ADMIN+ ROUTES (Rank >= 3) ----------
    if (actorRank < ROLES.ADMIN) {
      addSecurityLog('ADMIN_ACTION_BLOCKED', actor.accountId, ip, `${actor.role} tried ${req.method} ${pathname}`, 'CRITICAL');
      return sendJson(res, 403, { error: 'Administrator permission required' });
    }

    if (req.method === 'GET' && pathname === '/api/bans') {
      const active = Object.values(db.bans).filter(b => !b.expiresAt || Date.now() < new Date(b.expiresAt).getTime());
      return sendJson(res, 200, { bans: active });
    }

    if (req.method === 'POST' && pathname === '/api/moderation/ban') {
      const targetId = sanitizeStr(body.targetId, 64);
      const reason = sanitizeStr(body.reason, 200) || 'Violation of rules';
      const durationHours = body.permanent ? null : Number(body.durationHours);
      const target = db.players[targetId];
      if (!target) return sendJson(res, 404, { error: 'Target player not found' });
      if ((ROLES[target.role] ?? 0) >= actorRank || target.role === 'OWNER') {
        addSecurityLog('HIERARCHY_VIOLATION', actor.accountId, ip, `Tried to ban ${target.role}`, 'CRITICAL');
        return sendJson(res, 403, { error: 'Cannot ban equal, higher rank, or OWNER' });
      }
      if (!body.permanent && (!Number.isFinite(durationHours) || durationHours <= 0 || durationHours > 8760)) {
        return sendJson(res, 400, { error: 'durationHours must be between 0 and 8760 for temporary ban' });
      }
      const expiresAt = body.permanent ? null : new Date(Date.now() + durationHours * 3600 * 1000).toISOString();
      db.bans[targetId] = { targetId, reason, permanent: !!body.permanent, expiresAt, issuedBy: actor.accountId, issuedAt: new Date().toISOString() };
      saveDb();
      addModLog(body.permanent ? 'PERM_BAN' : 'TEMP_BAN', actor.accountId, targetId, reason);
      return sendJson(res, 200, { ok: true, ban: db.bans[targetId] });
    }

    if (req.method === 'POST' && pathname === '/api/moderation/unban') {
      const targetId = sanitizeStr(body.targetId, 64);
      if (!db.bans[targetId]) return sendJson(res, 404, { error: 'Ban not found' });
      delete db.bans[targetId];
      saveDb();
      addModLog('UNBAN', actor.accountId, targetId, sanitizeStr(body.reason, 200) || 'Unbanned');
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'GET' && pathname === '/api/servers') {
      return sendJson(res, 200, { servers: db.servers });
    }

    if (req.method === 'POST' && pathname === '/api/servers/action') {
      const serverId = sanitizeStr(body.serverId, 64);
      const action = sanitizeStr(body.action, 32);
      const srv = db.servers.find(s => s.id === serverId);
      if (!srv || !['RESTART', 'DRAIN', 'ONLINE'].includes(action)) {
        return sendJson(res, 400, { error: 'Valid serverId and action (RESTART|DRAIN|ONLINE) required' });
      }
      srv.status = action === 'DRAIN' ? 'DRAINING' : 'ONLINE';
      saveDb();
      addSecurityLog('SERVER_ACTION', actor.accountId, ip, `${action} on ${serverId}`);
      return sendJson(res, 200, { server: srv });
    }

    if (req.method === 'GET' && pathname === '/api/security/logs') {
      return sendJson(res, 200, { logs: db.securityLogs });
    }

    // Role management:
    // - Nobody can ever set role to OWNER via API.
    // - ADMIN can appoint/remove MODERATOR and VIP (cannot touch ADMIN or OWNER).
    // - Only OWNER can promote/demote ADMINs and manage all roles below OWNER.
    if (req.method === 'POST' && pathname === '/api/roles/set') {
      const targetId = sanitizeStr(body.targetId, 64);
      const newRole = sanitizeStr(body.role, 16).toUpperCase();
      if (!['PLAYER', 'VIP', 'MODERATOR', 'ADMIN'].includes(newRole)) {
        addSecurityLog('INVALID_ROLE_CHANGE', actor.accountId, ip, `Attempted role=${newRole}`, 'CRITICAL');
        return sendJson(res, 403, { error: 'Target role not permitted (OWNER cannot be assigned via API)' });
      }
      const target = db.players[targetId];
      if (!target) return sendJson(res, 404, { error: 'Target player not found' });
      if (target.role === 'OWNER') {
        addSecurityLog('OWNER_PROTECTION', actor.accountId, ip, 'Attempted to modify OWNER account', 'CRITICAL');
        return sendJson(res, 403, { error: 'OWNER account is immutable' });
      }
      if ((newRole === 'ADMIN' || target.role === 'ADMIN') && actor.role !== 'OWNER') {
        addSecurityLog('OWNER_ONLY_BLOCKED', actor.accountId, ip, `${actor.role} attempted ADMIN role change`, 'CRITICAL');
        return sendJson(res, 403, { error: 'Only OWNER can promote or demote ADMINs' });
      }
      const prevRole = target.role;
      target.role = newRole;
      saveDb();
      addSecurityLog('ROLE_CHANGED', actor.accountId, ip, `${targetId}: ${prevRole} -> ${newRole}`, 'INFO');
      return sendJson(res, 200, { ok: true, player: { accountId: target.accountId, username: target.username, role: target.role } });
    }

    // ---------- OWNER-ONLY ROUTES (Rank === 4) ----------
    if (req.method === 'GET' && pathname === '/api/settings') {
      return sendJson(res, 200, { settings: db.settings });
    }

    if (req.method === 'POST' && pathname === '/api/settings') {
      if (actor.role !== 'OWNER') {
        addSecurityLog('OWNER_ONLY_BLOCKED', actor.accountId, ip, `${actor.role} tried to modify game settings`, 'CRITICAL');
        return sendJson(res, 403, { error: 'Only OWNER can modify game settings' });
      }
      if (typeof body.maxPlayersPerRoom === 'number' && body.maxPlayersPerRoom >= 2 && body.maxPlayersPerRoom <= 64) {
        db.settings.maxPlayersPerRoom = Math.floor(body.maxPlayersPerRoom);
      }
      if (typeof body.goreAllowed === 'boolean') db.settings.goreAllowed = body.goreAllowed;
      if (typeof body.maintenanceMode === 'boolean') db.settings.maintenanceMode = body.maintenanceMode;
      if (typeof body.voiceChatEnabled === 'boolean') db.settings.voiceChatEnabled = body.voiceChatEnabled;
      saveDb();
      addSecurityLog('SETTINGS_UPDATED', actor.accountId, ip, JSON.stringify(db.settings));
      return sendJson(res, 200, { settings: db.settings });
    }

    return sendJson(res, 404, { error: 'Endpoint not found' });
  });

  return { server, tokenSecret, ownerId, ownerUsername, ownerPassword };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT || 8787);
  const { server, ownerUsername, ownerPassword } = createAdminServer();
  server.listen(port, () => {
    console.log(`Paw Swing Admin Backend listening on http://localhost:${port}`);
    if (!process.env.OWNER_PASSWORD) {
      console.log(`Bootstrap OWNER (${ownerUsername}) one-time password: ${ownerPassword}`);
    }
  });
}
