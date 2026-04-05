// CESR Portfolio Tracker — Cloudflare Worker API
// Bindings required: DB (D1 database: cesr-portfolio)

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,Authorization',
  'Access-Control-Max-Age': '86400'
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...CORS, 'Content-Type': 'application/json' }
  });
}

function genToken() {
  const a = new Uint8Array(32);
  crypto.getRandomValues(a);
  return Array.from(a, b => b.toString(16).padStart(2, '0')).join('');
}

async function auth(request, env) {
  const h = request.headers.get('Authorization');
  if (!h || !h.startsWith('Bearer ')) return null;
  const row = await env.DB.prepare(
    "SELECT username FROM sessions WHERE token=? AND expires_at>datetime('now')"
  ).bind(h.slice(7)).first();
  return row ? row.username : null;
}

async function getUserRow(env, username) {
  return env.DB.prepare("SELECT * FROM users WHERE username=?").bind(username).first();
}

async function getSettings(env) {
  const rows = await env.DB.prepare("SELECT key, value FROM settings").all();
  const s = {};
  for (const r of rows.results) {
    try { s[r.key] = JSON.parse(r.value); } catch { s[r.key] = r.value; }
  }
  return s;
}

async function getUserSections(env, username) {
  const rows = await env.DB.prepare(
    "SELECT section_data FROM sections WHERE username=? ORDER BY id"
  ).bind(username).all();
  if (!rows.results || rows.results.length === 0) return null;
  return rows.results.map(r => JSON.parse(r.section_data));
}

async function saveUserSections(env, username, sections) {
  await env.DB.prepare("DELETE FROM sections WHERE username=?").bind(username).run();
  if (sections && sections.length) {
    for (const sec of sections) {
      await env.DB.prepare(
        "INSERT INTO sections (username, section_key, section_data) VALUES (?,?,?)"
      ).bind(username, sec.id || sec.name || 'unknown', JSON.stringify(sec)).run();
    }
  }
}

function profileFromRow(r) {
  return {
    fullName: r.full_name,
    gmcNumber: r.gmc_number || '',
    subspecialty: r.subspecialty || '',
    targetDate: r.target_date || '',
    adminLevel: r.admin_level,
    permissionOverrides: JSON.parse(r.permission_overrides || '{}'),
    suspended: !!r.suspended,
    createdAt: r.created_at || '',
    lastLogin: r.last_login || ''
  };
}

function isMaster(row) {
  return row && row.username === 'Agerwash';
}

function hasAdminPerm(row, perm, settings) {
  if (isMaster(row)) return true;
  const roles = settings.roles || {};
  const level = row.admin_level || 0;
  const rolePerms = roles[level]?.permissions || {};
  const overrides = JSON.parse(row.permission_overrides || '{}');
  const merged = { ...rolePerms, ...overrides };
  return merged[perm] === true;
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS });
    }

    const url = new URL(request.url);
    const p = url.pathname;
    const m = request.method;

    try {
      // ============ AUTH ROUTES ============

      // POST /api/login
      if (p === '/api/login' && m === 'POST') {
        const { username, password } = await request.json();
        if (!username || !password) return json({ error: 'Missing credentials' }, 400);

        const user = await getUserRow(env, username);
        if (!user || user.password !== password) return json({ error: 'Invalid username or password' }, 401);
        if (user.suspended) return json({ error: 'Account suspended. Contact your administrator.' }, 403);

        const token = genToken();
        await env.DB.prepare(
          "INSERT INTO sessions (token,username,expires_at) VALUES(?,?,datetime('now','+7 days'))"
        ).bind(token, username).run();
        await env.DB.prepare("UPDATE users SET last_login=datetime('now') WHERE username=?").bind(username).run();

        // Build response
        const settings = await getSettings(env);
        const sections = await getUserSections(env, username);
        const profile = profileFromRow(user);

        // For admins with user management, include user list
        let allUsers = null;
        if (isMaster(user) || hasAdminPerm(user, 'canAccessAdmin', settings)) {
          const uRows = await env.DB.prepare("SELECT * FROM users").all();
          allUsers = {};
          for (const u of uRows.results) {
            allUsers[u.username] = { profile: profileFromRow(u), password: u.password };
          }
        }

        return json({
          token,
          username,
          profile,
          sections,
          settings,
          allUsers,
          masterAdmin: { username: 'Agerwash' }
        });
      }

      // POST /api/register
      if (p === '/api/register' && m === 'POST') {
        const { username, password, fullName, gmcNumber, subspecialty, targetDate } = await request.json();
        if (!username || !password || !fullName) return json({ error: 'Missing required fields' }, 400);
        if (['agerwash','masteradmin','superadmin'].includes(username.toLowerCase())) {
          return json({ error: 'Reserved username' }, 409);
        }
        const existing = await getUserRow(env, username);
        if (existing) return json({ error: 'Username already taken' }, 409);

        await env.DB.prepare(
          "INSERT INTO users (username,password,full_name,gmc_number,subspecialty,target_date,admin_level) VALUES(?,?,?,?,?,?,0)"
        ).bind(username, password, fullName, gmcNumber || '', subspecialty || 'Emergency General Surgery and Colorectal', targetDate || '').run();

        const token = genToken();
        await env.DB.prepare(
          "INSERT INTO sessions (token,username,expires_at) VALUES(?,?,datetime('now','+7 days'))"
        ).bind(token, username).run();

        const settings = await getSettings(env);
        return json({ token, username, profile: { fullName, gmcNumber: gmcNumber||'', subspecialty: subspecialty||'Emergency General Surgery and Colorectal', targetDate: targetDate||'', adminLevel: 0, permissionOverrides: {}, suspended: false, createdAt: new Date().toISOString(), lastLogin: '' }, sections: null, settings, allUsers: null, masterAdmin: { username: 'Agerwash' } });
      }

      // ============ AUTHENTICATED ROUTES ============
      const currentUser = await auth(request, env);
      if (!currentUser) return json({ error: 'Unauthorized — please log in again' }, 401);
      const currentRow = await getUserRow(env, currentUser);
      if (!currentRow) return json({ error: 'User not found' }, 404);
      const settings = await getSettings(env);

      // POST /api/logout
      if (p === '/api/logout' && m === 'POST') {
        const h = request.headers.get('Authorization');
        if (h) await env.DB.prepare("DELETE FROM sessions WHERE token=?").bind(h.slice(7)).run();
        return json({ ok: true });
      }

      // GET /api/me
      if (p === '/api/me' && m === 'GET') {
        return json({ profile: profileFromRow(currentRow), username: currentUser });
      }

      // PUT /api/me — update own profile
      if (p === '/api/me' && m === 'PUT') {
        const data = await request.json();
        const fields = [];
        const vals = [];
        if (data.fullName !== undefined) { fields.push('full_name=?'); vals.push(data.fullName); }
        if (data.gmcNumber !== undefined) { fields.push('gmc_number=?'); vals.push(data.gmcNumber); }
        if (data.subspecialty !== undefined) { fields.push('subspecialty=?'); vals.push(data.subspecialty); }
        if (data.targetDate !== undefined) { fields.push('target_date=?'); vals.push(data.targetDate); }
        if (data.password !== undefined) { fields.push('password=?'); vals.push(data.password); }
        if (fields.length) {
          vals.push(currentUser);
          await env.DB.prepare(`UPDATE users SET ${fields.join(',')} WHERE username=?`).bind(...vals).run();
        }
        return json({ ok: true });
      }

      // GET /api/sections — get own sections
      if (p === '/api/sections' && m === 'GET') {
        const sections = await getUserSections(env, currentUser);
        return json({ sections });
      }

      // POST /api/sections — save own sections
      if (p === '/api/sections' && m === 'POST') {
        const { sections } = await request.json();
        await saveUserSections(env, currentUser, sections);
        return json({ ok: true });
      }

      // GET /api/sections/:username — get another user's sections (admin)
      if (p.startsWith('/api/sections/') && m === 'GET') {
        const target = p.split('/')[3];
        if (target !== currentUser && !isMaster(currentRow) && !hasAdminPerm(currentRow, 'canAccessAdmin', settings)) {
          return json({ error: 'Permission denied' }, 403);
        }
        const sections = await getUserSections(env, target);
        return json({ sections });
      }

      // POST /api/sections/:username — save another user's sections (admin/impersonation)
      if (p.startsWith('/api/sections/') && m === 'POST') {
        const target = p.split('/')[3];
        if (target !== currentUser && !isMaster(currentRow) && !hasAdminPerm(currentRow, 'canManageUsers', settings)) {
          return json({ error: 'Permission denied' }, 403);
        }
        const { sections } = await request.json();
        await saveUserSections(env, target, sections);
        return json({ ok: true });
      }

      // ============ ADMIN: USERS ============

      // GET /api/admin/users
      if (p === '/api/admin/users' && m === 'GET') {
        if (!isMaster(currentRow) && !hasAdminPerm(currentRow, 'canAccessAdmin', settings)) {
          return json({ error: 'Permission denied' }, 403);
        }
        const rows = await env.DB.prepare("SELECT * FROM users").all();
        const users = {};
        for (const u of rows.results) {
          users[u.username] = { profile: profileFromRow(u), password: u.password };
        }
        return json({ users });
      }

      // POST /api/admin/users — create user
      if (p === '/api/admin/users' && m === 'POST') {
        if (!isMaster(currentRow) && !hasAdminPerm(currentRow, 'canManageUsers', settings)) {
          return json({ error: 'Permission denied' }, 403);
        }
        const { username, password, fullName, gmcNumber, subspecialty, targetDate, adminLevel } = await request.json();
        if (!username || !password || !fullName) return json({ error: 'Missing fields' }, 400);
        const existing = await getUserRow(env, username);
        if (existing) return json({ error: 'Username taken' }, 409);
        await env.DB.prepare(
          "INSERT INTO users (username,password,full_name,gmc_number,subspecialty,target_date,admin_level) VALUES(?,?,?,?,?,?,?)"
        ).bind(username, password, fullName, gmcNumber||'', subspecialty||'Emergency General Surgery and Colorectal', targetDate||'', adminLevel||0).run();
        return json({ ok: true });
      }

      // PUT /api/admin/users/:username — update user
      if (p.match(/^\/api\/admin\/users\/[^/]+$/) && m === 'PUT') {
        const target = decodeURIComponent(p.split('/')[4]);
        if (!isMaster(currentRow) && !hasAdminPerm(currentRow, 'canManageUsers', settings)) {
          return json({ error: 'Permission denied' }, 403);
        }
        // Prevent modifying Agerwash's role unless you ARE Agerwash
        if (target === 'Agerwash' && currentUser !== 'Agerwash') {
          return json({ error: 'Cannot modify Master Admin' }, 403);
        }
        const data = await request.json();
        const fields = [];
        const vals = [];
        if (data.adminLevel !== undefined) { fields.push('admin_level=?'); vals.push(data.adminLevel); }
        if (data.suspended !== undefined) { fields.push('suspended=?'); vals.push(data.suspended ? 1 : 0); }
        if (data.permissionOverrides !== undefined) { fields.push('permission_overrides=?'); vals.push(JSON.stringify(data.permissionOverrides)); }
        if (data.password !== undefined) { fields.push('password=?'); vals.push(data.password); }
        if (data.fullName !== undefined) { fields.push('full_name=?'); vals.push(data.fullName); }
        if (fields.length) {
          vals.push(target);
          await env.DB.prepare(`UPDATE users SET ${fields.join(',')} WHERE username=?`).bind(...vals).run();
        }
        return json({ ok: true });
      }

      // DELETE /api/admin/users/:username
      if (p.match(/^\/api\/admin\/users\/[^/]+$/) && m === 'DELETE') {
        const target = decodeURIComponent(p.split('/')[4]);
        if (!isMaster(currentRow) && !hasAdminPerm(currentRow, 'canManageUsers', settings)) {
          return json({ error: 'Permission denied' }, 403);
        }
        if (target === 'Agerwash') return json({ error: 'Cannot delete Master Admin' }, 403);
        await env.DB.prepare("DELETE FROM sections WHERE username=?").bind(target).run();
        await env.DB.prepare("DELETE FROM sessions WHERE username=?").bind(target).run();
        await env.DB.prepare("DELETE FROM users WHERE username=?").bind(target).run();
        return json({ ok: true });
      }

      // ============ ADMIN: SETTINGS ============

      // GET /api/admin/settings
      if (p === '/api/admin/settings' && m === 'GET') {
        return json({ settings });
      }

      // PUT /api/admin/settings — update settings
      if (p === '/api/admin/settings' && m === 'PUT') {
        if (!isMaster(currentRow) && !hasAdminPerm(currentRow, 'canManageSettings', settings)) {
          return json({ error: 'Permission denied' }, 403);
        }
        const data = await request.json();
        // data is { key: value } pairs to update
        for (const [key, value] of Object.entries(data)) {
          const valStr = JSON.stringify(value);
          await env.DB.prepare(
            "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=?"
          ).bind(key, valStr, valStr).run();
        }
        return json({ ok: true });
      }

      // PUT /api/admin/roles — update roles specifically
      if (p === '/api/admin/roles' && m === 'PUT') {
        if (!isMaster(currentRow) && !hasAdminPerm(currentRow, 'canManageRoles', settings)) {
          return json({ error: 'Permission denied' }, 403);
        }
        const { roles } = await request.json();
        const valStr = JSON.stringify(roles);
        await env.DB.prepare(
          "INSERT INTO settings (key, value) VALUES ('roles', ?) ON CONFLICT(key) DO UPDATE SET value=?"
        ).bind(valStr, valStr).run();
        return json({ ok: true });
      }

      // PUT /api/admin/broadcast
      if (p === '/api/admin/broadcast' && m === 'PUT') {
        if (!isMaster(currentRow) && !hasAdminPerm(currentRow, 'canManageSettings', settings)) {
          return json({ error: 'Permission denied' }, 403);
        }
        const { message } = await request.json();
        const valStr = JSON.stringify(message || '');
        await env.DB.prepare(
          "INSERT INTO settings (key, value) VALUES ('broadcast', ?) ON CONFLICT(key) DO UPDATE SET value=?"
        ).bind(valStr, valStr).run();
        return json({ ok: true });
      }

      // ============ REFRESH (re-fetch full state) ============
      // GET /api/refresh — same as login response but without re-authenticating
      if (p === '/api/refresh' && m === 'GET') {
        const sections = await getUserSections(env, currentUser);
        const profile = profileFromRow(currentRow);
        let allUsers = null;
        if (isMaster(currentRow) || hasAdminPerm(currentRow, 'canAccessAdmin', settings)) {
          const uRows = await env.DB.prepare("SELECT * FROM users").all();
          allUsers = {};
          for (const u of uRows.results) {
            allUsers[u.username] = { profile: profileFromRow(u), password: u.password };
          }
        }
        return json({ username: currentUser, profile, sections, settings, allUsers, masterAdmin: { username: 'Agerwash' } });
      }

      return json({ error: 'Not found' }, 404);
    } catch (err) {
      return json({ error: err.message || 'Internal error' }, 500);
    }
  }
};
