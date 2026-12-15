const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

const ROLES = ['platform', 'devops', 'sre', 'security', 'eng-lead', 'developer', 'other'];
const AGENTS = ['yes', 'planning', 'no'];

// One atomic upsert, so parallel requests can't all read a low count before any write lands.
async function tooMany(env, key, max, windowMs) {
  const now = Date.now();
  const row = await env.DB.prepare(
    'INSERT INTO attempts (key, count, window_start) VALUES (?1, 1, ?2) ' +
    'ON CONFLICT(key) DO UPDATE SET ' +
    'count = CASE WHEN ?2 - window_start >= ?3 THEN 1 ELSE count + 1 END, ' +
    'window_start = CASE WHEN ?2 - window_start >= ?3 THEN ?2 ELSE window_start END ' +
    'RETURNING count'
  ).bind(key, now, windowMs).first();
  return row.count > max;
}

function sameOrigin(request) {
  const origin = request.headers.get('origin');
  if (!origin) return true;
  return origin === new URL(request.url).origin;
}

const PAGES = ['/', '/blog/exit-0-is-not-proof'];
const MAX_VISIT_ROWS_PER_DAY = 1000;

function optedOut(request) {
  return request.headers.get('dnt') === '1' || request.headers.get('sec-gpc') === '1';
}

async function visit(request, env, activation = false) {
  if (!request.headers.get('origin') || !sameOrigin(request)) return json({ error: 'bad origin' }, 403);
  if (optedOut(request)) return json({ ok: true });
  const parsed = await request.json().catch(() => null);
  const body = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  if (!activation && typeof body.path !== 'string') return json({ error: 'missing path' }, 400);
  const day = new Date().toISOString().slice(0, 10);
  if (activation && !['demo_checked', 'demo_recovered', 'checks_exported'].includes(body.event)) return json({ error: 'unknown event' }, 400);
  const path = activation ? '/events/' + body.event : PAGES.includes(body.path) ? body.path : 'other';
  let source = String(body.from || '').toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^[-._]+|[-._]+$/g, '').slice(0, 40);
  let referrer = '';
  try { referrer = new URL('https://' + String(body.ref || '')).hostname.slice(0, 100); } catch {}
  if (activation) source = referrer = '';
  if (referrer === new URL(request.url).hostname) return json({ ok: true });
  let country = activation ? '' : request.cf?.country || '';
  try {
    // Made-up tags can't grow the table without limit: past the cap, new combinations share one row.
    const bump = await env.DB.prepare(
      'UPDATE visits SET count = count + 1 WHERE day = ? AND path = ? AND source = ? AND referrer = ? AND country = ?'
    ).bind(day, path, source, referrer, country).run();
    if (bump.meta.changes) return json({ ok: true });
    const rows = await env.DB.prepare('SELECT COUNT(*) AS n FROM visits WHERE day = ?').bind(day).first();
    if (rows.n >= MAX_VISIT_ROWS_PER_DAY) [source, referrer, country] = ['over-limit', '', ''];
    await env.DB.prepare(
      'INSERT INTO visits (day, path, source, referrer, country, count) VALUES (?, ?, ?, ?, ?, 1) ' +
      'ON CONFLICT(day, path, source, referrer, country) DO UPDATE SET count = count + 1'
    ).bind(day, path, source, referrer, country).run();
  } catch (e) {
    return json({ error: 'not counted' }, 500);
  }
  return json({ ok: true });
}

const validToken = value => typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
const exactKeys = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k));

function validUsage(body, today) {
  if (!exactKeys(body, ['source', 'client', 'events']) || !validToken(body.client) ||
      !['project', 'trial', 'internal'].includes(body.source) ||
      !Array.isArray(body.events) || !body.events.length || body.events.length > 100) return false;
  return body.events.every(row =>
    exactKeys(row, ['day', 'channel', 'kind', 'outcome', 'token']) && validToken(row.token) &&
    typeof row.day === 'string' && /^\d{4}-\d{2}-(0[1-9]|[12]\d|3[01])$/.test(row.day) &&
    row.day.slice(0, 7) === today.slice(0, 7) && row.day <= today &&
    ['ci', 'agent', 'local'].includes(row.channel) && ['run', 'verify'].includes(row.kind) &&
    (['verified', 'silent_failure'].includes(row.outcome) || (row.kind === 'run' && row.outcome === 'failed')));
}

async function usage(request, env) {
  if (request.headers.has('origin') || optedOut(request))
    return json({ error: 'sharing disabled' }, 403);
  if (request.headers.get('content-type') !== 'application/json' || request.headers.has('content-encoding'))
    return json({ error: 'expected JSON' }, 415);
  // The CLI always supplies a fixed-size body. Refuse streaming uploads.
  const length = Number(request.headers.get('content-length'));
  if (!Number.isSafeInteger(length) || length <= 0 || length > 20000) return json({ error: 'invalid size' }, 413);
  const body = await request.json().catch(() => null);
  if (!validUsage(body, new Date().toISOString().slice(0, 10))) return json({ error: 'invalid report' }, 400);
  try {
    // One fixed budget per window. No address, user account or arbitrary key
    // goes into the rate limit table, even when a client invents tokens.
    if (await tooMany(env, 'cli-usage', 600, 3600000)) return json({ error: 'try again later' }, 429);
    // A single SQLite statement is atomic. Even concurrent retries cannot
    // count a receipt twice or change its original source and outcome.
    const inserted = await env.DB.prepare(`
      INSERT INTO cli_usage (client, source, token, day, channel, kind, outcome)
      SELECT ?, ?, json_extract(value, '$.token'), json_extract(value, '$.day'),
             json_extract(value, '$.channel'), json_extract(value, '$.kind'), json_extract(value, '$.outcome')
      FROM json_each(?) WHERE 1
      ON CONFLICT(token) DO NOTHING
    `).bind(body.client, body.source, JSON.stringify(body.events)).run();
    return json({ added: inserted.meta.changes });
  } catch {
    return json({ error: 'report unavailable' }, 503);
  }
}

async function waitlist(request, env) {
  if (!sameOrigin(request)) return json({ error: 'bad origin' }, 403);
  const parsed = await request.json().catch(() => null);
  const body = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return json({ error: 'Enter a valid email.' }, 400);
  if (body.website) return json({ ok: true }); // honeypot field, only bots fill it
  const ip = request.headers.get('cf-connecting-ip') || 'local';
  // Phone carriers put many people behind one address, so the limit allows a busy one.
  if (await tooMany(env, `waitlist:${ip}`, 30, 3600000)) return json({ error: 'Too many sign-ups from here. Try again in an hour.' }, 429);
  const role = ROLES.includes(body.role) ? body.role : 'other';
  const agents = AGENTS.includes(body.uses_agents) ? body.uses_agents : '';
  const feedback = typeof body.story === 'string' ? body.story.slice(0, 2000) : '';
  const story = body.pilot === 'yes' ? ('[pilot] ' + feedback).slice(0, 2000) : feedback;
  // Without email confirmation anyone could resubmit someone else's address, so the first answers stay.
  await env.DB.prepare(
    'INSERT INTO waitlist (email, role, uses_agents, story, country, created_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(email) DO NOTHING'
  ).bind(email, role, agents, story, request.cf?.country || '', Date.now()).run();
  return json({ ok: true });
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname === '/api/cli-usage' && request.method === 'POST') return usage(request, env);
    if (pathname === '/api/waitlist' && request.method === 'POST') return waitlist(request, env);
    if (pathname === '/api/activation' && request.method === 'POST') return visit(request, env, true);
    if (pathname === '/api/visit' && request.method === 'POST') return visit(request, env);
    if (pathname.startsWith('/api/')) return json({ error: 'not found' }, 404);
    return env.ASSETS.fetch(request);
  },
};
