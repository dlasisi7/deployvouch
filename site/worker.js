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
  let host = '';
  try { host = new URL(origin).host; } catch {}
  return host === new URL(request.url).host;
}

const PAGES = ['/', '/blog/exit-0-is-not-proof'];
const MAX_VISIT_ROWS_PER_DAY = 1000;

async function visit(request, env, activation = false) {
  if (!request.headers.get('origin') || !sameOrigin(request)) return json({ error: 'bad origin' }, 403);
  const parsed = await request.json().catch(() => null);
  const body = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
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
    if (pathname === '/api/waitlist' && request.method === 'POST') return waitlist(request, env);
    if (pathname === '/api/activation' && request.method === 'POST') return visit(request, env, true);
    if (pathname === '/api/visit' && request.method === 'POST') return visit(request, env);
    if (pathname.startsWith('/api/')) return json({ error: 'not found' }, 404);
    return env.ASSETS.fetch(request);
  },
};
