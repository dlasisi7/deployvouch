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

async function waitlist(request, env) {
  const origin = request.headers.get('origin');
  if (origin) {
    let host = '';
    try { host = new URL(origin).host; } catch {}
    if (host !== new URL(request.url).host) return json({ error: 'bad origin' }, 403);
  }
  const parsed = await request.json().catch(() => null);
  const body = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  const email = String(body.email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return json({ error: 'Enter a valid email.' }, 400);
  if (body.website) return json({ ok: true }); // honeypot field, only bots fill it
  const ip = request.headers.get('cf-connecting-ip') || 'local';
  if (await tooMany(env, `waitlist:${ip}`, 5, 3600000)) return json({ error: 'Too many sign-ups from here. Try again later.' }, 429);
  const role = ROLES.includes(body.role) ? body.role : 'other';
  const agents = AGENTS.includes(body.uses_agents) ? body.uses_agents : '';
  const story = String(body.story || '').slice(0, 2000);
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
    if (pathname.startsWith('/api/')) return json({ error: 'not found' }, 404);
    return env.ASSETS.fetch(request);
  },
};
