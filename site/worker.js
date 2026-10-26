const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

const ROLES = ['platform', 'devops', 'sre', 'security', 'eng-lead', 'developer', 'other'];
const AGENTS = ['yes', 'planning', 'no'];

async function tooMany(env, key, max, windowMs) {
  const now = Date.now();
  const row = await env.DB.prepare('SELECT count, window_start FROM attempts WHERE key = ?').bind(key).first();
  if (row && now - row.window_start < windowMs) {
    if (row.count >= max) return true;
    await env.DB.prepare('UPDATE attempts SET count = count + 1 WHERE key = ?').bind(key).run();
  } else {
    await env.DB.prepare('INSERT OR REPLACE INTO attempts (key, count, window_start) VALUES (?, 1, ?)').bind(key, now).run();
  }
  return false;
}

async function waitlist(request, env) {
  const origin = request.headers.get('origin');
  if (origin && new URL(origin).host !== new URL(request.url).host) return json({ error: 'bad origin' }, 403);
  const body = await request.json().catch(() => ({}));
  const email = String(body.email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return json({ error: 'Enter a valid email.' }, 400);
  if (body.website) return json({ ok: true }); // honeypot field, only bots fill it
  const ip = request.headers.get('cf-connecting-ip') || 'local';
  if (await tooMany(env, `waitlist:${ip}`, 5, 3600000)) return json({ error: 'Too many sign-ups from here. Try again later.' }, 429);
  const role = ROLES.includes(body.role) ? body.role : 'other';
  const agents = AGENTS.includes(body.uses_agents) ? body.uses_agents : '';
  const story = String(body.story || '').slice(0, 2000);
  await env.DB.prepare(
    'INSERT INTO waitlist (email, role, uses_agents, story, country, created_at) VALUES (?, ?, ?, ?, ?, ?) ' +
    'ON CONFLICT(email) DO UPDATE SET role = excluded.role, uses_agents = excluded.uses_agents, story = CASE WHEN excluded.story = \'\' THEN waitlist.story ELSE excluded.story END'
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
