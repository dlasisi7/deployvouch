import test from 'node:test';
import { createHmac } from 'node:crypto';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import worker from './worker.js';

const origin = 'https://deployvouch.com';
function setup(t) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(readFileSync(new URL('schema.sql', import.meta.url), 'utf8'));
  const DB = {
    prepare(sql) {
      const statement = db.prepare(sql);
      return { bind(...args) {
        const params = sql.includes('?1')
          ? [Object.fromEntries(args.map((a, i) => [String(i + 1), a]))] : args;
        return { first: () => statement.get(...params), run: () => ({ meta: statement.run(...params) }) };
      } };
    },
  };
  const post = (path, data, from = origin, headers = {}) => worker.fetch(new Request(origin + '/api/' + path, {
    method: 'POST', headers: { origin: from, 'content-type': 'application/json', ...headers },
    body: JSON.stringify(data),
  }), { DB });
  const sendUsage = (payload, headers = {}) => {
    const body = JSON.stringify(payload);
    return worker.fetch(new Request(origin + '/api/cli-usage', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)), ...headers },
      body,
    }), { DB });
  };
  return { db, post, sendUsage };
}

test('waitlist validates the input and keeps the first response', async t => {
  const { db, post } = setup(t);
  const data = { email: ' Learner@Example.test ', role: 'sre', story: 'original' };
  assert.equal((await post('waitlist', data, 'https://other.example')).status, 403);
  assert.equal((await post('waitlist', { email: 'bad' })).status, 400);
  assert.equal((await post('waitlist', { email: ['learner@example.test'] })).status, 400);
  assert.equal((await post('waitlist', { ...data, website: 'filled' })).status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM waitlist').get().n, 0);
  assert.equal((await post('waitlist', data)).status, 200);
  assert.equal((await post('waitlist', { ...data, story: 'edited' })).status, 200);
  const rows = db.prepare('SELECT * FROM waitlist').all();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].email, 'learner@example.test');
  assert.equal(rows[0].story, 'original');
});

test('waitlist admits thirty submissions per window and recovers after expiry', async t => {
  const { db, post } = setup(t);
  for (let i = 1; i <= 31; i++) {
    const response = await post('waitlist', { email: 'test@example.test' });
    assert.equal(response.status, i > 30 ? 429 : 200);
  }
  db.exec('UPDATE attempts SET window_start = 0');
  assert.equal((await post('waitlist', { email: 'test@example.test' })).status, 200);
});

test('visits aggregate repeated arrivals, skip internal navigation and reject unknown routes', async t => {
  const { db, post } = setup(t);
  const data = { path: '/', from: 'News #1', ref: 'example.test' };
  assert.equal((await post('visit', data, 'https://other.example')).status, 403);
  await post('visit', { ...data, ref: 'deployvouch.com' });
  for (let i = 0; i < 2; i++) assert.equal((await post('visit', data)).status, 200);
  const rows = db.prepare('SELECT * FROM visits').all();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].count, 2);
  assert.equal(rows[0].source, 'news-1');
  assert.equal((await post('absent', {})).status, 404);
});

test('activation accepts fixed events and drops referral data', async t => {
  const { db, post } = setup(t);
  assert.equal((await post('activation', {event:'unknown'})).status, 400);
  assert.equal((await post('activation', {event:'demo_checked'}, 'https://other.test')).status, 403);
  for (let i=0;i<2;i++) assert.equal((await post('activation', {event:'demo_checked',from:'private',ref:'private.com'})).status, 200);
  assert.deepEqual({...db.prepare('SELECT path,source,referrer,country,count FROM visits').get()},
    {path:'/events/demo_checked',source:'',referrer:'',country:'',count:2});
  await post('waitlist', {email:'pilot@example.test',pilot:'yes',story:'One service'});
  assert.equal(db.prepare('SELECT story FROM waitlist').get().story, '[pilot] One service');
});

const day = new Date().toISOString().slice(0, 10);
const event = { token: '0'.repeat(32), day, kind: 'verify', outcome: 'verified', channel: 'local' };
const usage = { source: 'project', client: 'a'.repeat(32), events: [event] };

test('the CLI wire example round-trips through the real worker and monthly query', async t => {
  const { db, sendUsage } = setup(t);
  const payload = JSON.parse(readFileSync(new URL('../testdata/usage-report.json', import.meta.url), 'utf8'));
  const token = label => createHmac('sha256', 'test value').update('2026-12/' + label).digest('hex').slice(0, 32);
  payload.client = token(payload.client);
  for (const row of payload.events) { row.day = day; row.token = token(row.token); }
  assert.deepEqual(await (await sendUsage(payload)).json(), { added: 2 });
  assert.deepEqual(await (await sendUsage(payload)).json(), { added: 0 });
  const record = db.prepare(readFileSync(new URL('usage-report.sql', import.meta.url), 'utf8')).get();
  assert.equal(record.mismatches, 1);
  assert.equal(record.source, 'trial');
  assert.equal(record.passed, 1);
  assert.equal(record.local_runs, 1);
  assert.equal(record.ci_runs, 1);
  assert.equal(record.reporting_installations, 1);
});

test('one monthly count per CLI run, separate trials, internal runs and repeat installations', async t => {
  const { db, sendUsage } = setup(t);
  const second = { ...event, token: '1'.repeat(32), outcome: 'silent_failure', channel: 'ci' };
  const report = { ...usage, events: [event, second] };
  const replies = await Promise.all([sendUsage(report), sendUsage(report)]);
  assert.deepEqual((await Promise.all(replies.map(async r => (await r.json()).added))).sort(), [0, 2]);
  assert.equal((await (await sendUsage({ ...report, source: 'trial' })).json()).added, 0);
  for (const [i, source] of ['trial', 'internal'].entries()) {
    const row = { ...event, token: String(i+2).repeat(32), kind: 'run', outcome: 'failed', channel: 'agent' };
    assert.equal((await sendUsage({ ...usage, source, events: [row] })).status, 200);
  }
  const get = () => db.prepare(readFileSync(new URL('usage-report.sql', import.meta.url), 'utf8')).all();
  const rows = get();
  assert.equal(rows.length, 3);
  const project = rows.find(r => r.source === 'project');
  assert.equal(project.reporting_installations, 1);
  assert.equal(project.installations_on_multiple_days, 0);
  assert.equal(project.verification_runs, 2);
  assert.equal(project.passed, 1);
  assert.equal(project.ci_runs, 1);
  assert.equal(project.mismatches, 1);
  assert.equal(rows.find(r => r.source === 'internal').command_failures, 1);
  db.exec("UPDATE cli_usage SET day = CASE WHEN channel='ci' THEN '2025-11-20' ELSE '2025-11-21' END");
  assert.equal(get().find(r => r.source === 'project').installations_on_multiple_days, 1);
  assert.equal(db.prepare('SELECT count(*) AS n FROM visits').get().n, 0);
  assert.deepEqual(db.prepare('SELECT key FROM attempts').all().map(r => r.key), ['cli-usage']);
});

test('intake rejects extra fields, invalid batches, browser writes and privacy opt-outs', async t => {
  const { db, sendUsage } = setup(t);
  for (const invalid of [
    null, {}, { ...usage, email: 'private@example.test' }, { ...usage, source: 'custom' }, { ...usage, client: event.token + 'tail' },
    { ...usage, events: [] }, { ...usage, events: Array(101).fill(event) },
    ...[{ project: 'private' }, { day: '2024-03-01' }, { day: day.slice(0, 7) + '-00' },
      { channel: 'developer' }, { token: 'short' }, { kind: 'demo' }, { outcome: 'failed' }, { outcome: 'replay_passed' }]
      .map(change => ({ ...usage, events: [event, { ...event, ...change }] })),
  ]) assert.equal((await sendUsage(invalid)).status, 400);
  for (const h of [{ origin }, { dnt: '1' }, { 'sec-gpc': '1' }]) assert.equal((await sendUsage(usage, h)).status, 403);
  assert.equal((await sendUsage(usage, { 'content-length': '20001' })).status, 413);
  assert.equal((await sendUsage(usage, { 'content-type': 'text/html' })).status, 415);
  db.prepare('INSERT INTO attempts VALUES (?, ?, ?)').run('cli-usage', 600, Date.now());
  assert.equal((await sendUsage(usage)).status, 429);
  assert.equal(db.prepare('SELECT count(*) AS n FROM cli_usage').get().n, 0);
});

test('arrival and simulator counters skip privacy opt-outs and malformed arrivals', async t => {
  const { db, post } = setup(t);
  for (const [path, body] of [['visit', {path:'/'}], ['activation', {event:'demo_checked'}]]) {
    for (const signal of ['dnt', 'sec-gpc']) {
      assert.equal((await post(path, body, origin, { [signal]: '1' })).status, 200);
    }
    assert.equal((await post(path, body, 'http://deployvouch.com')).status, 403);
  }
  for (const invalid of [null, [], {}, {path:123}]) {
    assert.equal((await post('visit', invalid)).status, 400);
  }
  assert.equal(db.prepare('SELECT count(*) AS n FROM visits').get().n, 0);
  await post('visit', { path: '/' }, origin, { dnt: '0' });
  assert.equal(db.prepare('SELECT sum(count) AS n FROM visits').get().n, 1);
});
