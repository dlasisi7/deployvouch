import test from 'node:test';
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
  const post = (path, data, from = origin) => worker.fetch(new Request(origin + '/api/' + path, {
    method: 'POST', headers: { origin: from, 'content-type': 'application/json' },
    body: JSON.stringify(data),
  }), { DB });
  return { db, post };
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
