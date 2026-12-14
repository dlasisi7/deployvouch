CREATE TABLE IF NOT EXISTS waitlist (
  email TEXT PRIMARY KEY,
  role TEXT,
  uses_agents TEXT,
  story TEXT,
  country TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  window_start INTEGER NOT NULL
);

-- Arrival counts by day, page and where the visitor came from. Totals only, no row per person.
CREATE TABLE IF NOT EXISTS visits (
  day TEXT NOT NULL,
  path TEXT NOT NULL,
  source TEXT NOT NULL,
  referrer TEXT NOT NULL,
  country TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (day, path, source, referrer, country)
);

-- Voluntary CLI reports only. Client and run tokens rotate at the UTC month
-- boundary. The token is unique even on a retry with another source label.
CREATE TABLE IF NOT EXISTS cli_usage (
  token TEXT PRIMARY KEY NOT NULL,
  client TEXT NOT NULL,
  day TEXT NOT NULL,
  source TEXT NOT NULL CHECK(source IN ('trial','project','internal')),
  channel TEXT NOT NULL CHECK(channel IN ('ci','agent','local')),
  kind TEXT NOT NULL CHECK(kind IN ('run','verify')),
  outcome TEXT NOT NULL CHECK(outcome IN ('verified','silent_failure','failed'))
);
CREATE INDEX IF NOT EXISTS cli_usage_day ON cli_usage(day,source,client);
