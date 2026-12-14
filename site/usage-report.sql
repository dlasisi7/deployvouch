-- Owner-only report. Limit month windows to avoid comparing rotated tokens.
-- A client represents a local key. Machines, user accounts and teams can differ.
WITH activity AS (
  SELECT substr(day,1,7) AS month, source, client,
         COUNT(*) AS runs, COUNT(DISTINCT day) AS days,
         SUM(outcome = 'verified') AS passed,
         SUM(outcome = 'silent_failure') AS mismatches,
         SUM(outcome = 'failed') AS command_failures,
         SUM(channel = 'ci') AS ci, SUM(channel = 'agent') AS agent,
         SUM(channel = 'local') AS local_runs
  FROM cli_usage
  GROUP BY substr(day,1,7), source, client
)
SELECT month, source, COUNT(*) AS reporting_installations,
       SUM(days >= 2) AS installations_on_multiple_days,
       SUM(runs) AS verification_runs, SUM(passed) AS passed,
       SUM(mismatches) AS mismatches, SUM(command_failures) AS command_failures,
       SUM(local_runs) AS local_runs, SUM(ci) AS ci_runs, SUM(agent) AS agent_runs
FROM activity
GROUP BY month, source ORDER BY month DESC, source;
