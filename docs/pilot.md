# Five-team pilot

Invite volunteers through the homepage checkbox. Confirm participation directly and assign P1 through P5. Keep contact data in the existing access-controlled signup store. Do not put contact information or raw receipts into this repository. Collect only the timings, outcome counts and feedback teams agree to share.

Each team chooses one service. Start a timer at first launch and stop when the team has seen the stale release fail and the corrected release pass. Record time to the first independent target check separately. Observe the next three deployments, counting skipped checks as skipped. Ask whether the report changed a decision, which step was confusing and whether anyone added another service without prompting.

| Team | Demo seconds | First check minutes | Deployment 1 | Deployment 2 | Deployment 3 | Second service | False passes |
|---|---|---|---|---|---|---|---|
| P1 | | | | | | | |
| P2 | | | | | | | |
| P3 | | | | | | | |
| P4 | | | | | | | |
| P5 | | | | | | | |

Targets are under two minutes for the demo, under 15 minutes for the first project, no known false passes, three teams using it on all three deployments and two independently adding another service. Review failures against independent release evidence. An unused team slot is unknown.

The site records three fixed counters once per browser tab when storage and beacon delivery work. They omit user input, referral and location fields and respect browser privacy signals. Exclude event rows from page arrivals. Count downloads and successful copies as export intent. These events cannot measure installs, distinct people or repeat CLI use.

```sql
SELECT day, path, SUM(count) AS events
FROM visits
WHERE path LIKE '/events/%'
GROUP BY day, path ORDER BY day, path;

SELECT COUNT(*) AS pilot_requests FROM waitlist WHERE story LIKE '[pilot] %';
```

The signup store preserves the first submission for each address. Reconfirm interest before contact. Use the first five confirmed volunteers. Pilot targets remain unmeasured until actual deployments occur.
