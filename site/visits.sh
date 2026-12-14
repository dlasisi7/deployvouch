#!/bin/sh
# Where visitors came from: ./visits.sh [days, default 30]
set -e
cd "$(dirname "$0")"
days="${1:-30}"
case "$days" in *[!0-9]*) echo "usage: $0 [days]" >&2; exit 2 ;; esac
npx --yes wrangler@4.152.0 d1 execute shipwitness --remote --command "
SELECT CASE WHEN source != '' THEN 'tag: ' || source WHEN referrer != '' THEN 'site: ' || referrer ELSE '(direct or unknown)' END AS came_from,
       SUM(count) AS visits, MIN(day) AS first_day, MAX(day) AS last_day
FROM visits WHERE day >= date('now', '-$days days') AND path NOT LIKE '/events/%' GROUP BY came_from ORDER BY visits DESC;
SELECT path, SUM(count) AS interactions FROM visits
WHERE day >= date('now', '-$days days') AND path LIKE '/events/%'
GROUP BY path ORDER BY interactions DESC"
