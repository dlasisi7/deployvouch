"""Rebuilds plan JSON from the plan text in each collected page."""
import glob, html, json, os

import text2plan

B = os.environ.get('BENCH_DIR', 'bench-data')
os.makedirs(os.path.join(B, 'json'), exist_ok=True)
made = 0
for f in sorted(glob.glob(os.path.join(B, 'raw', '*.json'))):
    page = json.load(open(f))
    for i, text in enumerate(page['texts'][:6]):
        try:
            plan, _ = text2plan.convert(html.unescape(text))
        except Exception:
            continue
        if plan and plan['resource_changes']:
            json.dump(plan, open(os.path.join(B, 'json', f"{os.path.basename(f)[:-5]}-{i}.json"), 'w'))
            made += 1
print(made, 'plans')
