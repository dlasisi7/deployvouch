"""Prints the DeployVouch benchmark tables from rows.json."""
import json, os, collections

rows = json.load(open(os.path.join(os.environ.get('BENCH_DIR', 'bench-data'), 'rows.json')))
incomplete = [r for r in rows if r.get('label_errors')]
if incomplete:
    print('Excluded plans with incomplete labels:', len(incomplete),
          'unlabelled changes:', sum(r['label_errors'] for r in incomplete))
ok = [r for r in rows if r['dv_ok'] and not r.get('label_errors')]
print('plans read:', len(ok), 'of', len(rows))
if not ok:
    raise SystemExit('no completely labelled plans with DeployVouch output; run the gate over the plans first (see docs/benchmark.md)')
E = collections.defaultdict(lambda: [0, 0])
for r in ok:
    for e, d in r['ev']:
        E[e][0] += 1
        E[e][1] += bool(d)
print('RISKY CHANGES: count | flagged')
total = [0, 0]
for e, (n, hit) in sorted(E.items(), key=lambda kv: -kv[1][0]):
    print(f"{n:5} | {hit:5} {round(100 * hit / n):3}% | {e}")
    total = [total[0] + n, total[1] + hit]
if total[0]:
    print(f"{total[0]:5} | {total[1]:5} {round(100 * total[1] / total[0]):3}% | all")
else:
    print("No labelled risks in this sample. Detection rate unavailable.")
B = collections.defaultdict(lambda: [0, 0])
for r in ok:
    if r['benign'] and not r['ev']:
        B[r['benign']][0] += 1
        B[r['benign']][1] += r['dv'] != 'allow'
print('HARMLESS PLANS: count | not allowed')
for e, (n, hit) in B.items():
    print(f"{n:5} | {hit:4} | {e}")
n = len(ok)
print('not passed outright:', round(100 * sum(r['dv'] != 'allow' for r in ok) / n), '%, denied:', round(100 * sum(r['dv'] == 'deny' for r in ok) / n), '%')
