"""Rebuilds an approximate `terraform show -json` plan from the plan text in a CI job log."""
import re, json, sys

ABSENT = object()
ANSI = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
STAMP = re.compile(r'^\d{4}-\d\d-\d\dT[\d:.]+Z \d\d[OE][+ ]?')
MARK = re.compile(r'^(\+/-|-/\+|[+\-~.]|<=)\s+')
KEY = re.compile(r'^("(?:[^"\\]|\\.)*"|[\w.\-/:@*]+)\s+=\s+(.*)$')
BLOCK = re.compile(r'^([\w\-]+)(?:\s+"[^"]*")*\s*\{(\})?\s*(#.*)?$')
HEAD = re.compile(r'^# (\S+?)(?: \(deposed object \w+\))? (will be created|will be destroyed|will be updated in-place|must be replaced|is tainted, so must be replaced|will be replaced|will be read during apply|will no longer be managed by Terraform|has moved to|will be imported|has changed)')

def clean(raw):
    out = []
    for l in raw.replace('\r\n', '\n').split('\n'):
        l = l.split('\r')[-1] if '\r' in l else l
        out.append(ANSI.sub('', STAMP.sub('', ANSI.sub('', l) if l.startswith('\x1b') else l)))
    return [ANSI.sub('', l) for l in out]

def scalar(tok):
    tok = tok.strip()
    if tok in ('(known after apply)',): return None, True
    if tok.startswith('(sensitive'): return '(sensitive)', False
    if tok == 'null': return None, False
    if tok == 'true': return True, False
    if tok == 'false': return False, False
    if tok.startswith('"'):
        try: return json.loads(tok), False
        except Exception: return tok.strip('"'), False
    try:
        n = float(tok)
        return (int(n) if n.is_integer() and 'e' not in tok.lower() and '.' not in tok else n), False
    except Exception: return tok, False

def split_arrow(rest):
    """Splits `a -> b` outside of quotes. Returns (left, right or None)."""
    i, n, q = 0, len(rest), False
    while i < n:
        c = rest[i]
        if q:
            if c == '\\': i += 1
            elif c == '"': q = False
        elif c == '"': q = True
        elif rest.startswith(' -> ', i): return rest[:i], rest[i + 4:]
        elif rest.startswith(' # ', i): return rest[:i], None
        i += 1
    return rest, None

class P:
    def __init__(self, lines): self.l, self.i = lines, 0
    def peek(self): return self.l[self.i].strip() if self.i < len(self.l) else None

    def tail(self, closer_line, b, a, u):
        m = re.search(r'-> (.*?)(?:\s+#.*)?$', closer_line)
        if not m: return b, a, u
        v, unk = scalar(m.group(1).rstrip(','))
        return b, (None if (unk or v is None) else v), (True if unk else u)

    def value(self, rest, mode):
        rest = rest.strip()
        rest = re.sub(r'\s+# (forces replacement|whitespace changes.*|\(.*\))$', '', rest) if not rest.startswith('"') else rest
        if rest.startswith('jsonencode('):
            if rest.rstrip().endswith(')') and len(rest) > 11:
                b, a, u = self.value(rest[11:rest.rindex(')')], mode)
            else:
                line = self.peek(); self.i += 1
                mm = MARK.match(line); m2 = mm.group(1) if mm else mode
                b, a, u = self.value(line[mm.end():] if mm else line, m2 if m2 in '+-~' else mode)
                closer = self.peek() or ''
                if closer.startswith(')'): self.i += 1
                b, a, u = self.tail(closer, b, a, u)
            enc = lambda x: x if x is ABSENT or x is None else json.dumps(x)
            return enc(b), enc(a), bool(u)
        if rest.startswith('<<'):
            tag = rest.lstrip('<-~').strip(); bl, al = [], []
            while self.i < len(self.l):
                raw = self.l[self.i]; self.i += 1; s = raw.strip()
                if s.split(' ')[0].rstrip(',') == tag:
                    b, a = '\n'.join(bl), '\n'.join(al)
                    return self.apply(mode, *self.tail(s, b, a, False))
                mm = MARK.match(s); mk = mm.group(1) if mm else ' '
                txt = s[mm.end():] if mm else s
                if mk != '+': bl.append(txt)
                if mk != '-': al.append(txt)
            return '\n'.join(bl), '\n'.join(al), False
        if rest.startswith('{') or rest.startswith('['):
            op = rest[0]; cl = '}' if op == '{' else ']'
            inline = re.match(r'^(\{\s*\}|\[\s*\])(.*)$', rest)
            if inline:
                b = a = ({} if op == '{' else [])
                return self.apply(mode, *self.tail(inline.group(2), b, a, False))
            b, a, u, closer = self.members(mode, cl, op == '[')
            b, a, u = self.tail(closer, b, a, u)
            return self.apply(mode, b, a, u)
        left, right = split_arrow(rest.rstrip(','))
        b, bu = scalar(left)
        if right is None:
            return self.apply(mode, b, b, bu) if not bu else self.apply(mode, None, None, True)
        a, au = scalar(right)
        return b, a, au

    def apply(self, mode, b, a, u):
        if mode == '+': return ABSENT, a, u
        if mode == '-': return b, ABSENT, False
        return b, a, u

    def members(self, mode, closer, is_list):
        b, a, u = ([], [], []) if is_list else ({}, {}, {})
        while self.i < len(self.l):
            s = self.l[self.i].strip(); self.i += 1
            if not s or s.startswith('#'): continue
            if s[0] == closer and (len(s) == 1 or s[1] in ', -)#'):
                if is_list: u = u if any(x for x in u) else False
                else: u = u or False
                return b, a, u, s
            mm = MARK.match(s); mk = mm.group(1) if mm else None
            body = s[mm.end():] if mm else s
            eff = mk if mk in ('+', '-', '~') else (mode if mode in '+-' else ' ')
            if mk in ('-/+', '+/-'): eff = '~'
            if is_list:
                vb, va, vu = self.value(body, eff)
                if vb is not ABSENT: b.append(vb)
                if va is not ABSENT: a.append(va); u.append(vu)
                continue
            km = KEY.match(body)
            if km:
                k = km.group(1); k = json.loads(k) if k.startswith('"') else k
                vb, va, vu = self.value(km.group(2), eff)
                if vb is not ABSENT: b[k] = vb
                if va is not ABSENT: a[k] = va
                if vu: u[k] = vu
                continue
            bm = BLOCK.match(body)
            if bm:
                k = bm.group(1)
                if bm.group(2): vb, va, vu = {}, {}, False
                else: vb, va, vu, _ = self.members(eff, '}', False)
                if eff != '+': b.setdefault(k, []).append(vb)
                if eff != '-': a.setdefault(k, []).append(va); u.setdefault(k, []).append(vu or {})
                continue
            um = re.match(r'^([\w\-]+)\s+\(known after apply\)', body)
            if um: u[um.group(1)] = True
        return b, a, u, ''

ACTIONS = {'will be created': ['create'], 'will be destroyed': ['delete'], 'will be updated in-place': ['update'],
           'must be replaced': ['delete', 'create'], 'is tainted, so must be replaced': ['delete', 'create'], 'will be replaced': ['delete', 'create'],
           'will no longer be managed by Terraform': ['forget'], 'will be imported': ['no-op']}

def convert(raw):
    lines = clean(raw)
    starts = [i for i, l in enumerate(lines) if 'Terraform will perform the following actions' in l or 'OpenTofu will perform the following actions' in l]
    nochange = any(l.startswith('No changes.') for l in lines)
    ver = next((m.group(1) for l in lines for m in [re.search(r'Terraform v(\d+\.\d+\.\d+)', l)] if m), '1.5.7')
    plan = {'format_version': '1.2', 'terraform_version': ver, 'planned_values': {'root_module': {}}, 'resource_changes': []}
    if not starts: return (plan if nochange else None), {'summary': None, 'parsed': 0}
    start = starts[-1]
    end = next((i for i in range(start, len(lines)) if lines[i].startswith('Plan:')), len(lines))
    p = P(lines[start:end]); counts = {}
    while p.i < len(p.l):
        s = p.l[p.i].strip(); p.i += 1
        h = HEAD.match(s)
        if not h: continue
        addr, what = h.group(1), h.group(2)
        # skip the notes under the header, find the resource line
        while p.i < len(p.l) and not re.search(r'(resource|data) "', p.l[p.i]):
            if HEAD.match(p.l[p.i].strip()): break
            p.i += 1
        if p.i >= len(p.l) or HEAD.match(p.l[p.i].strip()): continue
        rl = p.l[p.i].strip(); p.i += 1
        mm = MARK.match(rl); mk = mm.group(1) if mm else ''
        rm = re.search(r'(resource|data) "([^"]+)" "([^"]+)"', rl)
        if not rm or rm.group(1) == 'data' or what in ('will be read during apply', 'has changed'):
            # still consume the body
            if rl.endswith('{'): p.members(' ', '}', False)
            continue
        actions = ACTIONS.get(what)
        if what == 'has moved to': actions = ['update'] if mk == '~' else ['no-op']
        if mk == '+/-': actions = ['create', 'delete']
        mode = '+' if actions == ['create'] else '-' if actions == ['delete'] else ' '
        b, a, u, _ = p.members(mode, '}', False) if rl.endswith('{') else ({}, {}, {}, '')
        if actions == ['no-op']: continue
        counts['/'.join(actions)] = counts.get('/'.join(actions), 0) + 1
        ch = {'actions': actions, 'before': None if actions == ['create'] else b, 'after': None if actions in (['delete'], ['forget']) else a,
              'after_unknown': u or {}, 'before_sensitive': {}, 'after_sensitive': {}}
        plan['resource_changes'].append({'address': addr, 'mode': 'managed', 'type': rm.group(2), 'name': rm.group(3),
                                         'provider_name': 'registry.terraform.io/hashicorp/' + rm.group(2).split('_')[0], 'change': ch})
    summ = next((l for l in lines[end:end + 1]), None)
    return plan, {'summary': summ, 'parsed': counts}

if __name__ == '__main__':
    plan, info = convert(open(sys.argv[1], encoding='utf8', errors='replace').read())
    json.dump(plan, open(sys.argv[2], 'w'))
    print(info, len(plan['resource_changes']) if plan else None)
