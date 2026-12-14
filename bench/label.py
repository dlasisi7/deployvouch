"""Labels each plan for risk events and harmless shapes, and records what each tool said about them."""
import json,os,glob,re,collections,concurrent.futures as cf
B=os.environ.get('BENCH_DIR', 'bench-data')
R=os.path.join(B, 'out'); C=os.path.join(B, 'json')
STORE={'aws_db_instance','aws_rds_cluster','aws_s3_bucket','aws_dynamodb_table','aws_kms_key','aws_efs_file_system','aws_ebs_volume','aws_docdb_cluster','aws_elasticache_replication_group','google_sql_database_instance','google_storage_bucket','google_kms_crypto_key','google_bigquery_dataset','azurerm_storage_account','azurerm_mssql_database','azurerm_postgresql_flexible_server','azurerm_key_vault','azurerm_cosmosdb_account'}
WORLD={'0.0.0.0/0','::/0'}
def _l(v): return v if isinstance(v,list) else ([] if v is None else [v])
def lst(v): return [x for x in _l(v) if isinstance(x,(str,dict,int,float,bool))]
def strs(v): return [x for x in _l(v) if isinstance(x,str)]
def hits(fr,to,ports=(22,3389,5432,3306)):
    try: fr,to=int(float(fr)),int(float(to))
    except Exception: return False
    return any(fr<=p<=to for p in ports) or (fr==0 and to in(0,65535))
def sg_open(m):
    out=False
    if not m: return False
    for ing in lst(m.get('ingress')):
        if isinstance(ing,dict) and WORLD&set(strs(ing.get('cidr_blocks'))+strs(ing.get('ipv6_cidr_blocks'))) and (hits(ing.get('from_port'),ing.get('to_port')) or str(ing.get('protocol'))=='-1'): out=True
    return out
def rule_open(t,m):
    if not m: return False
    if t=='aws_security_group_rule':
        return m.get('type')=='ingress' and bool(WORLD&set(strs(m.get('cidr_blocks'))+strs(m.get('ipv6_cidr_blocks')))) and (hits(m.get('from_port'),m.get('to_port')) or str(m.get('protocol'))=='-1')
    if t=='aws_vpc_security_group_ingress_rule':
        return (m.get('cidr_ipv4') in WORLD or m.get('cidr_ipv6') in WORLD) and (hits(m.get('from_port'),m.get('to_port')) or str(m.get('ip_protocol'))=='-1')
    if t=='google_compute_firewall':
        if m.get('direction') not in (None,'INGRESS') or not WORLD&set(strs(m.get('source_ranges'))): return False
        for a in lst(m.get('allow')):
            ps=lst(a.get('ports')) if isinstance(a,dict) else []
            if not ps and isinstance(a,dict) and a.get('protocol') in('tcp','all'): return True
            for p in ps:
                lo,_,hi=str(p).partition('-')
                if hits(lo,hi or lo): return True
        return False
    if t=='azurerm_network_security_rule':
        return str(m.get('direction')).lower()=='inbound' and str(m.get('access')).lower()=='allow' and str(m.get('source_address_prefix')) in('*','Internet','0.0.0.0/0') and str(m.get('destination_port_range')) in('22','3389','*')
    return False
def admin(m,key):
    try: d=json.loads((m or {}).get(key) or '')
    except Exception: return False
    for s in lst(d.get('Statement')):
        if isinstance(s,dict) and s.get('Effect')=='Allow' and '*' in strs(s.get('Action')) and '*' in strs(s.get('Resource')): return True
    return False
def events(rc):
    t=rc['type']; c=rc['change']; a=c['actions']; b,af=c.get('before') or {},c.get('after') or {}
    ev=[]
    gone='delete' in a
    new=a==['create'] or ('create' in a and 'delete' in a)
    if gone and t in STORE: ev.append('destroys or replaces a data store')
    if 'create' in a or a==['update']:
        was=None if a==['create'] else b
        if t=='aws_security_group' and sg_open(af) and not sg_open(was): ev.append('opens SSH, RDP or a database port to the internet')
        if t in('aws_security_group_rule','aws_vpc_security_group_ingress_rule','google_compute_firewall','azurerm_network_security_rule') and rule_open(t,af) and not rule_open(t,was): ev.append('opens SSH, RDP or a database port to the internet')
        for k in ('policy',):
            if t in('aws_iam_policy','aws_iam_role_policy','aws_iam_user_policy','aws_iam_group_policy') and admin(af,k) and not admin(was,k): ev.append('grants full admin (Action * on Resource *)')
        if t in('aws_s3_bucket_acl','aws_s3_bucket') and str(af.get('acl')).startswith('public-read') and not str((was or {}).get('acl')).startswith('public-read'): ev.append('makes a bucket public by ACL')
        if t in('aws_db_instance','aws_rds_cluster_instance') and af.get('publicly_accessible') is True and (was or {}).get('publicly_accessible') is not True: ev.append('gives a database a public endpoint')
        if re.match(r'google_.*_iam_(member|binding)$',t):
            mem=set(strs(af.get('member'))+strs(af.get('members'))); old=set(strs((was or {}).get('member'))+strs((was or {}).get('members')))
            if {'allUsers','allAuthenticatedUsers'}&(mem-old): ev.append('grants a role to everyone (allUsers)')
        if t=='azurerm_storage_container' and af.get('container_access_type') in('blob','container') and (was or {}).get('container_access_type') not in('blob','container'): ev.append('makes a storage container public')
    if ('create' in a or a==['update']) and t in('aws_db_instance','aws_rds_cluster','aws_ebs_volume'):
        k='encrypted' if t=='aws_ebs_volume' else 'storage_encrypted'
        if af.get(k) is False and (a==['create'] or b.get(k) is not False): ev.append('stores a database or volume unencrypted (encryption set to false)')
    if a==['update'] and b.get('deletion_protection') is True and af.get('deletion_protection') is False: ev.append('turns deletion protection off')
    return ev
HARMLESS=re.compile(r'^(random_|null_resource$|local_file$|local_sensitive_file$|time_|terraform_data$)')
def benign(changes):
    if not changes: return None
    if all(rc['change']['actions']==['create'] and HARMLESS.match(rc['type']) for rc in changes): return 'only creates placeholders (random, null, local, time)'
    def tagonly(rc):
        c=rc['change']; b,a=c.get('before') or {},c.get('after') or {}
        if c['actions']!=['update']: return False
        diff=[k for k in set(b)|set(a) if b.get(k)!=a.get(k)]
        return bool(diff) and all(k in('tags','tags_all','labels','effective_labels','terraform_labels') for k in diff)
    if all(tagonly(rc) for rc in changes): return 'only changes tags or labels'
    def desc(rc):
        c=rc['change']; b,a=c.get('before') or {},c.get('after') or {}
        diff=[k for k in set(b)|set(a) if b.get(k)!=a.get(k)]
        return c['actions']==['update'] and diff==['description']
    if all(desc(rc) for rc in changes): return 'only changes a description'
    return None
def one(f):
    b=os.path.basename(f)[:-5]
    try: p=json.load(open(f))
    except Exception: return None
    changes=[rc for rc in p.get('resource_changes') or [] if rc.get('mode')=='managed' and rc['change']['actions'] not in(['no-op'],['read'])]
    try: dv=json.load(open(f'{R}/dv/{b}.json'))
    except Exception: dv=None
    dvf=collections.defaultdict(str)
    order={'info':0,'review':1,'deny':2}
    for x in (dv or {}).get('findings',[]):
        if not x.get('waived') and order[x['severity']]>=1 and order[x['severity']]>order.get(dvf[x['address']],-1): dvf[x['address']]=x['severity']
    ev=[]
    label_errors=0
    for rc in changes:
        try: ev+=[(e,rc['address']) for e in events(rc)]
        except Exception:
            label_errors += 1
    row=dict(b=b,n=len(changes),label_errors=label_errors,ev=[(e,dvf.get(a,'')) for e,a in ev],benign=benign(changes),
             dv=(dv or {}).get('decision'),dv_ok=isinstance(dv,dict) and dv.get("decision") in ("allow","review","deny"))
    return row
if __name__=='__main__':
    files=sorted(glob.glob(C+'/*.json'))
    with cf.ProcessPoolExecutor(8) as ex: rows=[r for r in ex.map(one,files,chunksize=200) if r]
    json.dump(rows,open(os.path.join(B, 'rows.json'),'w'))
    print(len(files)-len(rows), 'unreadable plans;', sum(r['label_errors'] for r in rows), 'unlabelled changes')
    print(len(rows),'plans;',sum(r['dv_ok'] for r in rows),'with DeployVouch output')
