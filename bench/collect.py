"""Collects public pull requests and issues whose text holds Terraform plan output. Needs the gh CLI."""
import subprocess,json,os,time,re,hashlib,sys
W=os.path.join(os.environ.get('BENCH_DIR', 'bench-data'), 'raw')
os.makedirs(W, exist_ok=True)
def gh(path):
    for attempt in range(4):
        r=subprocess.run(['gh','api','-H','Accept: application/vnd.github.text-match+json',path],capture_output=True,text=True)
        if r.returncode==0:
            try: return json.loads(r.stdout)
            except Exception: return None
        if 'rate limit' in (r.stderr+r.stdout).lower() or 'secondary' in (r.stderr+r.stdout).lower(): time.sleep(65); continue
        return None
    return None
terms=['aws_db_instance','aws_s3_bucket','aws_security_group','aws_iam_role','aws_eks_cluster','aws_lambda_function','aws_ecs_service','aws_rds_cluster','aws_cloudfront_distribution','aws_kms_key','aws_dynamodb_table','aws_elasticache','aws_wafv2_web_acl','aws_lb','aws_route53_record','aws_opensearch_domain','aws_sqs_queue',
 'google_compute_instance','google_container_cluster','google_sql_database_instance','google_storage_bucket','google_project_iam_member','google_compute_firewall','google_cloud_run','google_bigquery_dataset','google_kms_crypto_key','google_pubsub','google_service_account',
 'azurerm_storage_account','azurerm_kubernetes_cluster','azurerm_key_vault','azurerm_network_security_rule','azurerm_mssql_server','azurerm_postgresql_flexible_server','azurerm_linux_web_app','azurerm_virtual_machine','azurerm_role_assignment','azurerm_cosmosdb_account',
 'kubernetes_deployment','kubernetes_namespace','helm_release','kubernetes_manifest','kubernetes_cluster_role_binding',
 'must be replaced','will be destroyed','forces replacement','deletion_protection','publicly_accessible','cloudflare_record','datadog_monitor','github_repository','vault_','digitalocean_','oci_','alicloud_']
seen=set(os.listdir(W)); n=0
for t in terms:
    for kind in ('in:comments','in:body'):
        for page in (1,2,3):
            q=f'"Terraform will perform the following actions" "{t}" {kind}'
            d=gh('search/issues?per_page=100&page=%d&q=%s'%(page,subprocess.run(['python3','-c','import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1]))',q],capture_output=True,text=True).stdout.strip()))
            time.sleep(2.2)
            if not d or not d.get('items'): break
            for it in d['items']:
                key=hashlib.sha1(it['html_url'].encode()).hexdigest()[:14]
                if key+'.json' in seen: continue
                seen.add(key+'.json')
                texts=[it.get('body') or '']
                if it.get('comments'):
                    c=gh(it['comments_url'].replace('https://api.github.com/','')+'?per_page=100')
                    time.sleep(0.8)
                    if isinstance(c,list): texts+=[x.get('body') or '' for x in c]
                texts=[x for x in texts if 'will perform the following actions' in x]
                if texts: json.dump({'url':it['html_url'],'term':t,'texts':texts},open(f'{W}/{key}.json','w')); n+=1
            if len(d['items'])<100: break
    print(t,'total saved',n,flush=True)
print('DONE',n)
