package main

import (
	"html/template"
	"os"
)

func (r result) Services() string { return r.services() }
func (r result) Score() string    { return r.score() }
func (r result) When() string     { return r.Time.UTC().Format("02 Jan 2006 · 15:04:05 UTC") }

func renderDashboard(rows []result) error {
	latest := make([]result, len(rows))
	for i, r := range rows {
		latest[len(rows)-1-i] = r
	}
	return dashboard.Execute(os.Stdout, latest)
}

var dashboard = template.Must(template.New("dashboard").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>Verification history · DeployVouch</title>
<style>
*{box-sizing:border-box}body{background:#0c1720;color:#d9e5ef;font:16px/1.55 system-ui;max-width:1000px;margin:4vw auto;padding:20px}b{color:#69e6c1}h1{letter-spacing:-.04em;font-size:clamp(30px,5vw,52px);margin:.3em 0}input,details{font:inherit;background:#132431;color:inherit;border:1px solid #325063;border-radius:10px;padding:16px;width:100%;margin:6px 0}summary{cursor:pointer}small{display:block;color:#acbfd1}strong{color:#ffbc79}strong[data-state=verified],strong[data-state=allow]{color:#69e6c1}code{overflow-wrap:anywhere}p{color:#b5c9d7}summary span{display:inline-block;margin-right:1em}li{margin:.5em 0}details{overflow-wrap:anywhere}
</style><main><b>DeployVouch / Team reports</b><h1>Verification history</h1>
<p>Local snapshot, newest first. Expand a record for evidence. Signatures refer to the original receipts. This page is an unsigned summary.</p>
<label>Filter by project, service, environment, team or outcome<input type="search" placeholder="Search history"></label>
<p role="status">{{len .}} records</p>
{{range .}}<details data-project="{{.Project}}" data-state="{{.Outcome}}"><summary>
<span>{{.Project}} / {{.Environment}}</span><span>{{.Services}}</span><strong data-state="{{.Outcome}}">{{.Outcome}}</strong>
<small>{{.When}} · {{.Owner}} · {{.Kind}} · {{.Score}} · signature {{.Signature}}</small></summary>
<ol>{{range .Checks}}<li>{{.Service}} / {{.Kind}} · {{if .Passed}}PASS{{else}}FAIL{{end}} · {{.Duration}} ms · attempts {{.Attempts}}
{{if .Advice}}<p>{{.Advice}}</p>{{end}}{{if .Passed}}{{with .Fleet}}<p>{{.Verified}} of {{.Total}} workloads healthy · {{.Changed}} changed · observed {{.ObservedAt}}</p>{{end}}{{end}}</li>{{end}}</ol>
{{if .Commit}}<small>CI revision</small><code>{{.Commit}}</code>{{end}}<small>Receipt SHA-256</small><code>{{.Digest}}</code></details>{{end}}
<script>
const query=document.querySelector('input')
function filter(){
 let visible=0,verified=0,failures=0,projects=new Set()
 for(const row of document.querySelectorAll('details')){
 row.hidden=!row.textContent.toLowerCase().includes(query.value.toLowerCase().trim())
 if(row.hidden)continue
 visible++
 if(row.dataset.project!=='-')projects.add(row.dataset.project)
 if(row.dataset.state==='verified')verified++
 if(['failed','silent_failure'].includes(row.dataset.state))failures++
 }
 document.querySelector('[role=status]').textContent=visible+' records · '+projects.size+' named projects · '+verified+' verified · '+failures+' failed jobs or verifications'
}
query.addEventListener('input',filter);filter()
</script></main></html>`))
