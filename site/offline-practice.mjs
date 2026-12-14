// Generate a portable HTML copy of the role walkthroughs. No server or remote assets.
import {readFileSync, writeFileSync} from 'node:fs';
const file = process.argv[2];
if (!file) throw Error('Usage: node site/offline-practice.mjs output.html');
const asset = name => readFileSync(new URL('public/' + name,import.meta.url),'utf8');
const page = asset('index.html');
const extract = pattern => {
  const found = page.match(pattern);
  if (!found) throw Error('Missing page component ' + pattern);
  return found[0];
};
const styles = extract(/<style>[\s\S]*?<\/style>/);
const practice = extract(/<section id="practice"[\s\S]*?<\/section>/);
const theme = extract(/<button id="theme"[\s\S]*?<\/button>/);
const brand = extract(/<a class="brand"[\s\S]*?<\/a>/).replace('href="/"','href="#practice"');
const app = asset('app.js');
const start = app.indexOf('async function copyText(');
if (start < 0) throw Error('Missing copy control');
const data = JSON.stringify(JSON.parse(asset('role-examples.json'))).replaceAll('<','\\u003c');
writeFileSync(file, `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>DeployVouch · Practice by role</title>
<script>${asset('theme.js')}</script>
${styles}
<style>
${asset('practice.css')}
#practice{padding-top:26px}
nav{color:var(--muted);font-size:13px}
</style></head>
<body><div class="wrap">
<header>${brand}<nav>Offline ${theme}</nav></header>
${practice}
<footer>DeployVouch · Practice files only · Apache 2.0</footer>
</div>
<script type="application/json" id="offline-examples">${data}</script>
<script>${app.slice(start)}</script>
<script>${asset('practice.js')}</script>
</body></html>`,{flag:'wx'});
