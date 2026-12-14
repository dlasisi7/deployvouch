// Generate a single, offline copy of the developer check from the site build.
// Run with Node from the repository root, passing a new destination path.
import { readFileSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const path = process.argv[2];
if (!path) throw Error('Usage: node site/offline-api.mjs output.html');
const asset = name => readFileSync(new URL('public/' + name, import.meta.url), 'utf8');
const html = asset('index.html');
function part(re) {
  const found = html.match(re);
  if (!found) throw Error('Missing API preview component ' + re.source);
  return found[0];
}
const base = part(/<style>[\s\S]*?<\/style>/);
const theme = part(/<button id="theme"[\s\S]*?<\/button>/);
const brand = part(/<a class="brand"[\s\S]*?<\/a>/).replace('href="/"', 'href="#api-check"');
const tool = part(/<section id="api-check"[\s\S]*?<\/section>/);
const app = asset('app.js');
const copyStart = app.indexOf('async function copyText(');
if (copyStart < 0) throw Error('Missing copy control');
const encoded = gzipSync(readFileSync(new URL('public/deployvouch.wasm', import.meta.url))).toString('base64');
const output = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>DeployVouch · Check an API change</title>
<script>${asset('theme.js')}</script>
${base}
<style>
${asset('simulator.css')}
${asset('api-check.css')}
#api-check{padding:25px 0}nav{color:var(--muted);font-size:13px}
</style>
</head>
<body>
<div class="wrap">
  <header>${brand}<nav>Offline ${theme}</nav></header>
  ${tool}
  <footer>DeployVouch · Offline API checker · Apache 2.0</footer>
</div>
<script>${asset('wasm_exec.js')}</script>
<script>
let ready;
function loadGate() {
  if (!ready) ready = (async () => {
    const go = new Go();
    const bytes = Uint8Array.from(atob('${encoded}'), c => c.charCodeAt(0));
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
    const binary = await new Response(stream).arrayBuffer();
    const { instance } = await WebAssembly.instantiate(binary, go.importObject);
    go.run(instance);
  })().catch(error => { ready = undefined; throw error; });
  return ready;
}
${app.slice(copyStart)}
</script>
<script>${asset('api-check.js')}</script>
</body>
</html>`;
writeFileSync(path, output, { flag: 'wx' });
