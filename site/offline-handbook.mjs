// Optional export for readers who want the repository handbook as a single HTML file.
// The normal website and Go builds do not depend on this generator or its Markdown parser.
import { readFileSync, writeFileSync } from 'node:fs';
import { posix } from 'node:path';

const destination = process.argv[2];
if (!destination) throw Error('Usage: node site/offline-handbook.mjs output.html');
const { marked, Renderer } = await import(process.env.MARKED_MODULE || 'marked');
const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const escape = value => value.replaceAll('&', '&amp;').replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;').replaceAll('"', '&quot;');
const sections = [
  ['Get started', [
    ['home', 'Handbook', 'docs/README.md'],
    ['roles', 'Find your role', 'docs/roles.md'],
    ['browser', 'Browser walkthrough', 'docs/browser.md'],
    ['cloud', 'Cloud and Kubernetes', 'docs/cloud.md'],
    ['operations', 'Operations and releases', 'docs/operations.md'],
    ['quickstart', 'First API check', 'docs/quickstart.md'],
    ['workflows', 'Developer workflows', 'docs/workflows.md'],
    ['api', 'API compatibility', 'examples/api/README.md'],
  ]],
  ['Reference', [
    ['cli', 'Commands and flags', 'docs/cli.md'],
    ['checks', 'Checks YAML', 'docs/checks.md'],
    ['troubleshooting', 'Troubleshooting', 'docs/troubleshooting.md'],
    ['overview', 'Project README', 'README.md'],
  ]],
  ['Delivery and CI', [
    ['releases', 'Release verification', 'docs/outcomes.md'],
    ['fleet', '18-service rollout', 'examples/rollout/README.md'],
    ['agents', 'Claude Code plugin', 'claude-plugin/README.md'],
    ['pipelines', 'CI pipelines', 'docs/pipelines.md'],
    ['gitlab', 'GitLab CI', 'docs/gitlab.md'],
    ['integrations', 'Other integrations', 'docs/integrations.md'],
  ]],
  ['More guides', [
    ['pilot', 'Team pilot', 'docs/pilot.md'],
    ['coverage', 'Provider coverage', 'docs/coverage.md'],
    ['benchmark', 'Benchmark', 'docs/benchmark.md'],
    ['contribute', 'Contributing', 'CONTRIBUTING.md'],
  ]],
];
const pages = sections.flatMap(([, entries]) => entries);
const ids = new Map(pages.map(([id, , file]) => [file, id]));
const nav = sections.map(([name, entries]) => '<h2>' + name + '</h2>' +
  entries.map(([id, title]) => `<a href="#${id}">${title}</a>`).join('')).join('');
const github = 'https://github.com/dlasisi7/deployvouch';
const slug = title => title.toLowerCase().replace(/[^\p{L}\p{N}_ -]/gu, '').replaceAll(' ', '-');

function page([id, title, file], index) {
  const renderer = new Renderer();
  const localIds = new Set();
  renderer.html = token => escape(token.text);
  renderer.image = () => ''; // Keep the reading experience self-contained.
  renderer.heading = function (token) {
    const { depth, text, tokens } = token;
    const label = this.parser.parseInline(tokens);
    const base = id + '--' + slug(text);
    let target = base;
    for (let n = 1; localIds.has(target); n++) target = base + '-' + n;
    localIds.add(target);
    return `<h${depth} id="${target}">${label}</h${depth}>`;
  };
  renderer.link = function (token) {
    const label = this.parser.parseInline(token.tokens);
    let href = token.href;
    if (!/^https?:\/\//i.test(href)) {
      if (/^[^/]*:/.test(href)) return label;
      const [path, anchor] = href.split('#');
      const ref = path ? posix.join(posix.dirname(file), path) : file;
      if (ids.has(ref)) {
        const target = ids.get(ref) + (anchor ? '--' + anchor : '');
        return `<a href="#${escape(target)}">${label}</a>`;
      }
      href = github + '/tree/v0.11.0/' + ref + (anchor ? '#' + anchor : '');
    }
    return `<a href="${escape(href)}" class="out" rel="noopener noreferrer" target="_blank">${label} ↗</a>`;
  };
  renderer.table = function (token) {
    return '<div class="table" tabindex="0">' + Renderer.prototype.table.call(this, token) + '</div>';
  };
  renderer.code = function (token) {
    const language = escape(token.lang || 'text');
    return `<div class="sample"><div class="bar"><span>${language}</span><button type="button" class="copy">Copy</button></div><pre tabindex="0"><code>${escape(token.text)}</code></pre></div>`;
  };
  const content = marked.parse(read(file), { renderer, async: false });
  const next = pages[(index + 1) % pages.length];
  return `<article data-title="${title}" id="${id}"><div class="path">${file}</div>${content}<footer><a href="#home">All guides</a><a href="#${next[0]}">${next[1]} →</a></footer></article>`;
}

const body = pages.map(page).join('\n');
const targets = new Set([...body.matchAll(/ id="([^"]+)"/g)].map(match => match[1]));
for (const [, ref] of body.matchAll(/href="#([^"]+)"/g)) {
  if (!targets.has(ref)) throw Error('Unresolved handbook target ' + ref);
}
const output = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>DeployVouch · Handbook</title>
<style>${read('site/handbook/reader.css')}</style>
</head><body>
<header><div class="wrap">
<a class="brand" href="#home"><span>✓</span>DeployVouch</a>
<button id="menu" aria-expanded="false" aria-controls="nav">Guides</button>
<div class="search"><input type="search" id="query" aria-label="Search the handbook" placeholder="Search commands, flags and guides…" autocomplete="off"><kbd>/</kbd><div id="results" hidden></div></div>
<button id="theme" aria-label="Switch theme">Dark</button>
</div></header>
<div class="wrap layout"><nav id="nav">${nav}<p>Offline edition<br>↗ opens an online resource</p></nav>
<main>${body}</main><aside><h2>On this page</h2><div id="outline"></div></aside></div>
<script>${read('site/handbook/reader.js')}</script>
</body></html>`;
writeFileSync(destination, output, { flag: 'wx' });
console.log('Built', pages.length, 'guides and', targets.size, 'destinations');
