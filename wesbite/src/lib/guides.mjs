import { existsSync, readFileSync } from 'node:fs';
import { createSatteriMarkdownProcessor } from '@astrojs/markdown-satteri';
import { questions } from './questions.mjs';
import { GET as notices } from '../pages/notices.txt.js';

// Astro runs from wesbite/ in both Docker and a repository-root Vercel build.
// Follow only linked public guides. Never enumerate the checkout or its caches.
const root = '../';
function isGuide(file) {
  if (!/^[a-z0-9_/-]+\.md$/i.test(file) || file === 'docs/replacement-progress.md') return false;
  const allowed = /^(README|documentations\/[^/]+|docs\/(?:adr\/)?[^/]+|sdks\/[^/]+\/README|(?:benchmarks\/asbc|lab)\/.+|(?:tools\/ksip-routing|config|deploy\/lab)\/README)\.md$/;
  return allowed.test(file) && existsSync(root + file);
}
const repo = 'https://github.com/rainxh11/ksip';
const origin = 'https://ksip.invalid';

export function markdownHref(href) {
  return href + 'index.md';
}

function route(file) {
  const slug = file.replace(/^documentations\//, '').replace(/^docs\//, 'reference/')
    .replace(/^benchmarks\/asbc\//, 'benchmarks/').replace(/(^|\/|-)README\.md$|\.md$/i, '')
    .replace(/\/$/, '').toLowerCase();
  return '/docs/' + (slug ? slug + '/' : '');
}

// Keep product docs local and link source code to the original file.
function resolve(href, from) {
  const url = new URL(href, origin + '/' + from);
  if (url.origin !== origin) return { href };
  const path = decodeURIComponent(url.pathname.slice(1));
  const file = isGuide(path) ? path : path.replace(/\/$/, '') + '/README.md';
  if (isGuide(file)) return { file, href:route(file) + url.hash };
  if (path === 'LICENSE') return { href:'/docs/license/' };
  // The development ledgers and planning tree are outside the published site.
  if (path === 'STATUS.md' || path === 'docs/replacement-progress.md' || path.startsWith('ksip-plan/')) {
    return { citation:path };
  }
  if (path.endsWith('.md')) throw new Error('Missing guide ' + href + ' in ' + from);
  return { href:repo + '/blob/master/' + path + url.hash };
}

function markdown(file) {
  const raw = readFileSync(root + file, 'utf8').replaceAll('\r', '');
  if (file === 'README.md') {
    // Replace GitHub's logo, nav and project origin story with a getting-started lead.
    const status = raw.indexOf('> **Development status**');
    if (status < 0) throw new Error('README development status section was moved');
    return '# KSIP documentation\n\n' +
      'KSIP is a stateful SIP proxy and registrar written in Rust. The host handles signaling, ' +
      'and your WebAssembly policy decides whether to answer, relay or drop a request.\n\n' +
      '[Run the server](#run-ksip), ' +
      '[write a routing policy](documentations/writing-a-policy.md) or explore the ' +
      '[routing API](documentations/routing-api.md).\n\n' +
      raw.slice(status);
  }
  if (file === 'config/README.md') {
    return '# KSIP configuration\n\nConfigure the SIP listener, routing component and application data in TOML. Load the file with `--config` and mount the compiled policy in the same directory.\n\n' + raw.replace(/^# /gm, '## ');
  }
  if (file === 'lab/faults/README.md') return raw.replace(/^### /gm, '## ');
  if (file === 'lab/sipp/README.md') return '# SIPp signaling lab\n\n' + raw;
  return raw.replace(/^\[KSIP\]\(\.\.\/README\.md\).+\n\n/, '');
}

function collect() {
  const files = new Set(sections.flatMap(group => group.links.map(link => link.file)));
  const guides = [];
  for (const file of files) {
    if (!isGuide(file)) throw new Error('Missing or unpublished guide ' + file);
    const href = route(file);
    const faq = questions[href] ?? [];
    let source = markdown(file).trimEnd();
    if (faq.length) {
      source += '\n\n## Frequently asked questions\n\n' +
        faq.map(([question, answer]) => '### ' + question + '\n\n' + answer).join('\n\n');
    }
    const title = source.match(/^# (.+)/m)[1].replaceAll('`', '');
    guides.push({file, href, title, source});
    for (const [, link] of source.matchAll(/\]\(([^)\s]+)\)/g)) {
      const target = resolve(link, file);
      if (target.file) files.add(target.file);
    }
  }
  return guides;
}

export const sections = [
  { title:'Getting started', links:[
    ['README.md', 'Overview'], ['documentations/writing-a-policy.md', 'Write a policy'],
    ['config/README.md', 'Configuration'], ['lab/lifecycle/README.md', 'Live reload lab'],
  ]},
  { title:'Reference', links:[
    ['documentations/routing-api.md', 'Routing API'], ['documentations/built-in-services.md', 'Built-in services'],
    ['tools/ksip-routing/README.md', 'Project generator'], ['benchmarks/asbc/README.md', 'Benchmarks'],
  ]},
  { title:'From Kamailio', links:[
    ['documentations/equivalent-syntax.md', 'Equivalent syntax'],
    ['documentations/kamailio-comparison.md', 'Route examples'], ['documentations/module-map.md', 'Module map'],
  ]},
  { title:'Language SDKs', links:[
    ['sdks/rust/README.md', 'Rust'], ['sdks/go/README.md', 'Go'], ['sdks/csharp/README.md', 'C#'],
    ['sdks/typescript/README.md', 'TypeScript'], ['sdks/dart/README.md', 'Dart'],
  ]},
].map(group => ({
  title:group.title,
  links:group.links.map(([file, label]) => ({file, label, href:route(file)})),
}));

export const guides = collect();

const processor = createSatteriMarkdownProcessor({
  smartypants:false,
  syntaxHighlight:'shiki',
  shikiConfig:{theme:'material-theme-ocean', langAlias:{cfg:'ini'}},
});

export async function renderGuide(guide) {
  const { code, metadata } = await (await processor).render(guide.source);
  const html = code.replace(/<a href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/g, (_, href, label) => {
    const target = resolve(href, guide.file);
    if (target.citation) return label + ' (<code>' + target.citation + '</code>)';
    return '<a href="' + target.href + '">' + label + '</a>';
  }).replace(/<th\b/g, '<th scope="col"')
    .replaceAll('<table>', '<div class="table-scroll" tabindex="0"><table>')
    .replaceAll('</table>', '</table></div>');
  const contents = metadata.headings.filter(h => h.depth === 2);
  const parts = html.split(/(<pre\b[\s\S]*?<\/pre>)/g).filter(Boolean).map(content => ({
    content, language:content.startsWith('<pre') ? content.match(/data-language="([^"]+)"/)?.[1] || 'text' : null,
  }));
  const lead = code.match(/<p>([\s\S]+?)<\/p>/)?.[1];
  const paragraph = lead?.replace(/<[^>]+>/g, '').replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&#39;', "'")
    .replaceAll('&quot;', '"').replace(/\s+/g, ' ').trim() || guide.title + ' for KSIP.';
  const description = paragraph.length <= 220 ? paragraph :
    paragraph.match(/^.{65,218}[.!?](?= |$)/)?.[0] ?? paragraph.slice(0,215).replace(/\s+\S*$/, '') + '…';
  return { parts, contents, description, faq:questions[guide.href] ?? [] };
}

export function directory() {
  const groups = [
    ['Guides and tools', /^(documentations|config|tools|deploy)\//],
    ['Language SDKs', /^sdks\//],
    ['Lab guides', /^lab\//],
    ['Benchmark reports', /^benchmarks\//],
    ['Operations', /^docs\/[^/]+$/],
    ['Design decisions', /^docs\/adr\//],
  ];
  const source = ['# All documentation', 'Use these guides to configure KSIP, write a policy, run an isolated lab or check the scope of a benchmark.'];
  for (const [label, pattern] of groups) {
    source.push('## ' + label);
    const links = guides.filter(g => pattern.test(g.file)).sort((a,b) => a.title.localeCompare(b.title));
    source.push(links.map(g => '- [' + g.title + '](' + g.file + ')').join('\n'));
  }
  return { file:'all', title:'All documentation', href:'/docs/all/', source:source.join('\n\n') };
}

export async function legalPages() {
  const pages = [
    ['license', 'MIT license', readFileSync(root + 'LICENSE', 'utf8')],
    ['notices', 'Third-party notices', await (await notices()).text()],
  ];
  return pages.map(([file, title, text]) => ({
    file, href:route(file), title, source:'# ' + title + '\n\n```text\n' + text + '\n```',
  }));
}

export async function pages() {
  return [...guides, directory(), ...await legalPages()];
}

// Publish a plain-text counterpart for every article. Preserve examples literally.
export function asMarkdown(guide) {
  return guide.source.split(/(^```[^\n]*\n[\s\S]*?^```[ \t]*$)/gm).map((part, i) => {
    if (i % 2 === 1) return part;
    return part.replace(/\[([^[\]]+)\]\(([^)\s]+)\)/g, (_, label, href) => {
      const target = resolve(href, guide.file);
      if (target.citation) return label + ' (' + target.citation + ')';
      const link = target.href.replace(/^(\/docs\/[^#]*)/, markdownHref);
      return '[' + label + '](' + link + ')';
    });
  }).join('') + '\n';
}

// The second pass needs heading IDs only. Keep the index small and fetch it on first search.
export async function searchIndex() {
  const plain = await createSatteriMarkdownProcessor({smartypants:false, syntaxHighlight:false});
  const results = [];
  const names = new Map(sections.flatMap(s => s.links).map(link => [link.href, link.label]));
  for (const {source, title, href} of guides) {
    const {metadata} = await plain.render(source);
    const alias = names.get(href);
    results.push({href, title, context:alias ?? ''});
    for (const heading of metadata.headings) {
      if (heading.depth === 2 || heading.depth === 3) {
        results.push({href:href + '#' + heading.slug, title:heading.text, context:alias ?? title});
      }
    }
  }
  return results;
}
