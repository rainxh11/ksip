import { readFileSync, readdirSync } from 'node:fs';
import { createSatteriMarkdownProcessor } from '@astrojs/markdown-satteri';
import { GET as notices } from '../pages/notices.txt.js';

// This is the Dockerfile's filtered snapshot, never the full checkout.
const root = '/guides/';
const sources = new Set(readdirSync(root, {recursive:true}).filter(name => name.endsWith('.md')));
const repo = 'https://github.com/rainxh11/ksip';
const origin = 'https://ksip.invalid';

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
  const file = sources.has(path) ? path : path.replace(/\/$/, '') + '/README.md';
  if (sources.has(file)) return { file, href:route(file) + url.hash };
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
      'KSIP is a SIP proxy and registrar written in Rust. [Run the server](#run-ksip), ' +
      '[write a routing policy](documentations/writing-a-policy.md) or explore the ' +
      '[routing API](documentations/routing-api.md).\n\n' +
      raw.slice(status);
  }
  if (file === 'config/README.md') return '# KSIP configuration\n\n' + raw.replace(/^# /gm, '## ');
  if (file === 'lab/sipp/README.md') return '# SIPp signaling lab\n\n' + raw;
  return raw.replace(/^\[KSIP\]\(\.\.\/README\.md\).+\n\n/, '');
}

function collect() {
  const files = new Set(sections.flatMap(group => group.links.map(link => link.file)));
  const guides = [];
  for (const file of files) {
    const source = markdown(file);
    const title = source.match(/^# (.+)/m)[1].replaceAll('`', '');
    guides.push({file, href:route(file), title, source});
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
  }).replaceAll('<table>', '<div class="table-scroll" tabindex="0"><table>')
    .replaceAll('</table>', '</table></div>');
  const contents = metadata.headings.filter(h => h.depth === 2);
  const parts = html.split(/(<pre\b[\s\S]*?<\/pre>)/g).filter(Boolean).map(content => ({
    content, language:content.startsWith('<pre') ? content.match(/data-language="([^"]+)"/)?.[1] || 'text' : null,
  }));
  return { parts, contents };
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
  const source = ['# All documentation'];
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
