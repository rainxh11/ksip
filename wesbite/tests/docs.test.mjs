import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

const root = path.resolve('dist');
const routes = [
  '/docs/', '/docs/writing-a-policy/', '/docs/routing-api/',
  '/docs/built-in-services/', '/docs/equivalent-syntax/',
  '/docs/kamailio-comparison/', '/docs/module-map/', '/docs/benchmarks/',
  '/docs/lab/lifecycle/', '/docs/all/', '/docs/license/', '/docs/notices/',
];

async function htmlFiles(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  return (await Promise.all(entries.map(entry => {
    const name = path.join(dir, entry.name);
    return entry.isDirectory() ? htmlFiles(name) : entry.isFile() && name.endsWith('.html') ? [name] : [];
  }))).flat();
}

function decode(value) {
  return value.replace(/&(#x[\da-f]+|#\d+|amp|quot|apos|lt|gt);/gi, (entity, name) => {
    if (name[0] === '#') return String.fromCodePoint(name[1].toLowerCase() === 'x' ? parseInt(name.slice(2), 16) : Number(name.slice(1)));
    return { amp: '&', quot: '"', apos: "'", lt: '<', gt: '>' }[name.toLowerCase()] ?? entity;
  });
}

function attributes(tag) {
  return Object.fromEntries([...tag.matchAll(/([^\s=<>"'`]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/g)]
    .map(([, name, double, single, bare]) => [name.toLowerCase(), decode(double ?? single ?? bare)]));
}

function markup(html) {
  return html.replace(/<!--[\s\S]*?-->|<(script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, '');
}

function links(html) {
  return [...markup(html).matchAll(/<a\b[^>]*>/gi)]
    .map(([tag]) => attributes(tag).href).filter(href => href !== undefined);
}

function ids(html) {
  return new Set([...markup(html).matchAll(/<[a-z][^>]*>/gi)]
    .map(([tag]) => attributes(tag).id).filter(id => id !== undefined));
}

function routeFile(url) {
  const pathname = decodeURIComponent(url.pathname);
  const relative = pathname.endsWith('/') ? pathname + 'index.html' : pathname;
  const candidate = path.resolve(root, '.' + relative);
  assert.ok(candidate.startsWith(root + path.sep), `Route escapes dist: ${url.pathname}`);
  return candidate;
}

const pages = new Map();
const fragments = new Map();
async function readTarget(url, from) {
  try {
    const file = routeFile(url);
    if (!pages.has(file)) pages.set(file, await readFile(file, 'utf8'));
    return pages.get(file);
  } catch (error) {
    if (error.code !== 'ENOENT' && error.code !== 'EISDIR') throw error;
    assert.fail(`${from}: missing generated page ${url.pathname}`);
  }
}

async function checkTarget(target, from) {
  const html = await readTarget(target, from);
  if (target.hash) {
    if (!fragments.has(target.pathname)) fragments.set(target.pathname, ids(html));
    const id = decodeURIComponent(target.hash.slice(1));
    assert.ok(fragments.get(target.pathname).has(id), from + ' has no matching id');
  }
}

function pageUrl(file) {
  const relative = path.relative(root, file).split(path.sep).join('/');
  const pathname = relative === 'index.html' ? '/' : '/' + relative.replace(/index\.html$/, '');
  return new URL(pathname, 'https://ksip.test');
}

test('required documentation routes are generated', async () => {
  for (const route of routes) {
    const html = await readTarget(new URL(route, 'https://ksip.test'), route);
    assert.match(html, /<html\b/i, `${route} is not an HTML document`);
  }
});

test('documentation links and fragment targets resolve throughout generated pages', async () => {
  const files = await htmlFiles(root);
  const docs = files.filter(file => pageUrl(file).pathname.startsWith('/docs/'));
  assert.ok(docs.length >= routes.length, 'Expected generated documentation pages');
  const home = path.join(root, 'index.html');
  const homeLinks = links(await readFile(home, 'utf8'));
  assert.ok(homeLinks.some(href => {
    const url = new URL(href, pageUrl(home));
    return url.origin === 'https://ksip.test' && url.pathname.startsWith('/docs/');
  }), 'Homepage must link to documentation');

  for (const file of [home, ...docs]) {
    const source = pageUrl(file);
    for (const href of links(await readFile(file, 'utf8'))) {
      const target = new URL(href, source);
      if (target.origin !== source.origin) continue;
      await checkTarget(target, source.pathname + ' -> ' + href);
    }
  }
});

test('search results point to real pages and headings and cover the guide directory', async () => {
  const index = JSON.parse(await readFile(path.join(root, 'docs/search.json'), 'utf8'));
  const home = new URL('https://ksip.test/docs/');
  const all = await readTarget(new URL('all/', home), 'directory');
  const directory = new Set(links(all.match(/<article\b[^>]*>([\s\S]+?)<\/article>/i)[1]));
  const entries = new Set();
  for (const {href, title} of index) {
    const url = new URL(href, home);
    assert.equal(url.origin, home.origin);
    assert.ok(title && url.pathname.startsWith('/docs/'));
    await checkTarget(url, 'Search result ' + href);
    entries.add(href);
  }
  for (const route of directory) assert.ok(entries.has(route), 'Missing from search ' + route);
  assert.ok(entries.has('/docs/writing-a-policy/#generate-a-project'));
  assert.ok(entries.has('/docs/built-in-services/#redis-by-extension'));
});

test('generated pages do not send readers to GitHub Markdown documentation', async () => {
  for (const file of await htmlFiles(root)) {
    for (const href of links(await readFile(file, 'utf8'))) {
      const url = new URL(href, pageUrl(file));
      assert.ok(!(url.hostname.toLowerCase() === 'github.com' && /\.md$/i.test(url.pathname)),
        `${pageUrl(file).pathname}: GitHub Markdown link ${href}`);
    }
  }
});

test('policy guide includes highlighted Rust and routing API renders tables', async () => {
  const policy = await readTarget(new URL('/docs/writing-a-policy/', 'https://ksip.test'), 'policy');
  const blocks = [...policy.matchAll(/<pre\b([^>]*)>([\s\S]*?)<\/pre\s*>/gi)];
  assert.ok(blocks.some(([, attrs, body]) =>
    /(?:data-language\s*=\s*["']rust["']|language-rust)/i.test(attrs + body) &&
    /<code\b/i.test(body) && /<span\b[^>]*(?:style|class)\s*=/i.test(body)),
  'Expected a syntax-highlighted Rust pre/code block');

  const api = await readTarget(new URL('/docs/routing-api/', 'https://ksip.test'), 'routing API');
  assert.match(api, /<table\b[\s\S]*?<tr\b[\s\S]*?<t[dh]\b/i, 'Expected a rendered table');
});
