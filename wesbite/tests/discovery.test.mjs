import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir, stat } from 'node:fs/promises';
import path from 'node:path';
import config from '../astro.config.mjs';

const dist = path.resolve('dist');
const read = file => readFile(path.join(dist, file), 'utf8');
const text = html => html.replace(/<[^>]*>/g, ' ').replace(/&(#x[\da-f]+|#\d+|amp|quot|apos|lt|gt|nbsp);/gi, (_, entity) => {
  if (entity[0] === '#') return String.fromCodePoint(entity[1].toLowerCase() === 'x' ? parseInt(entity.slice(2), 16) : Number(entity.slice(1)));
  return { amp: '&', quot: '"', apos: "'", lt: '<', gt: '>', nbsp: ' ' }[entity.toLowerCase()];
}).replace(/\s+/g, ' ').trim();

async function htmlFiles(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  return (await Promise.all(entries.map(entry => {
    const file = path.join(dir, entry.name);
    return entry.isDirectory() ? htmlFiles(file) : entry.isFile() && file.endsWith('.html') ? [file] : [];
  }))).flat();
}

function graph(html, file) {
  const scripts = [...html.matchAll(/<script\b(?=[^>]*\btype\s*=\s*["']application\/ld\+json["'])[^>]*>([\s\S]*?)<\/script\s*>/gi)];
  const objects = scripts.map(([, body]) => JSON.parse(body));
  const document = objects.find(value => Array.isArray(value['@graph']));
  assert.ok(document, `${file}: missing JSON-LD graph`);
  assert.match(String(document['@context']), /^https?:\/\/schema\.org\/?$/);
  for (const type of ['Organization', 'Product', 'Article']) {
    const node = document['@graph'].find(item => [].concat(item['@type']).includes(type));
    assert.ok(node, `${file}: missing ${type}`);
    assert.ok(type === 'Article' ? node.headline : node.name, `${file}: ${type} needs a name or headline`);
  }
  return document['@graph'];
}

test('robots allows all crawlers without blocking directives', async () => {
  const robots = (await read('robots.txt')).replace(/#.*$/gm, '');
  const groups = robots.split(/(?=^\s*user-agent\s*:)/im);
  assert.ok(groups.some(group => /^\s*user-agent\s*:\s*\*\s*$/im.test(group) &&
    /^\s*allow\s*:\s*\/\s*$/im.test(group)), 'Wildcard group must allow /');
  assert.doesNotMatch(robots, /^\s*(?:disallow|noindex)\s*:\s*\S+/im);
});

test('llms.txt introduces KSIP and its local Markdown links resolve inside dist', async () => {
  const body = await read('llms.txt');
  assert.match(body, /^#\s+.*\bKSIP\b.*$/im);
  assert.match(body, /^>\s*\S.+$/m, 'Expected an answer-first summary');
  const targets = new Set();
  for (const [, href] of body.matchAll(/(?<!!)\[[^\]]+\]\(([^\s)]+)(?:\s+[^)]*)?\)/g)) {
    const url = new URL(href, 'file:///');
    if (/^https?:/i.test(href)) {
      assert.ok(config.site, `Configure site for absolute link ${href}`);
      assert.equal(url.origin, new URL(config.site).origin, `External link ${href}`);
    } else assert.ok(href.startsWith('/') && !href.startsWith('//'), `Expected root-relative link: ${href}`);
    const pathname = decodeURIComponent(url.pathname);
    if (!pathname.endsWith('.md')) continue;
    const file = path.resolve(dist, '.' + pathname);
    assert.ok(file.startsWith(dist + path.sep), `Link escapes dist: ${href}`);
    assert.ok((await stat(file)).isFile(), `Missing Markdown file ${href}`);
    targets.add(pathname);
  }
  for (const required of ['/docs/index.md', '/docs/writing-a-policy/index.md']) assert.ok(targets.has(required), `Missing link to ${required}`);
});

test('all documentation has one article title, ordered headings and a matching Markdown copy', async () => {
  const files = await htmlFiles(path.join(dist, 'docs'));
  assert.ok(files.length >= 123, 'Expected the complete documentation including notices and directory');
  const published = new Set(files.map(file => '/' + path.relative(dist, file).replace(/\.html$/, '.md')));
  for (const file of files) {
    const html = await readFile(file, 'utf8');
    const relative = path.relative(dist, file);
    const nodes = graph(html, relative);
    const article = html.match(/<main\b[^>]*>[\s\S]*?<article\b[^>]*>([\s\S]*?)<\/article>/)?.[1];
    assert.ok(article, 'Missing article ' + relative);
    const levels = [...article.matchAll(/<h([1-6])\b/g)].map(match => Number(match[1]));
    assert.equal(levels[0], 1);
    assert.equal(levels.filter(n => n === 1).length, 1, relative);
    assert.ok(levels.every((n,i) => !i || n <= levels[i-1] + 1), 'Skipped heading in ' + relative);
    const faq = nodes.find(node => node['@type'] === 'FAQPage');
    assert.equal(Boolean(faq), article.includes('id="frequently-asked-questions"'), relative);
    const copy = relative.replace(/\.html$/, '.md');
    assert.ok(html.includes('href="/' + copy + '"'), 'Missing alternate for ' + relative);
    const markdown = await read(copy);
    assert.match(markdown, /^# /);
    for (const [, href] of markdown.matchAll(/\]\(([^)\s]+)\)/g)) {
      const url = new URL(href, 'https://ksip.test/' + copy);
      if (url.origin === 'https://ksip.test') assert.ok(published.has(url.pathname), copy + ' links to ' + href);
    }
  }
});

test('absolute canonicals and the sitemap follow the production origin only when provided', async () => {
  const robots = await read('robots.txt');
  const files = await htmlFiles(dist);
  if (!config.site) {
    assert.doesNotMatch(robots, /^Sitemap:/im);
    assert.doesNotMatch(await read('index.html'), /rel="canonical"/);
    return;
  }
  const site = new URL(config.site);
  assert.ok(robots.includes('Sitemap: ' + new URL('/sitemap.xml', site).href));
  const sitemap = await read('sitemap.xml');
  const locations = new Set([...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map(m => m[1]));
  assert.equal(locations.size, files.length);
  for (const file of files) {
    const href = new URL(path.relative(dist, file).replace(/index\.html$/, ''), site).href;
    assert.ok(locations.has(href), 'Missing from sitemap ' + href);
    assert.ok((await readFile(file, 'utf8')).includes('rel="canonical" href="' + href + '"'), href);
  }
});

test('overview and policy guide have answer-first articles and visible matching FAQs', async () => {
  for (const file of ['docs/index.html', 'docs/writing-a-policy/index.html']) {
    const html = await read(file);
    const main = html.match(/<main\b[^>]*>([\s\S]*?)<\/main\s*>/i)?.[1];
    const article = main?.match(/<article\b[^>]*>([\s\S]*?)<\/article\s*>/i)?.[1];
    assert.ok(article, `${file}: expected main containing article`);
    const headings = [...article.matchAll(/<h1\b[^>]*>([\s\S]*?)<\/h1\s*>/gi)];
    assert.equal(headings.length, 1, `${file}: expected one article H1`);
    assert.ok(text(headings[0][1]));
    const lead = article.slice(headings[0].index + headings[0][0].length).match(/^\s*<p\b[^>]*>([\s\S]*?)<\/p\s*>/i);
    assert.ok(lead && text(lead[1]), `${file}: expected lead paragraph after H1`);
    const faq = graph(html, file).find(item => [].concat(item['@type']).includes('FAQPage'));
    assert.ok(Array.isArray(faq?.mainEntity) && faq.mainEntity.length, `${file}: missing FAQPage questions`);
    const visible = text(article.replace(/<([a-z]+)\b[^>]*(?:\shidden(?:\s|=|>)|aria-hidden\s*=\s*["']true["'])[^>]*>[\s\S]*?<\/\1\s*>/gi, ''));
    for (const question of faq.mainEntity) {
      assert.equal(question['@type'], 'Question');
      assert.equal(question.acceptedAnswer?.['@type'], 'Answer');
      for (const value of [question.name, question.acceptedAnswer?.text]) {
        assert.ok(typeof value === 'string' && text(value) && visible.includes(text(value)), `${file}: FAQ question and answer must be visible`);
      }
    }
  }
});

test('routing API tables mark column headers semantically', async () => {
  const api = await read('docs/routing-api/index.html');
  const tables = [...api.matchAll(/<table\b[^>]*>([\s\S]*?)<\/table\s*>/gi)];
  assert.ok(tables.length, 'Expected routing API tables');
  for (const [, table] of tables) {
    const headers = [...table.matchAll(/<th\b[^>]*>/gi)];
    assert.ok(headers.length, 'Expected column headers');
    for (const [header] of headers) assert.match(header, /\bscope\s*=\s*["']col["']/i);
  }
});
