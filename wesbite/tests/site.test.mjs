import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';

const html = await readFile('dist/index.html', 'utf8');
const files = await readdir('dist/_astro');
const sdkLanguages = new Map([
  ['rust', 'rust'], ['go', 'go'], ['csharp', 'csharp'], ['typescript', 'typescript'], ['dart', 'dart'],
]);

test('the static site uses the supplied PNGs without rewriting them', async () => {
  assert.match(html, /rel="icon"[^>]*href="\/logo.png"/);
  assert.match(html, /<img src="\/branding.png" alt="KSIP"/);
  for (const name of ['branding.png', 'logo.png']) {
    assert.deepEqual(await readFile('dist/' + name), await readFile('../assets/' + name));
  }
});

test('every local link and accessible control points to a unique element', () => {
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]);
  assert.equal(ids.length, new Set(ids).size);
  const references = [...html.matchAll(/(?:href="#|aria-controls="|aria-labelledby=")([^"]+)"/g)];
  assert.ok(references.length > 10);
  for (const [, id] of references) assert.ok(ids.includes(id), 'Missing target ' + id);
});

test('all five languages have highlighted policy extracts and matching starter commands', () => {
  assert.equal(html.match(/role="tab"/g)?.length, 5);
  assert.equal(html.match(/role="tabpanel"/g)?.length, 5);
  for (const role of ['tab', 'option']) {
    const active = new RegExp(`role="${role}"[^>]+aria-selected="true"`, 'g');
    assert.equal(html.match(active)?.length, 1);
  }
  assert.doesNotMatch(html, /<select\b/);
  const blocks = [...html.matchAll(/<pre\b[^>]*data-language="([^"]+)"[^>]*>([\s\S]+?)<\/pre>/g)];
  const commands = blocks.filter(([, language]) => language === 'shellscript')
    .map(([, , body]) => body.replace(/<[^>]+>/g, ''));
  assert.equal(commands.length, 6);
  assert.ok(commands.some(command => command.includes('--network none') && command.includes('rainxh11/ksip:0.1.0')));
  for (const [sdk, language] of sdkLanguages) {
    const block = blocks.find(([, lang]) => lang === language);
    assert.ok(block, 'Missing ' + sdk);
    assert.ok(new Set(block[2].match(/color:#[\da-f]{6}/gi)).size >= 4);
    for (const text of ['OPTIONS', 'INVITE', 'sip:100@sip.lab.invalid', 'sip:100@asterisk-a.invalid']) {
      assert.ok(block[2].includes(text), sdk + ' is missing ' + text);
    }
    assert.ok(commands.some(command => command.includes('npx ksip-routing@0.1.0 --sdk ' + sdk + ' my-router')));
  }
});

test('the globe, flock, cursor and feature artwork ship with the page', async () => {
  const globe = await readFile('dist/globe.svg', 'utf8');
  assert.doesNotMatch(globe, /NaN|Infinity|undefined/);
  assert.ok(globe.split('h.1').length > 5000);
  assert.ok(html.includes('/globe.svg'));
  assert.ok(html.includes('data-flight='));
  for (const asset of ['cursor', 'wing', 'far-wing', 'kingfisher', 'core', 'wasm', 'reload']) {
    assert.ok(files.some(file => file.startsWith(asset + '.') && file.endsWith('.svg')), asset);
  }
  assert.ok(files.some(file => file.startsWith('flight.') && file.endsWith('.js')));
});

test('every font family is served locally with notices', async () => {
  const notices = await readFile('dist/notices.txt', 'utf8');
  assert.match(notices, /three\.js authors/);
  assert.doesNotMatch(html, /fonts\.(googleapis|gstatic)\.com/);
  for (const family of ['poppins', 'inter', 'figtree', 'jetbrains-mono']) {
    assert.ok(notices.includes('/' + family + '\n'));
    assert.ok(files.some(file => file.startsWith(family + '-latin-') && file.endsWith('.woff2')), family);
  }
});
