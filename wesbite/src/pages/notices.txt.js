import { readFile } from 'node:fs/promises';

// Collect the notices from the exact versions selected by package-lock.json.
const sources = [
  '@fontsource/poppins',
  '@fontsource-variable/figtree',
  '@fontsource-variable/inter',
  '@fontsource-variable/jetbrains-mono',
  'three',
  'world-atlas',
  'topojson-client',
];

export async function GET() {
  const notices = await Promise.all(sources.map(async name => {
    const license = await readFile(`node_modules/${name}/LICENSE`, 'utf8');
    return `${name}\n\n${license}`;
  }));
  return new Response(notices.join('\n\n'), {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
}
