import { resolve } from 'node:path';

// Vercel is linked in wesbite, but Astro needs the repository's guides and logos.
const link = Bun.file(new URL('../.vercel/project.json', import.meta.url));
if (!(await link.exists())) {
  console.error('Run bunx vercel link in wesbite and select the existing ksip project.');
  process.exit(1);
}

const { orgId, projectId, projectName } = await link.json();
if (!orgId || !projectId || projectName !== 'ksip') {
  console.error('Expected wesbite to be linked to the ksip Vercel project.');
  process.exit(1);
}

const result = Bun.spawnSync(['vercel', 'deploy', '--prod', ...process.argv.slice(2)], {
  cwd: resolve(import.meta.dir, '../..'),
  env: { ...process.env, VERCEL_ORG_ID: orgId, VERCEL_PROJECT_ID: projectId },
  stdin: 'inherit',
  stdout: 'inherit',
  stderr: 'inherit',
});
process.exit(result.exitCode);
