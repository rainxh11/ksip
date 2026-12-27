export function GET({site}) {
  // Keep the wildcard group open to new crawlers as well as the named agents.
  const agents = ['GPTBot', 'OAI-SearchBot', 'ChatGPT-User', 'ClaudeBot', 'Claude-SearchBot',
    'Claude-User', 'PerplexityBot', 'Perplexity-User', 'Google-Extended', 'CCBot'];
  const groups = [
    agents.map(name => 'User-agent: ' + name).join('\n') + '\nAllow: /',
    'User-agent: *\nAllow: /',
  ];
  if (site) groups.push('Sitemap: ' + new URL('/sitemap.xml', site).href);
  return new Response(groups.join('\n\n') + '\n', {headers:{'Content-Type':'text/plain; charset=utf-8'}});
}
