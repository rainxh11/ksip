import { pages } from '../lib/guides.mjs';

// The sitemap protocol requires absolute URLs. A local build can omit the origin.
export function getStaticPaths() {
  return import.meta.env.SITE ? [{params:{name:'sitemap'}}] : [];
}

export async function GET({site}) {
  const paths = ['/', ...(await pages()).map(guide => guide.href)];
  const items = paths.map(path => '  <url><loc>' + new URL(path, site).href + '</loc></url>');
  const xml = ['<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">', ...items, '</urlset>'];
  return new Response(xml.join('\n') + '\n', {headers:{'Content-Type':'application/xml; charset=utf-8'}});
}
