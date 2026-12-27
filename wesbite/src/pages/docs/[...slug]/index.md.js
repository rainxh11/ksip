import { asMarkdown, pages } from '../../../lib/guides.mjs';

export async function getStaticPaths() {
  return (await pages()).map(guide => ({
    params:{slug:guide.href.slice('/docs/'.length, -1) || undefined},
    props:{guide},
  }));
}

export function GET({props}) {
  return new Response(asMarkdown(props.guide), {
    headers:{'Content-Type':'text/markdown; charset=utf-8'},
  });
}
