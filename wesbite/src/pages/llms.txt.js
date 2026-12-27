import { sections, markdownHref } from '../lib/guides.mjs';
import { address } from '../lib/metadata';

export function GET({site}) {
  const link = (label, href) => '- [' + label + '](' + address(markdownHref(href), site) + ')';
  const blocks = [
    '# KSIP',
    '> KSIP is an open-source SIP proxy and registrar written in Rust. WebAssembly policies propose routing decisions. The host owns SIP transactions, transport, timers and registration lifetimes.',
    'Start with the overview for installation and current feature maturity. Host profiles grant different capabilities. Lab results describe the tested configurations and do not establish production readiness.',
    ...sections.map(group => '## ' + group.title + '\n\n' +
      group.links.map(item => link(item.label, item.href)).join('\n')),
    '## Further reading\n\n' + link('Complete guide directory, including labs and design decisions', '/docs/all/') +
      '\n' + link('MIT license', '/docs/license/') + '\n' + link('Third-party notices', '/docs/notices/'),
  ];
  return new Response(blocks.join('\n\n') + '\n', {headers:{'Content-Type':'text/plain; charset=utf-8'}});
}
