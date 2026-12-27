interface DocumentInfo {
  path: string;
  headline: string;
  questions: string[][];
}

export function address(path: string, site?: URL) {
  return site ? new URL(path, site).href : path;
}

export function structuredData(site: URL | undefined, description: string, article?: DocumentInfo) {
  const link = (path: string) => address(path, site);
  const publisher = { '@id': link('/#organization') };
  const product = { '@id': link('/#ksip') };
  const graph: object[] = [
    {
      '@type': 'Organization', ...publisher,
      name: 'KSIP project', url: link('/'), logo: link('/branding.png'),
      sameAs: ['https://github.com/rainxh11/ksip'],
    },
    {
      '@type': 'Product', ...product,
      name: 'KSIP', url: link('/'), image: link('/logo.png'), brand: publisher,
      category: 'SIP proxy and registrar',
      description: 'KSIP is an open-source stateful SIP proxy and registrar written in Rust. It runs routing policies as WebAssembly components.',
    },
  ];
  if (article) {
    const url = link(article.path);
    graph.push({
      '@type': 'Article', '@id': url + '#article', url,
      headline: article.headline, description, inLanguage: 'en',
      mainEntityOfPage: { '@id': url }, author: publisher, publisher, about: product,
    });
    if (article.questions.length) {
      graph.push({
        '@type': 'FAQPage', '@id': url, url, about: product, inLanguage: 'en',
        mainEntity: article.questions.map(([name, text]) => ({
          '@type': 'Question', name, acceptedAnswer: { '@type': 'Answer', text },
        })),
      });
    }
  } else {
    graph.push({
      '@type': 'WebSite', '@id': link('/#website'), url: link('/'),
      name: 'KSIP', description, inLanguage: 'en', publisher, about: product,
    });
  }
  // Serialize as script data, even when a source heading contains HTML.
  return JSON.stringify({'@context': 'https://schema.org', '@graph': graph}).replaceAll('<', '\\u003c');
}

export type { DocumentInfo };
