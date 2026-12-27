type Result = { title:string; href:string; context:string };

const search = document.querySelector<HTMLInputElement>('#guide-search')!;
const clearButton = document.querySelector<HTMLButtonElement>('#clear-search')!;
const guidesPanel = document.querySelector<HTMLElement>('#guides')!;
const chapters = document.querySelector<HTMLElement>('#chapters')!;
const results = document.querySelector<HTMLElement>('#results')!;
const message = results.querySelector('p')!;
const matches = results.querySelector('div')!;
const showGuides = document.querySelector<HTMLButtonElement>('#guide-toggle')!;
const panels = document.querySelectorAll<HTMLButtonElement>('.docs-tools button');

// Keep the current entry visible without moving the article or its deep link.
function revealActive(link: HTMLAnchorElement | null | undefined) {
  const panel = link?.closest<HTMLElement>('#guides,#outline');
  if (!panel || !link || panel.clientHeight === 0) return;
  const {top, bottom} = link.getBoundingClientRect();
  const bounds = panel.getBoundingClientRect();
  if (bottom > bounds.bottom) panel.scrollTop += bottom - bounds.bottom + 8;
  else if (top < bounds.top + 48) panel.scrollTop -= bounds.top + 48 - top;
}
const currentGuide = chapters.querySelector<HTMLAnchorElement>('[aria-current]');
revealActive(currentGuide);

function togglePanel(open?:HTMLButtonElement) {
  for (const button of panels) button.setAttribute('aria-expanded', String(open === button));
  if (open) revealActive(document.querySelector('#' + open.getAttribute('aria-controls') + ' a[aria-current]'));
}
for (const button of panels) {
  button.addEventListener('click', () => togglePanel(button.getAttribute('aria-expanded') === 'true' ? undefined : button));
}
for (const link of document.querySelectorAll('#outline a')) link.addEventListener('click', () => togglePanel());

let index: Promise<Result[]> | undefined;
async function loadIndex():Promise<Result[]> {
  const response = await fetch('/docs/search.json');
  if (!response.ok) throw new Error('Search unavailable');
  return response.json();
}
async function filter() {
  const query = search.value.trim().toLowerCase();
  chapters.hidden = Boolean(query);
  results.hidden = !query;
  clearButton.hidden = !search.value;
  matches.replaceChildren();
  guidesPanel.scrollTop = 0;
  if (!query) return;
  message.textContent = 'Searching…';
  try {
    const data = await (index ??= loadIndex());
    if (query !== search.value.trim().toLowerCase()) return;
    const words = query.split(/\s+/);
    const found = data.filter(r => {
      const text = (r.title + ' ' + r.context).toLowerCase();
      return words.every(word => text.includes(word));
    }).sort((a,b) => Number(b.title.toLowerCase().includes(query)) - Number(a.title.toLowerCase().includes(query)));
    message.textContent = found.length
      ? found.length + (found.length === 1 ? ' result' : ' results')
      : 'No matches. Try a guide title or a section heading.';
    for (const result of found) {
      const link = document.createElement('a');
      link.href = result.href;
      link.textContent = result.title;
      if (result.context && result.context !== result.title) {
        const info = document.createElement('small');
        info.textContent = result.context;
        link.append(info);
      }
      link.addEventListener('click', () => togglePanel());
      matches.append(link);
    }
  } catch {
    index = undefined;
    message.textContent = 'Search is unavailable. Clear the search to browse guides.';
  }
}

function resetSearch() {
  search.value = '';
  filter();
  search.focus();
}
search.addEventListener('input', filter);
clearButton.addEventListener('click', resetSearch);
guidesPanel.addEventListener('keydown', event => {
  if (!search.value.trim()) return;
  const links = [...matches.querySelectorAll('a')];
  const selected = links.findIndex(a => a === document.activeElement);
  if (event.key === 'Enter' && event.target === search) {
    links[0]?.click();
  } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault();
    if (event.key === 'ArrowUp' && selected <= 0) search.focus();
    else links[selected + (event.key === 'ArrowDown' ? 1 : -1)]?.focus();
  }
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape') {
    if (guidesPanel.contains(event.target as Node) && search.value) return resetSearch();
    const expanded = [...panels].find(button => button.getAttribute('aria-expanded') === 'true');
    if (expanded) {
      togglePanel();
      expanded.focus();
    } else if (event.target === search) search.blur();
  }
  if (event.key === '/' && event.target !== search && !event.ctrlKey && !event.metaKey && !event.altKey) {
    event.preventDefault();
    if (showGuides.offsetWidth) togglePanel(showGuides);
    search.focus();
    search.select();
  }
});

const outlineLinks = [...document.querySelectorAll<HTMLAnchorElement>('#outline a')];
if (outlineLinks.length) {
  const headings = outlineLinks.map(link => document.getElementById(decodeURIComponent(link.hash.slice(1)))!);
  let active = -1;
  function markSection() {
    let current = headings.findLastIndex(heading => heading.getBoundingClientRect().top <= 104);
    if (window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 2) current = headings.length - 1;
    if (active === current) return;
    outlineLinks[active]?.removeAttribute('aria-current');
    outlineLinks[current]?.setAttribute('aria-current', 'location');
    revealActive(outlineLinks[current]);
    active = current;
  }
  markSection();
  window.addEventListener('scroll', markSection, {passive:true});
  window.addEventListener('resize', markSection);
}
