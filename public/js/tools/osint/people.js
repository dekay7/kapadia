// Name parsing and people-search links. Runs in the browser, so the name is never sent to this site.
// Opt-out pages cross-checked with github.com/yaelwrites/Big-Ass-Data-Broker-Opt-Out-List,
// link formats with the broker files in github.com/NousResearch/hermes-agent (MIT).

const STATES = {
  al: 'Alabama', ak: 'Alaska', az: 'Arizona', ar: 'Arkansas', ca: 'California', co: 'Colorado', ct: 'Connecticut',
  de: 'Delaware', dc: 'District of Columbia', fl: 'Florida', ga: 'Georgia', hi: 'Hawaii', id: 'Idaho', il: 'Illinois',
  in: 'Indiana', ia: 'Iowa', ks: 'Kansas', ky: 'Kentucky', la: 'Louisiana', me: 'Maine', md: 'Maryland',
  ma: 'Massachusetts', mi: 'Michigan', mn: 'Minnesota', ms: 'Mississippi', mo: 'Missouri', mt: 'Montana',
  ne: 'Nebraska', nv: 'Nevada', nh: 'New Hampshire', nj: 'New Jersey', nm: 'New Mexico', ny: 'New York',
  nc: 'North Carolina', nd: 'North Dakota', oh: 'Ohio', ok: 'Oklahoma', or: 'Oregon', pa: 'Pennsylvania',
  ri: 'Rhode Island', sc: 'South Carolina', sd: 'South Dakota', tn: 'Tennessee', tx: 'Texas', ut: 'Utah',
  vt: 'Vermont', va: 'Virginia', wa: 'Washington', wv: 'West Virginia', wi: 'Wisconsin', wy: 'Wyoming',
};

// Every accepted ending, longest first, so "west virginia" is not read as "virginia".
const STATE_ENDINGS = Object.entries(STATES)
  .flatMap(([code, name]) => [[code, code], [name.toLowerCase(), code]])
  .sort((a, b) => b[0].length - a[0].length);

const SUFFIX = /^(jr|sr|ii|iii|iv)\.?$/i;

/** Plain ASCII words joined by hyphens: "José O'Neil" is "Jose-ONeil". */
export const slug = text => text.normalize('NFD').replace(/[\u0300-\u036f'\u2019.]/g, '')
  .replace(/[^a-zA-Z0-9]+/g, '-').replace(/^-|-$/g, '');

/** "Jane Q Doe, Chicago, IL" as { first, last, city, code, state }. The place is optional. */
export function parsePerson(input) {
  const [who, ...rest] = String(input ?? '').trim().slice(0, 200).split(',');
  const words = who.trim().split(/\s+/).filter(word => slug(word));
  while (words.length > 2 && SUFFIX.test(words.at(-1))) words.pop();
  if (words.length < 2) throw new Error('enter a first and last name');

  const person = { first: words[0], last: words.at(-1), city: '', code: '', state: '' };
  const place = rest.join(' ').replace(/\./g, '').trim().replace(/\s+/g, ' ');
  if (!place) return person;
  const lower = place.toLowerCase();
  const match = STATE_ENDINGS.find(([ending]) => lower === ending || lower.endsWith(` ${ending}`));
  if (!match) throw new Error('add the US state after the city, like: jane doe, chicago, il');
  person.code = match[1].toUpperCase();
  person.state = STATES[match[1]];
  person.city = place.slice(0, place.length - match[0].length).trim();
  return person;
}

const low = text => slug(text).toLowerCase();
const enc = encodeURIComponent;
const lowName = p => `${low(p.first)}-${low(p.last)}`;
// These sites write names and cities with capitals in their own links.
const cap = text => slug(text).replace(/(^|-)([a-z])/g, (all, dash, letter) => dash + letter.toUpperCase());
const capName = p => `${cap(p.first)}-${cap(p.last)}`;
const cityState = p => (p.city ? `${cap(p.city)}-${p.code}` : p.code);

/**
 * People-search sites. search(person) opens results with the name filled in.
 * Social Catfish has none, because its results need a one-time token, so its search page is opened instead.
 */
export const BROKERS = [
  {
    name: 'Whitepages', home: 'https://www.whitepages.com/',
    search: p => `https://www.whitepages.com/name/${capName(p)}${p.code ? `/${cityState(p)}` : ''}`,
    optOut: 'https://www.whitepages.com/suppression-requests', note: 'needs the listing link and a phone call with a code',
  },
  {
    name: 'Spokeo', home: 'https://www.spokeo.com/',
    search: p => `https://www.spokeo.com/${[capName(p), cap(p.state), p.code && cap(p.city)].filter(Boolean).join('/')}`,
    optOut: 'https://www.spokeo.com/optout', note: 'needs the listing link and an email. one request per listing',
  },
  {
    name: 'BeenVerified', home: 'https://www.beenverified.com/svc/optout/search/',
    search: p => (p.code ? `https://www.beenverified.com/people/${lowName(p)}/${p.code.toLowerCase()}/` : null),
    optOut: 'https://www.beenverified.com/svc/optout/search/', note: 'needs an email. also covers PeopleLooker and PeopleSmart',
  },
  {
    name: 'Intelius', home: 'https://www.intelius.com/',
    search: p => `https://www.intelius.com/people-search/${lowName(p)}/${p.state ? `${low(p.state)}/` : ''}`,
    optOut: 'https://suppression.peopleconnect.us/login',
    note: 'needs an email and date of birth. also covers TruthFinder, Instant Checkmate, and US Search',
  },
  {
    name: 'TruePeopleSearch', home: 'https://www.truepeoplesearch.com/',
    search: p => `https://www.truepeoplesearch.com/results?name=${enc(`${p.first} ${p.last}`)}${p.code
      ? `&citystatezip=${enc([p.city, p.code].filter(Boolean).join(', '))}` : ''}`,
    optOut: 'https://www.truepeoplesearch.com/removal', note: 'needs an email',
  },
  {
    name: 'FastPeopleSearch', home: 'https://www.fastpeoplesearch.com/',
    search: p => `https://www.fastpeoplesearch.com/name/${lowName(p)}${p.city ? `_${low(p.city)}-${p.code.toLowerCase()}` : ''}`,
    optOut: 'https://privacy.fastpeoplesearch.com/optout', note: 'needs an email',
  },
  {
    name: 'USA People Search', home: 'https://www.usa-people-search.com/',
    search: p => `https://www.usa-people-search.com/name/${lowName(p)}${p.code ? `/${[low(p.city), p.code.toLowerCase()].filter(Boolean).join('-')}` : ''}`,
    optOut: 'https://privacy.usa-people-search.com/optout', note: 'needs an email',
  },
  {
    name: 'USPhoneBook', home: 'https://www.usphonebook.com/',
    search: p => `https://www.usphonebook.com/${[lowName(p), low(p.state), low(p.city)].filter(Boolean).join('/')}`,
    optOut: 'https://privacy.usphonebook.com/optout', note: 'needs an email',
  },
  {
    name: "That's Them", home: 'https://thatsthem.com/',
    search: p => `https://thatsthem.com/name/${capName(p)}${p.city ? `/${cityState(p)}` : ''}`,
    optOut: 'https://thatsthem.com/optout', note: 'asks for address, email, and phone',
  },
  {
    name: 'Radaris', home: 'https://radaris.com/',
    search: p => `https://radaris.com/p/${cap(p.first)}/${cap(p.last)}/`,
    optOut: 'https://radaris.com/control-privacy', note: 'needs the listing link and an email',
  },
  {
    name: 'Advanced Background Checks', home: 'https://www.advancedbackgroundchecks.com/',
    search: p => `https://www.advancedbackgroundchecks.com/find/name/${lowName(p)}${p.code ? `/in/${p.code}` : ''}`,
    optOut: 'https://privacy.advancedbackgroundchecks.com/optout', note: 'needs an email',
  },
  {
    name: 'Veripages', home: 'https://veripages.com/',
    search: p => `https://veripages.com/name/${cap(p.first)}/${cap(p.last)}/${p.code ? `${p.code}/` : ''}`,
    optOut: 'https://veripages.com/inner/control-privacy', note: 'needs the listing link and an email',
  },
  {
    name: 'IDCrawl', home: 'https://www.idcrawl.com/',
    search: p => `https://www.idcrawl.com/${lowName(p)}`,
    optOut: 'https://www.idcrawl.com/remove-my-information', note: 'collects social profiles',
  },
  {
    name: 'PeopleFinders', home: 'https://www.peoplefinders.com/',
    search: p => `https://www.peoplefinders.com/name/${lowName(p)}${p.code ? `/${p.code.toLowerCase()}` : ''}`,
    optOut: 'https://privacy.peoplefinders.com/optout', note: 'asks for address, phone, and date of birth',
  },
  {
    name: 'FamilyTreeNow', home: 'https://www.familytreenow.com/',
    search: p => `https://www.familytreenow.com/search/people/results?first=${enc(p.first)}&last=${enc(p.last)}${p.code
      ? `&citystatezip=${enc(p.city ? `${p.city}, ${p.code}` : p.state)}` : ''}`,
    optOut: 'https://www.familytreenow.com/optout', note: 'shows relatives',
  },
  {
    name: 'Cyber Background Checks', home: 'https://www.cyberbackgroundchecks.com/',
    search: p => `https://www.cyberbackgroundchecks.com/people/${[lowName(p), p.code.toLowerCase(), low(p.city)].filter(Boolean).join('/')}`,
    optOut: 'https://privacy.cyberbackgroundchecks.com/optout', note: 'needs the listing link and an email',
  },
  {
    name: 'Smart Background Checks', home: 'https://www.smartbackgroundchecks.com/',
    search: p => `https://www.smartbackgroundchecks.com/people/${[lowName(p), low(p.city), p.code.toLowerCase()].filter(Boolean).join('/')}`,
    optOut: 'https://privacy.smartbackgroundchecks.com/optout', note: 'needs an email',
  },
  {
    name: 'SearchPeopleFree', home: 'https://www.searchpeoplefree.com/',
    search: p => `https://www.searchpeoplefree.com/find/${[lowName(p), p.code.toLowerCase(), low(p.city)].filter(Boolean).join('/')}`,
    optOut: 'https://privacy.searchpeoplefree.com/optout', note: 'needs an email',
  },
  {
    name: 'PeopleSearchNow', home: 'https://www.peoplesearchnow.com/',
    search: p => `https://www.peoplesearchnow.com/person/${lowName(p)}${p.city ? `_${low(p.city)}_${p.code.toLowerCase()}` : ''}`,
    optOut: 'https://privacy.peoplesearchnow.com/optout', note: 'needs an email',
  },
  {
    name: 'CheckPeople', home: 'https://checkpeople.com/',
    search: p => `https://checkpeople.com/name/${capName(p)}`,
    optOut: 'https://checkpeople.com/opt-out', note: 'asks for date of birth',
  },
  {
    name: 'UnMask', home: 'https://unmask.com/',
    search: p => `https://unmask.com/${capName(p)}/${p.code ? `${[p.code, cap(p.city).replaceAll('-', '_')].filter(Boolean).join('-')}/` : ''}`,
    optOut: 'https://unmask.com/opt-out/', note: 'needs an email',
  },
  { name: 'Social Catfish', home: 'https://socialcatfish.com/people-search/', optOut: 'https://socialcatfish.com/opt-out/', note: 'needs the listing link and an email' },
  {
    name: 'MyLife', home: 'https://www.mylife.com/',
    search: p => `https://www.mylife.com/pub-multisearch.pubview?searchFirstName=${enc(p.first)}&searchLastName=${enc(p.last)}${p.code
      ? `&searchLocation=${enc([p.city, p.code].filter(Boolean).join(', '))}` : ''}`,
    optOut: 'https://www.mylife.com/privacyrequest', note: 'may ask for ID. privacy@mylife.com is the alternative',
  },
];

/** Where to look for one person: [{ name, url, filled, optOut, note }]. filled: the name is already in the link. */
export function brokerLinks(person) {
  return BROKERS.map(({ name, home, search, optOut, note }) => {
    const url = search?.(person) ?? null;
    return { name, url: url ?? home, filled: Boolean(url), optOut, note };
  });
}

/** Name searches on social sites and Google. Most ask you to be signed in. */
export function socialLinks(person) {
  const name = `${person.first} ${person.last}`;
  const place = [person.city, person.state].filter(Boolean).join(' ');
  const q = enc(name);
  const google = extra => `https://www.google.com/search?q=${enc([`"${name}"`, extra].filter(Boolean).join(' '))}`;
  return [
    ['LinkedIn', `https://www.linkedin.com/search/results/people/?keywords=${enc([name, place].filter(Boolean).join(' '))}`],
    ['Facebook', `https://www.facebook.com/search/people/?q=${q}`],
    ['Instagram', google('site:instagram.com')],
    ['X', `https://x.com/search?q=${q}&f=user`],
    ['TikTok', `https://www.tiktok.com/search/user?q=${q}`],
    ['YouTube', `https://www.youtube.com/results?search_query=${q}`],
    ['Reddit', `https://www.reddit.com/search/?q=${enc(`"${name}"`)}&type=people`],
    ['Google', google(place && `"${person.city || person.state}"`)],
  ];
}
