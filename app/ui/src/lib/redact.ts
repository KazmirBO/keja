// The diagnostic log prepared for a public report: names, addresses, logins and paths become
// numbered markers. The same value always gets the same marker, so the course of events stays
// readable.
import type { DocView } from './api';

export interface Known { hosts: string[]; addresses: string[]; users: string[]; folders: string[] }

/** What the open file knows; the log quotes these texts, and no pattern would find a host name. */
export function knownNames(doc: DocView | null): Known {
  const known: Known = { hosts: [], addresses: [], users: [], folders: [] };
  if (!doc) return known;
  for (const h of doc.hosts) {
    known.hosts.push(h.name);
    known.addresses.push(h.address);
    for (const f of h.forwards ?? []) known.addresses.push(f.bind, f.host ?? '');
  }
  for (const f of doc.folders) known.folders.push(f.name);
  for (const { fields } of [...doc.hosts, ...doc.folders]) {
    if (fields.username) known.users.push(fields.username);
    if (fields.domain) known.users.push(fields.domain);
  }
  return known;
}

/** Kind and pattern. The first group is what stands before the value and stays: WebKit older than
 *  16.4 does not know lookbehind, and one such pattern would stop the whole program there. */
const PATTERNS: [string, RegExp][] = [
  // An address with a scheme, before the path pattern would cut it.
  ['url', /()\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi],
  // Windows and network paths; a space is part of the path when a backslash follows it.
  ['path', /()(?:\b[A-Za-z]:\\|\\\\)(?:[^\\\r\n"]+\\)*[^\s"]*/g],
  // Unix paths; a space is part of the path when a slash follows it in the next word.
  ['path', /(^|[\s"'(=:,[])~?\/[^\s"]+(?: [^\s"/]+\/[^\s"]*)*/g],
  ['fingerprint', /()\b(?:SHA256|MD5):[A-Za-z0-9+/=:]+/g],
  ['user', /(\b(?:user|username|użytkownik|użytkownika|użytkownikiem) )[^\s;,)]+/gi],
  ['user', /()[^\s"'(<>@:]+(?=@[^\s@]+)/g],
  ['address', /()\b\d{1,3}(?:\.\d{1,3}){3}\b/g],
  // IPv6 and MAC addresses; a time has only two colons.
  ['address', /(^|[^\w:])(?=[0-9a-f:]*::|(?:[0-9a-f]{1,4}:){5})(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:%\w+)?(?![\w:])/gi],
  ['address', /()\b(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z]{2,}\b/gi],
];

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export function redact(text: string, known: Known): string {
  const markers = new Map<string, string>();
  const count: Record<string, number> = {};
  // A marker is wrapped in characters that no pattern matches, so that a later pattern leaves it.
  const marker = (kind: string, value: string) => {
    const key = value.toLowerCase();
    let m = markers.get(key);
    if (!m) {
      count[kind] = (count[kind] ?? 0) + 1;
      m = `<${kind}-${count[kind]}>`;
      markers.set(key, m);
    }
    return m;
  };
  const names: [string, string][] = (
    [['host', known.hosts], ['address', known.addresses], ['user', known.users], ['folder', known.folders]] as const
  ).flatMap(([kind, list]) => list.map((v): [string, string] => [kind, v.trim()]));
  const kinds = new Map<string, string>();
  for (const [kind, name] of names) if (name && !kinds.has(name.toLowerCase())) kinds.set(name.toLowerCase(), kind);
  // The longest first: "db" must not cut "db-backup" in half.
  const all = [...kinds.keys()].sort((a, b) => b.length - a.length);
  const own = all.length
    ? new RegExp(`(^|[^\\p{L}\\p{N}_])(?:${all.map(escape).join('|')})(?![\\p{L}\\p{N}_])`, 'giu')
    : null;

  /** Replaces the matches in the text outside the markers, without the first group. */
  const replaceIn = (line: string, pattern: RegExp, change: (value: string) => string) =>
    line.split(/(<[a-z]+-\d+>)/).map((part, i) => (i % 2 ? part
      : part.replace(pattern, (all: string, before: string) => before + change(all.slice(before.length))))).join('');

  return text.split('\n').map((line) => {
    // Paths and addresses first: a known name inside one would leave the rest of it uncovered.
    for (const [kind, pattern] of PATTERNS) {
      line = replaceIn(line, pattern, (v) => marker(kinds.get(v.toLowerCase()) ?? kind, v));
    }
    return own ? replaceIn(line, own, (v) => marker(kinds.get(v.toLowerCase())!, v)) : line;
  }).join('\n');
}
