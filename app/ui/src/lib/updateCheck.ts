// Checking whether there is a newer release of the program on GitHub. The check itself downloads
// nothing; after a click the backend downloads and installs the package (`UpdateDialog.svelte`).

/** List of releases in the GitHub API (the repository is public, so without authentication). The
 *  largest page: a stable release may lie behind many pre-releases. */
export const RELEASES_API = 'https://api.github.com/repos/KazmirBO/keja/releases?per_page=100';
/** Releases page for a human; the backend opens the same address (`open_releases_page`). */
export const RELEASES_URL = 'https://github.com/KazmirBO/keja/releases';

export interface Release { tag_name: string; prerelease: boolean; draft: boolean }
interface Version { core: [number, number, number]; pre: string[] }

/** Parses a number `1.2.3` or `1.2.3-rc1` (also with a leading `v`); other strings give null. */
export function parseVersion(text: string): Version | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(text.trim());
  if (!m) return null;
  return { core: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] ? m[4].split('.') : [] };
}

/** A part like `rc10`: text ending with a number (the prefix does not end with a digit). */
const TEXT_NUMBER = /^(.*\D)(\d+)$/;

/**
 * Version order as in SemVer: a negative number when `a` is older. A pre-release is older than the
 * release with the same number; suffix parts are compared in turn, numeric ones as numbers, and
 * numeric before textual. Deviation from SemVer: parts with the same text and a number at the end are
 * compared by the number, because release tags have the form `rc10`, not `rc.10` (as text `rc10`
 * would be older than `rc9`).
 */
export function compareVersions(a: Version, b: Version): number {
  for (let i = 0; i < 3; i++) if (a.core[i] !== b.core[i]) return a.core[i] - b.core[i];
  if (!a.pre.length || !b.pre.length) return (a.pre.length ? 0 : 1) - (b.pre.length ? 0 : 1);
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i], y = b.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx && ny) return Number(x) - Number(y);
    if (nx !== ny) return nx ? -1 : 1;
    const tx = TEXT_NUMBER.exec(x), ty = TEXT_NUMBER.exec(y);
    if (tx && ty && tx[1] === ty[1] && Number(tx[2]) !== Number(ty[2])) return Number(tx[2]) - Number(ty[2]);
    return x < y ? -1 : 1;
  }
  return 0;
}

/**
 * The newest release newer than the version in use, or null. Pre-releases count only when they are
 * turned on in the settings (`includePre`), also for someone who runs a pre-release: with the option
 * off such a user hears only about stable releases newer than theirs (#54). Drafts and tags that are
 * not a version number are skipped.
 */
export function newerVersion(current: string, releases: Release[], includePre = false): string | null {
  const mine = parseVersion(current);
  if (!mine) return null;
  const wantPre = includePre;
  let best: { text: string; v: Version } | null = null;
  for (const r of releases) {
    if (!r || r.draft || typeof r.tag_name !== 'string') continue;
    if (r.prerelease && !wantPre) continue;
    const v = parseVersion(r.tag_name);
    if (!v || (v.pre.length > 0 && !wantPre)) continue;
    if (compareVersions(v, mine) <= 0) continue;
    if (!best || compareVersions(v, best.v) > 0) best = { text: r.tag_name.replace(/^v/, ''), v };
  }
  return best?.text ?? null;
}

/**
 * What stays of a version offered before when pre-releases are turned off (`includePre`): a
 * pre-release goes away.
 */
export function stillOffered(version: string | null, includePre: boolean): string | null {
  if (!version || includePre) return version;
  return parseVersion(version)?.pre.length ? null : version;
}

/**
 * Result of the check: a newer version, no newer one or an error (network, rate limit, bad
 * response).
 */
export type UpdateResult = { status: 'newer'; version: string } | { status: 'current' } | { status: 'error' };

/**
 * Asks GitHub for releases and tells no newer version apart from an error (for the manual check).
 */
export async function fetchUpdate(
  current: string, includePre = false, fetchFn: typeof fetch = fetch, timeoutMs = 10_000,
): Promise<UpdateResult> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetchFn(RELEASES_API, { headers: { Accept: 'application/vnd.github+json' }, signal: ctl.signal });
    if (!res.ok) return { status: 'error' };
    const list: unknown = await res.json();
    if (!Array.isArray(list)) return { status: 'error' };
    const version = newerVersion(current, list as Release[], includePre);
    return version ? { status: 'newer', version } : { status: 'current' };
  } catch {
    return { status: 'error' };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Asks GitHub for releases and returns the number of a newer version or null. A network error gives
 * null too.
 */
export async function checkForUpdate(
  current: string, fetchFn: typeof fetch = fetch, timeoutMs = 10_000, includePre = false,
): Promise<string | null> {
  const r = await fetchUpdate(current, includePre, fetchFn, timeoutMs);
  return r.status === 'newer' ? r.version : null;
}
