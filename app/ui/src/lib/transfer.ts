// Export and import of hosts: data categories, summary texts and form checks.
import type { FolderView, Id } from './api';
import { t, tn } from './i18n/index.svelte';
import { compareText } from './tree';

export type PartId =
  | 'usernames' | 'passwords' | 'ssh_keys' | 'key_paths' | 'options' | 'rdp_auth' | 'login_command' | 'notes' | 'trusted_keys';
/** Data categories; the same as `model::transfer::Parts` in the backend. */
export type Parts = Record<PartId, boolean>;

export interface ImportSummary {
  /** Categories present in the file. */
  parts: Parts;
  folders_new: number; folders_existing: number;
  hosts_new: number; hosts_existing: number;
  trusted_new: number;
  /** Entries of a file from another program that cannot be imported (other protocols, patterns). */
  skipped?: number;
}
export interface ImportReport {
  folders_added: number; folders_updated: number;
  hosts_added: number; hosts_updated: number;
  unchanged: number;
  trusted_added: number; trusted_conflicts: number;
  jumps_dropped: number;
  /** Hosts whose address or protocol the file changed, so they lost the local password and key. */
  secrets_cleared: number;
  /** Hosts whose address or protocol the file wanted to change, but they inherit a local password or
   *  key. */
  addresses_kept: number;
}
export interface ExportDone { path: string; folders: number; hosts: number; trusted_keys: number }

/** Kind of import file: an encrypted export file, a plain list of hosts in CSV, or a file of
 *  another program (OpenSSH client configuration, mRemoteNG connections, Remote Desktop). */
export type ImportFormat = 'mrmx' | 'csv' | 'ssh_config' | 'mremoteng' | 'rdp';

/** Beginning of the file as text (UTF-8, or UTF-16 with a byte order mark), for recognizing it. */
function head(data: Uint8Array): string {
  const part = data.subarray(0, 4096);
  if (part[0] === 0xff && part[1] === 0xfe) return new TextDecoder('utf-16le').decode(part);
  if (part[0] === 0xfe && part[1] === 0xff) return new TextDecoder('utf-16be').decode(part);
  return new TextDecoder('utf-8').decode(part);
}

/**
 * Kind of file from its content and name. An export file starts with its marker (`MRMX`); an
 * mRemoteNG file is XML with the `Connections` element; an `.rdp` file has `full address:s:`; a
 * `.csv` file is a list of hosts; anything else is taken as an OpenSSH client configuration (the
 * file usually has no extension, `~/.ssh/config`). An unknown file named `.mrmx` stays an export
 * file, so the password question explains the error.
 */
export function importFormat(fileName: string, data?: Uint8Array): ImportFormat {
  const name = fileName.trim();
  if (data && data.length >= 4 && String.fromCharCode(...data.subarray(0, 4)) === 'MRMX') return 'mrmx';
  if (/\.mrmx$/i.test(name)) return 'mrmx';
  if (/\.csv$/i.test(name)) return 'csv';
  const text = data ? head(data) : '';
  if (/\.rdp$/i.test(name) || /^\s*full address:s:/im.test(text)) return 'rdp';
  if (/\.xml$/i.test(name) || /<(?:[\w-]+:)?Connections[\s>]/.test(text)) return 'mremoteng';
  return data ? 'ssh_config' : 'mrmx';
}

/** Text of a backend error without the code that asks for the mRemoteNG master password. */
export const MRNG_PASSWORD = 'MRNG_PASSWORD:';

/** Largest import file (like `MAX_IMPORT_FILE` in the backend). */
export const MAX_IMPORT_FILE = 4 * 1024 * 1024;

/**
 * Categories in display order. `secret` is data that is always unchecked by default. `trust` is data
 * unchecked by default on import: a command from the file would run on the server after connecting,
 * a trusted key from the file turns off the host key question, and the RDP sign-in settings could
 * point Kerberos at a KDC of the file's author or hand a server the user's card or security key, so
 * they are taken deliberately.
 */
export const PARTS: { id: PartId; label: string; secret?: boolean; trust?: boolean }[] = [
  { id: 'usernames', get label() { return t('data.transfer.part_usernames'); } },
  { id: 'passwords', get label() { return t('data.transfer.part_passwords'); }, secret: true },
  { id: 'ssh_keys', get label() { return t('data.transfer.part_ssh_keys'); }, secret: true },
  { id: 'key_paths', get label() { return t('data.transfer.part_key_paths'); }, secret: true },
  { id: 'options', get label() { return t('data.transfer.part_options'); } },
  { id: 'rdp_auth', get label() { return t('data.transfer.part_rdp_auth'); }, trust: true },
  { id: 'login_command', get label() { return t('data.transfer.part_login_command'); }, trust: true },
  { id: 'notes', get label() { return t('data.transfer.part_notes'); } },
  { id: 'trusted_keys', get label() { return t('data.transfer.part_trusted_keys'); }, trust: true },
];

/**
 * Default selection. Export (no argument): everything except passwords, keys and key paths. Import
 * (`available` are the categories present in the file): the same, but without the command after
 * login and trusted keys, and never a category the file does not have.
 */
export function defaultParts(available?: Parts): Parts {
  const out = {} as Parts;
  for (const p of PARTS) out[p.id] = !p.secret && (available ? available[p.id] && !p.trust : true);
  return out;
}

/** Folders for choosing the export scope: full path of names, sorted. */
export function folderChoices(folders: FolderView[]): { id: Id; label: string }[] {
  const byId = new Map(folders.map((f) => [f.id, f]));
  const path = (f: FolderView): string => {
    const names: string[] = [];
    const seen = new Set<Id>();
    for (let cur: FolderView | undefined = f; cur && !seen.has(cur.id); cur = cur.parent ? byId.get(cur.parent) : undefined) {
      seen.add(cur.id);
      names.unshift(cur.name);
    }
    return names.join(' / ');
  };
  return folders.map((f) => ({ id: f.id, label: path(f) })).sort((a, b) => compareText(a.label, b.label));
}

/** Password of the export file: at least 8 characters, the same twice. */
export function exportPasswordError(pw: string, pw2: string): string | null {
  if ([...pw].length < 8) return t('data.transfer.password_short');
  if (pw !== pw2) return t('data.transfer.password_mismatch');
  return null;
}

const hosts = (n: number) => tn('data.count.hosts', n);
const folders = (n: number) => tn('data.count.folders', n);
const fresh = (n: number) => tn('data.count.fresh', n);

/** One sentence about what the export saved. */
export function exportText(d: ExportDone): string {
  const p = { hosts: hosts(d.hosts), folders: folders(d.folders) };
  return d.trusted_keys ? t('data.transfer.export_saved_keys', { ...p, keys: d.trusted_keys }) : t('data.transfer.export_saved', p);
}

/** Import preview: what is in the file and how much of it you already have. */
export function summaryText(s: ImportSummary): string {
  const h = s.hosts_new + s.hosts_existing;
  const f = s.folders_new + s.folders_existing;
  const part = (total: string, n: number, existing: number) =>
    existing ? t('data.transfer.part_existing', { total, fresh: fresh(n), existing }) : total;
  const p = { hosts: part(hosts(h), s.hosts_new, s.hosts_existing), folders: part(folders(f), s.folders_new, s.folders_existing) };
  return s.parts.trusted_keys ? t('data.transfer.summary_trusted', { ...p, trusted: s.trusted_new }) : t('data.transfer.summary', p);
}

/** Import result in sentences; skips what was not there. */
export function reportText(r: ImportReport): string {
  const out: string[] = [];
  if (r.hosts_added || r.folders_added) out.push(t('data.transfer.report_added', { hosts: hosts(r.hosts_added), folders: folders(r.folders_added) }));
  if (r.hosts_updated || r.folders_updated) out.push(t('data.transfer.report_updated', { hosts: hosts(r.hosts_updated), folders: folders(r.folders_updated) }));
  if (r.unchanged) out.push(t('data.transfer.report_unchanged', { n: r.unchanged }));
  if (r.trusted_added) out.push(t('data.transfer.report_trusted_added', { n: r.trusted_added }));
  if (r.trusted_conflicts) out.push(t('data.transfer.report_trusted_conflicts', { n: r.trusted_conflicts }));
  if (r.jumps_dropped) out.push(t('data.transfer.report_jumps_dropped', { n: r.jumps_dropped }));
  if (r.secrets_cleared) out.push(t('data.transfer.report_secrets_cleared', { n: r.secrets_cleared }));
  if (r.addresses_kept) out.push(t('data.transfer.report_addresses_kept', { n: r.addresses_kept }));
  return out.length ? out.join(' ') : t('data.transfer.report_nothing');
}
