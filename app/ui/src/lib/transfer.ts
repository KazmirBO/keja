// Export and import of hosts: data categories, summary texts and form checks.
import type { FieldsIo, FolderView, Id } from './api';
import { t, tn } from './i18n/index.svelte';
import { compareText } from './tree';

export type PartId =
  | 'usernames' | 'passwords' | 'ssh_keys' | 'key_paths' | 'options' | 'route' | 'rdp_auth' | 'login_command' | 'notes' | 'trusted_keys';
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
  /** Hosts of an `ssh_config` whose bastion or connection command does not come over in full. */
  jumps_lost?: number;
  /** Hosts of an mRemoteNG file without a password that will get the one of their folder. */
  password_from_folder?: number;
  /** New hosts that will sign in with a saved local password (the first ones) and their number. */
  inherit_password: InheritingHost[];
  inherit_password_total: number;
}
/** A host that uses a password saved on a local folder or in the default settings. */
export interface InheritingHost { name: string; address: string }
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
  /** Hosts whose port forwards were switched off, because the file changed the address. */
  forwards_disabled: number;
  /** Hosts used as a bastion whose address the file changed. */
  bastions_moved: number;
  /** Hosts that now sign in with a saved local password, added or moved by the file (the first
   *  ones), and their number. */
  inherit_password: InheritingHost[];
  inherit_password_total: number;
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
 * `.csv` file or one with a header of such a list is a list of hosts; anything else is taken as an OpenSSH client configuration (the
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
  if (listHeader(text)) return 'csv';
  return data ? 'ssh_config' : 'mrmx';
}

/** The text starts with the header of a CSV list of hosts (the columns `model::csv` looks for),
 *  possibly after a line `sep=;`. */
function listHeader(text: string): boolean {
  const lines = text.split(/[\r\n]+/).filter((l) => l.trim());
  const header = /^sep=[,;\t]/i.test(lines[0] ?? '') ? lines[1] : lines[0];
  const cells = (header ?? '').split(/[,;\t]/).map((c) => c.trim().replace(/^"(.*)"$/, '$1').trim().toLowerCase());
  const has = (...names: string[]) => names.some((n) => cells.includes(n));
  return has('name', 'nazwa') && has('address', 'adres', 'host');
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
 * they are taken deliberately. `update` is data unchecked by default only when the import updates
 * hosts that are already on the list: for a new host it comes together with the address, but for a
 * known one it would lead the saved password another way. With an update such a category concerns
 * only the items already on the list (`updateLabel` says so); new hosts always get it from the file.
 */
export const PARTS: { id: PartId; label: string; updateLabel?: string; secret?: boolean; trust?: boolean; update?: boolean }[] = [
  { id: 'usernames', get label() { return t('data.transfer.part_usernames'); } },
  { id: 'passwords', get label() { return t('data.transfer.part_passwords'); }, secret: true },
  { id: 'ssh_keys', get label() { return t('data.transfer.part_ssh_keys'); }, secret: true },
  { id: 'key_paths', get label() { return t('data.transfer.part_key_paths'); }, secret: true },
  { id: 'options', get label() { return t('data.transfer.part_options'); } },
  { id: 'route', get label() { return t('data.transfer.part_route'); }, get updateLabel() { return t('data.transfer.part_route_update'); }, update: true },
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

/** Selection after the choice between skipping and updating the existing items changed. */
export function partsForExisting(parts: Parts, available: Parts, existing: 'skip' | 'update'): Parts {
  const out = { ...parts };
  for (const p of PARTS) if (p.update) out[p.id] = available[p.id] && existing === 'skip';
  return out;
}

/** Reasons to be careful with the categories of the file, for the note under the selection. */
export function trustNotes(available: Parts, existing: 'skip' | 'update'): string[] {
  const out: string[] = [];
  if (available.route && existing === 'update') out.push(t('data.transfer_panel.trust_route'));
  if (available.rdp_auth) out.push(t('data.transfer_panel.trust_rdp_auth'));
  if (available.login_command) out.push(t('data.transfer_panel.trust_login_command'));
  if (available.trusted_keys) out.push(t('data.transfer_panel.trust_trusted_keys'));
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

/** Category of every setting a folder can have; the same split as `mix` in the backend. `null` is
 *  not a setting (a description of the key, input only). */
const FIELD_PART: Record<keyof FieldsIo, PartId | null> = {
  port: 'options', username: 'usernames', domain: 'usernames', jump_host: 'route',
  terminal_scheme: 'options', rdp_multimon: 'options', rdp_kerberos: 'rdp_auth', rdp_kdc: 'rdp_auth',
  rdp_profile: 'options', rdp_webauthn: 'rdp_auth', rdp_audio: 'options', rdp_clipboard: 'options',
  rdp_scale: 'options', rdp_smartcard: 'rdp_auth', has_password: 'passwords', ssh_key_path: 'key_paths',
  ssh_term: 'options', ssh_legacy: 'route', has_ssh_key: 'ssh_keys', terminal_font_size: 'options',
  ssh_login_command: 'login_command', cli_port: 'options', cli_shell: 'options', ftp_plain: 'route',
  password: null, clear_password: null, ssh_key_algorithm: null, ssh_key_fingerprint: null, ssh_key: null,
  ssh_key_passphrase: null, clear_ssh_key: null,
};

/**
 * Chosen categories in which the folders above `scope` have settings that its hosts inherit. An
 * export of one folder does not have those folders, so the recipient's hosts come without these
 * settings.
 */
export function inheritedAbove(folders: FolderView[], scope: Id | null, parts: Parts): PartId[] {
  const byId = new Map(folders.map((f) => [f.id, f]));
  const start = scope ? byId.get(scope) : undefined;
  const keys = (Object.keys(FIELD_PART) as (keyof FieldsIo)[]).filter((k) => FIELD_PART[k]);
  // `has_password` and `has_ssh_key` are `false` when unset, the other fields `null`; an own `false`
  // of the other fields is a setting.
  const isSet = (f: FolderView, k: keyof FieldsIo) => (k.startsWith('has_') ? f.fields[k] === true : f.fields[k] != null);
  const found = new Set<PartId>();
  const seen = new Set<Id>();
  for (let cur = start; cur && !seen.has(cur.id); cur = cur.parent ? byId.get(cur.parent) : undefined) {
    seen.add(cur.id);
    if (cur === start) continue;
    for (const k of keys) if (isSet(cur, k) && !isSet(start!, k)) found.add(FIELD_PART[k]!);
  }
  return PARTS.map((p) => p.id).filter((id) => found.has(id) && parts[id]);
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
  if (r.forwards_disabled) out.push(t('data.transfer.report_forwards_disabled', { n: r.forwards_disabled }));
  if (r.bastions_moved) out.push(t('data.transfer.report_bastions_moved', { n: r.bastions_moved }));
  return out.length ? out.join(' ') : t('data.transfer.report_nothing');
}
