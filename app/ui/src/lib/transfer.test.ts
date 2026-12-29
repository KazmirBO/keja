import { describe, expect, it } from 'vitest';
import { emptyFields, type FolderView } from './api';
import { setLanguage } from './i18n/index.svelte';
import { PARTS, defaultParts, exportPasswordError, exportText, folderChoices, importFormat, inheritedAbove, partsForExisting, reportText, summaryText, trustNotes, type ImportReport, type Parts } from './transfer';

// The expected texts here are in Polish (also the Polish plural forms), and the default language is
// English.
setLanguage('pl');

const all = (v: boolean): Parts => Object.fromEntries(PARTS.map((p) => [p.id, v])) as Parts;
const folder = (id: string, name: string, parent: string | null): FolderView => ({ id, name, parent, fields: emptyFields() });

describe('defaultParts', () => {
  it('unchecks passwords, keys and key paths', () => {
    const d = defaultParts();
    expect(d.passwords).toBe(false);
    expect(d.ssh_keys).toBe(false);
    expect(d.key_paths).toBe(false);
    expect(d.usernames && d.options && d.route && d.rdp_auth && d.login_command && d.notes && d.trusted_keys).toBe(true);
  });
  it('on import does not check a category the file does not have', () => {
    const d = defaultParts({ ...all(false), usernames: true, passwords: true });
    expect(d).toEqual({ ...all(false), usernames: true });
  });
  it('on import the command after login, RDP sign-in and trusted keys have to be checked by hand', () => {
    const d = defaultParts(all(true));
    expect(d).toEqual({ ...all(false), usernames: true, options: true, route: true, notes: true });
  });
  it('the way to the server is unchecked when the import updates hosts already on the list', () => {
    const start = { ...defaultParts(all(true)), usernames: false };
    const update = partsForExisting(start, all(true), 'update');
    expect(update).toEqual({ ...start, route: false });
    expect(partsForExisting(update, all(true), 'skip')).toEqual(start);
    expect(partsForExisting(update, all(false), 'skip').route).toBe(false);
  });
  it('says that the way to the server in an update concerns only the items already on the list', () => {
    const labelled = PARTS.filter((p) => p.updateLabel);
    expect(labelled.map((p) => p.id)).toEqual(PARTS.filter((p) => p.update).map((p) => p.id));
    expect(labelled[0].updateLabel).toMatch('nowe hosty zawsze dostają je z pliku');
  });
  it('warns only about what the file has', () => {
    expect(trustNotes(all(false), 'update')).toEqual([]);
    expect(trustNotes({ ...all(false), route: true }, 'skip')).toEqual([]);
    expect(trustNotes({ ...all(false), route: true }, 'update')).toHaveLength(1);
    expect(trustNotes({ ...all(false), rdp_auth: true }, 'skip')[0]).toMatch('KDC');
    expect(trustNotes(all(true), 'skip')).toHaveLength(3);
  });
  it('covers every category exactly once', () => {
    expect(new Set(PARTS.map((p) => p.id)).size).toBe(PARTS.length);
    expect(Object.keys(defaultParts()).sort()).toEqual(PARTS.map((p) => p.id).sort());
  });
});

describe('folderChoices', () => {
  it('gives full paths sorted in Polish order', () => {
    const out = folderChoices([folder('b', 'Żuraw', null), folder('a', 'Company', null), folder('c', 'Production', 'a')]);
    expect(out.map((o) => o.label)).toEqual(['Company', 'Company / Production', 'Żuraw']);
    expect(out[1].id).toBe('c');
  });
  it('does not loop on a folder cycle', () => {
    const out = folderChoices([folder('a', 'A', 'b'), folder('b', 'B', 'a')]);
    expect(out.map((o) => o.label).sort()).toEqual(['A / B', 'B / A']);
  });
});

describe('inheritedAbove', () => {
  const withFields = (f: FolderView, fields: Partial<FolderView['fields']>): FolderView => ({ ...f, fields: { ...f.fields, ...fields } });
  const tree = [
    withFields(folder('top', 'Top', null), { username: 'admin', port: 2222, has_password: true, ssh_legacy: false }),
    withFields(folder('mid', 'Mid', 'top'), { jump_host: 'gw' }),
    withFields(folder('leaf', 'Leaf', 'mid'), { port: 22 }),
  ];
  it('names the chosen categories set above the exported folder', () => {
    expect(inheritedAbove(tree, 'leaf', all(true))).toEqual(['usernames', 'passwords', 'route']);
    expect(inheritedAbove(tree, 'mid', all(true))).toEqual(['usernames', 'passwords', 'options', 'route']);
    expect(inheritedAbove(tree, 'leaf', { ...all(true), passwords: false })).toEqual(['usernames', 'route']);
  });
  it('is empty for the whole list, a top folder and folders without settings above', () => {
    expect(inheritedAbove(tree, null, all(true))).toEqual([]);
    expect(inheritedAbove(tree, 'top', all(true))).toEqual([]);
    expect(inheritedAbove([folder('a', 'A', null), folder('b', 'B', 'a')], 'b', all(true))).toEqual([]);
    expect(inheritedAbove([folder('a', 'A', 'b'), folder('b', 'B', 'a')], 'b', all(true))).toEqual([]);
  });
});

describe('importFormat', () => {
  it('recognizes a CSV list by the extension, regardless of case', () => {
    expect(importFormat('servers.csv')).toBe('csv');
    expect(importFormat('SERVERS.CSV ')).toBe('csv');
    expect(importFormat('hosts.mrmx')).toBe('mrmx');
    expect(importFormat('list.csv.mrmx')).toBe('mrmx');
    expect(importFormat('no-extension')).toBe('mrmx');
  });

  it('recognizes a CSV list by its header', () => {
    const of = (s: string) => importFormat('servers.txt', new TextEncoder().encode(s));
    expect(of('name,address,protocol\na,a.example,ssh')).toBe('csv');
    expect(of('\ufeff\r\n"Nazwa"; "Adres"; Protokół\r\n')).toBe('csv');
    expect(of('sep=;\nname;host;protocol\n')).toBe('csv');
    expect(of('Host name address\n  User a,b\n')).toBe('ssh_config');
    expect(of('# name, address\nHost web\n')).toBe('ssh_config');
    expect(of('')).toBe('ssh_config');
  });

  it('recognizes files of other programs by their content', () => {
    const bytes = (s: string) => new TextEncoder().encode(s);
    const utf16 = (s: string) => new Uint8Array([0xff, 0xfe, ...Array.from(s).flatMap((c) => [c.charCodeAt(0), 0])]);
    expect(importFormat('export', bytes('MRMX\x01...'))).toBe('mrmx');
    expect(importFormat('hosts.mrmx', bytes('garbage'))).toBe('mrmx');
    expect(importFormat('list.csv', bytes('name,address,protocol'))).toBe('csv');
    expect(importFormat('config', bytes('Host db\n  HostName 10.0.0.5\n'))).toBe('ssh_config');
    expect(importFormat('confCons.xml', bytes('<?xml version="1.0"?>'))).toBe('mremoteng');
    expect(importFormat('backup', bytes('<?xml version="1.0"?>\n<mrng:Connections xmlns:mrng="x" Name="Connections">'))).toBe('mremoteng');
    expect(importFormat('server.RDP', bytes('anything'))).toBe('rdp');
    expect(importFormat('saved', utf16('screen mode id:i:2\r\nfull address:s:srv\r\n'))).toBe('rdp');
  });
});

describe('exportPasswordError', () => {
  it('requires 8 characters and a match', () => {
    expect(exportPasswordError('short-1', 'short-1')).toMatch('co najmniej 8');
    expect(exportPasswordError('long-enough', 'other-value')).toMatch('nie są takie same');
    expect(exportPasswordError('zażółć-1', 'zażółć-1')).toBeNull();
  });
});

describe('texts', () => {
  it('export', () => {
    expect(exportText({ path: '/x', folders: 1, hosts: 2, trusted_keys: 0 })).toBe('Zapisano 2 hosty i 1 katalog.');
    expect(exportText({ path: '/x', folders: 5, hosts: 12, trusted_keys: 3 })).toBe('Zapisano 12 hostów i 5 katalogów, zaufane klucze: 3.');
  });
  it('import preview', () => {
    const parts = all(false);
    expect(summaryText({ parts, folders_new: 3, folders_existing: 0, hosts_new: 12, hosts_existing: 0, trusted_new: 0, inherit_password: [], inherit_password_total: 0 }))
      .toBe('W pliku: 12 hostów i 3 katalogi.');
    expect(summaryText({ parts: { ...parts, trusted_keys: true }, folders_new: 1, folders_existing: 2, hosts_new: 10, hosts_existing: 2, trusted_new: 5, inherit_password: [], inherit_password_total: 0 }))
      .toBe('W pliku: 12 hostów (10 nowych, 2 już masz) i 3 katalogi (1 nowy, 2 już masz). Zaufane klucze do dodania: 5.');
  });
  it('import result', () => {
    const none: ImportReport = { folders_added: 0, folders_updated: 0, hosts_added: 0, hosts_updated: 0, unchanged: 0, trusted_added: 0, trusted_conflicts: 0, jumps_dropped: 0, secrets_cleared: 0, addresses_kept: 0, forwards_disabled: 0, bastions_moved: 0, inherit_password: [], inherit_password_total: 0 };
    expect(reportText(none)).toBe('Plik nie wniósł żadnych zmian.');
    expect(reportText({ ...none, hosts_added: 2, folders_added: 1 })).toBe('Dodano 2 hosty i 1 katalog.');
    expect(reportText({ ...none, hosts_updated: 1, unchanged: 4, trusted_added: 2, trusted_conflicts: 1, jumps_dropped: 1 }))
      .toBe('Zaktualizowano 1 host i 0 katalogów. Bez zmian: 4. Dodano zaufane klucze: 2. Pominięto zaufane klucze: 1 (masz już dla tych hostów inny zaufany klucz). Pominięto odwołania do bastionów, których nie ma na liście: 1.');
    expect(reportText({ ...none, hosts_updated: 1, secrets_cleared: 1 }))
      .toBe('Zaktualizowano 1 host i 0 katalogów. Hosty, którym plik zmienił adres albo protokół: 1. Ich zapisane hasła, klucze i ustawienia logowania RDP usunięto, żeby nie trafiły do innego serwera.');
    expect(reportText({ ...none, unchanged: 1, addresses_kept: 1 }))
      .toBe('Bez zmian: 1. Hosty, które zostały przy dotychczasowym adresie i protokole, bo używają hasła albo klucza z lokalnego katalogu lub ustawień domyślnych: 1. Jeśli nowy adres z pliku jest właściwy, zmień go ręcznie.');
    expect(reportText({ ...none, hosts_updated: 1, bastions_moved: 1 }))
      .toBe('Zaktualizowano 1 host i 0 katalogów. Bastiony, których adres zmienił plik: 1. Hosty za nimi łączą się teraz przez nowy adres, więc go sprawdź.');
  });
});
