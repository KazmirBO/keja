import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import { emptyFields, type FieldsIo, type FolderView } from './api';
import FieldsForm from './FieldsForm.svelte';

const folder = (patch: Partial<FieldsIo>): FolderView => ({ id: 'a', name: 'Servers', parent: null, fields: { ...emptyFields(), ...patch } } as FolderView);
const show = (section: 'login' | 'connection', own: Partial<FieldsIo>, inherited: Partial<FieldsIo>) =>
  render(FieldsForm, { props: { section, fields: { ...emptyFields(), ...own }, folders: [folder(inherited)], hosts: [], startFolder: 'a', protocol: 'ssh' } }).body;

describe('FieldsForm', () => {
  it('a removed password names the inherited one that takes its place', () => {
    const text = 'Password inherited from';
    expect(show('login', { has_password: true }, { has_password: true })).not.toContain(text);
    expect(show('login', { has_password: true, clear_password: true }, { has_password: true })).toContain(text);
    expect(show('login', { has_password: true, clear_password: true }, {})).not.toContain(text);
    expect(show('login', {}, { has_password: true })).toContain(text);
  });

  it('no own bastion is called inheriting only when there is something to inherit', () => {
    const option = (html: string) => /<select id="f-jump".*?<option[^>]*>([^<]*)/s.exec(html)?.[1];
    expect(option(show('connection', {}, { jump_host: 'gw' }))).toBe('Inherit');
    expect(option(show('connection', {}, {}))).toBe('None');
  });
});
