import { t } from '../i18n/index.svelte';

export type SettingsCategory = 'appearance' | 'terminal' | 'rdp' | 'sessions' | 'security' | 'sync' | 'transfer' | 'snippets' | 'shortcuts' | 'tools';

export const CATEGORIES: { id: SettingsCategory; label: string; icon: string }[] = [
  { id: 'appearance', get label() { return t('settings.category.appearance'); }, icon: 'eye' },
  { id: 'terminal', get label() { return t('settings.category.terminal'); }, icon: 'terminal' },
  { id: 'rdp', get label() { return t('settings.category.rdp'); }, icon: 'monitors' },
  { id: 'sessions', get label() { return t('settings.category.sessions'); }, icon: 'plug' },
  { id: 'security', get label() { return t('settings.category.security'); }, icon: 'shield' },
  { id: 'sync', get label() { return t('settings.category.sync'); }, icon: 'sync' },
  { id: 'transfer', get label() { return t('settings.category.transfer'); }, icon: 'download' },
  { id: 'snippets', get label() { return t('settings.category.snippets'); }, icon: 'clipboard' },
  { id: 'shortcuts', get label() { return t('settings.category.shortcuts'); }, icon: 'keyboard' },
  { id: 'tools', get label() { return t('settings.category.tools'); }, icon: 'more' },
];
