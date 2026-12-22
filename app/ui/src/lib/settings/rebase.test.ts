import { describe, expect, it } from 'vitest';
import type { Settings } from '../api';
import { rebaseSettings } from './rebase';

const settings = (over: Partial<Settings>) => ({ theme: 'dark', auto_lock_minutes: 0, shortcuts: {}, ...over }) as Settings;

describe('rebaseSettings', () => {
  it('takes merged values except for the fields changed in the window', () => {
    const opened = settings({});
    const edited = settings({ theme: 'light' });
    const now = settings({ theme: 'system', auto_lock_minutes: 15, shortcuts: { lock: 'Ctrl+L' } } as Partial<Settings>);
    expect(rebaseSettings(opened, edited, now)).toEqual({ ...now, theme: 'light' });
    expect(rebaseSettings(opened, opened, now)).toEqual(now);
  });
});
