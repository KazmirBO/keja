import type { Settings } from '../api';

/**
 * Settings edited in an open window when the saved ones change underneath: a field changed in the
 * window (against `opened`) stays, every other one comes from `now`.
 */
export function rebaseSettings(opened: Settings, edited: Settings, now: Settings): Settings {
  const out = { ...now };
  for (const key of Object.keys(edited) as (keyof Settings)[]) {
    if (JSON.stringify(edited[key]) !== JSON.stringify(opened[key])) Object.assign(out, { [key]: edited[key] });
  }
  return out;
}
