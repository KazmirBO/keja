// English dictionary (the reference). Each area of the interface has its own file; keys start with
// the area name, so they do not overlap.
import { common } from './common';
import { data } from './data';
import { hosts } from './hosts';
import { settings } from './settings';
import { shell } from './shell';
import { unlock } from './unlock';

export const en = { ...common, ...unlock, ...shell, ...hosts, ...data, ...settings };
