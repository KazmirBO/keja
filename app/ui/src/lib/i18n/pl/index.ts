// Polish dictionary. The `Translation` type enforces the same keys as in the English dictionary: a
// missing or extra key is a compile error in this file.
import type { Translation } from '../types';
import { common } from './common';
import { data } from './data';
import { hosts } from './hosts';
import { settings } from './settings';
import { shell } from './shell';
import { unlock } from './unlock';

export const pl: Translation = { ...common, ...unlock, ...shell, ...hosts, ...data, ...settings };
