// Słownik angielski (wzorcowy). Każdy obszar interfejsu ma własny plik; klucze zaczynają się od
// nazwy obszaru, więc się nie nakładają.
import { common } from './common';
import { data } from './data';
import { hosts } from './hosts';
import { settings } from './settings';
import { shell } from './shell';
import { unlock } from './unlock';

export const en = { ...common, ...unlock, ...shell, ...hosts, ...data, ...settings };
