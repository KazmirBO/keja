// Słownik polski. Typ `Translation` wymusza te same klucze co w słowniku angielskim: brakujący
// albo nadmiarowy klucz jest błędem kompilacji w tym pliku.
import type { Translation } from '../types';
import { common } from './common';
import { data } from './data';
import { hosts } from './hosts';
import { settings } from './settings';
import { shell } from './shell';
import { unlock } from './unlock';

export const pl: Translation = { ...common, ...unlock, ...shell, ...hosts, ...data, ...settings };
