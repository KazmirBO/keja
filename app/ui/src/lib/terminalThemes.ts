import type { ITheme } from '@xterm/xterm';
import { t } from './i18n/index.svelte';

// Labels are getters, so that a language change works without a reload.
export const SCHEMES: Record<string, string> = {
  get default() { return t('settings.scheme.default'); },
  get gray() { return t('settings.scheme.gray'); },
  get contrast() { return t('settings.scheme.contrast'); },
  get color() { return t('settings.scheme.color'); },
};

// ANSI palette in grayscale (interface without hue). Order: black, red, green, yellow, blue,
// magenta, cyan, white, then the bright variants. The shades differ in lightness, so that colors
// can be told apart without hue; red and green the most, because `git diff` and test results use
// them as a pair. Every shade except "black" has a contrast of at least 4.5:1 with the backgrounds
// of the default and the dimmed scheme (a test guards both rules). Dark background: light shades,
// "black" dark as in ordinary palettes.
export const GRAY_DARK = [
  '#1a1a1a', '#8c8c8c', '#c8c8c8', '#dcdcdc', '#969696', '#a8a8a8', '#bcbcbc', '#d0d0d0',
  '#868686', '#b0b0b0', '#f0f0f0', '#e6e6e6', '#a4a4a4', '#c4c4c4', '#dadada', '#f8f8f8',
];
// Light background: dark shades, also "white" and "brightWhite", which programs often use as
// ordinary text.
export const GRAY_LIGHT = [
  '#000000', '#6a6a6a', '#363636', '#2a2a2a', '#5e5e5e', '#505050', '#464646', '#6a6a6a',
  '#6e6e6e', '#565656', '#1e1e1e', '#242424', '#4c4c4c', '#404040', '#303030', '#606060',
];
/** Backgrounds of the dimmed scheme. */
export const DIM_BG = { dark: '#1c1c1c', light: '#f2f2f2' };

// Color scheme (user decision of 2026-12-02): hue only in the terminal contents, that is in what
// programs on the server print (ls, git diff, syntax highlighting); the interface stays monochrome.
// The colors are our own, not from a named theme. Each one except "black" on the dark background
// has a contrast of at least 4.5:1 with the terminal background from the tokens (`--terminal`),
// which a test guards.
export const COLOR_DARK = [
  '#2a2a2a', '#e5716f', '#82c785', '#dbbd62', '#76a7e6', '#c98fdc', '#5ec2c2', '#d6d6d6',
  '#7c7c7c', '#ff9693', '#a3e3a4', '#f2d47d', '#9cc2f7', '#e0adf0', '#88dcdc', '#f7f7f7',
];
// Light background: "white" and "brightWhite" are dark gray, because programs use them as ordinary
// text.
export const COLOR_LIGHT = [
  '#000000', '#b02b2b', '#256f25', '#7f5d00', '#2453a3', '#86359c', '#1b6a6a', '#555555',
  '#626262', '#c03535', '#2b7a2b', '#8a6600', '#2c5fb5', '#9440ab', '#207575', '#3a3a3a',
];

function ansi(palette: string[]): ITheme {
  const [black, red, green, yellow, blue, magenta, cyan, white, brightBlack, brightRed, brightGreen, brightYellow,
    brightBlue, brightMagenta, brightCyan, brightWhite] = palette;
  return {
    black, red, green, yellow, blue, magenta, cyan, white, brightBlack, brightRed, brightGreen, brightYellow,
    brightBlue, brightMagenta, brightCyan, brightWhite,
  };
}

/** xterm.js theme for a scheme; background and text colors come from the interface tokens. */
export function terminalTheme(scheme: string, css: CSSStyleDeclaration): ITheme {
  const c = (n: string) => css.getPropertyValue(n).trim();
  const light = document.documentElement.dataset.theme === 'light';
  const palette = ansi(light ? GRAY_LIGHT : GRAY_DARK);
  const base: ITheme = {
    background: c('--terminal'), foreground: c('--text'), cursor: c('--accent'), selectionBackground: c('--border-strong'),
    ...palette,
  };
  if (scheme === 'color') {
    return { ...base, ...ansi(light ? COLOR_LIGHT : COLOR_DARK) };
  }
  if (scheme === 'gray') {
    // Dimmed: lower contrast of background and text, for long work.
    return { ...base, background: light ? DIM_BG.light : DIM_BG.dark, foreground: light ? '#3a3a3a' : '#b4b4b4' };
  }
  if (scheme === 'contrast') {
    return {
      ...base,
      background: light ? '#ffffff' : '#000000', foreground: light ? '#000000' : '#ffffff',
      cursor: light ? '#000000' : '#ffffff', selectionBackground: light ? '#bdbdbd' : '#555555',
      white: light ? '#000000' : '#ffffff', brightWhite: light ? '#000000' : '#ffffff',
    };
  }
  return base;
}
