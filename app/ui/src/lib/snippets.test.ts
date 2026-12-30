import { describe, expect, it } from 'vitest';
import { filterSnippets, hasControlChars, previewText, snippetSend, targetTabs, textTabs } from './snippets';

const tabs = [
  { id: 'a', protocol: 'ssh', live: true },
  { id: 'b', protocol: 'ssh', live: false },
  { id: 'c', protocol: 'rdp', live: true },
  { id: 'd', protocol: 'ssh', files: true, live: true },
  { id: 'e', protocol: 'ssh', live: true },
];

describe('snippet targets', () => {
  it('only connected terminals take text', () => {
    expect(textTabs(tabs).map((t) => t.id)).toEqual(['a', 'e']);
  });

  it('the tab, the panes or the chosen sessions', () => {
    expect(targetTabs('tab', tabs, 'a', [], new Set())).toEqual(['a']);
    expect(targetTabs('tab', tabs, 'c', [], new Set())).toEqual([]);
    expect(targetTabs('panes', tabs, 'a', ['e', 'c', 'a'], new Set())).toEqual(['a', 'e']);
    expect(targetTabs('chosen', tabs, 'a', [], new Set(['e', 'b', 'd']))).toEqual(['e']);
  });
});

describe('what goes to the terminal', () => {
  it('line ends become Enter and one final line end is dropped before Enter', () => {
    expect(snippetSend('ls -l\ncd /tmp\n', true)).toEqual({ mode: 'paste', data: 'ls -l\rcd /tmp', enter: true });
    expect(snippetSend('ls\r\n', false)).toEqual({ mode: 'paste', data: 'ls\r', enter: false });
  });

  it('text with control characters goes as typed', () => {
    expect(snippetSend('\u0003', false)).toEqual({ mode: 'raw', data: '\u0003', enter: false });
    expect(hasControlChars('a\tb\nc')).toBe(false);
    expect(hasControlChars('\u001b[A')).toBe(true);
  });
});

describe('preview', () => {
  it('shows the first line and control characters as caret notation', () => {
    expect(previewText('df -h\nfree -m')).toBe('df -h');
    expect(previewText('\u0003')).toBe('^C');
    expect(previewText('\u001b[A\u007f')).toBe('^[[A^?');
    expect(previewText('\u009b31m\u0080')).toBe('\\x9b31m\\x80');
  });
});

describe('filter', () => {
  const s = [
    { name: 'uptime', text: 'uptime' },
    { name: 'Disk', text: 'df -h' },
    { name: 'load', text: 'cat /proc/loadavg # uptime' },
  ];
  it('names first, then the text', () => {
    expect(filterSnippets(s, '').map((x) => x.name)).toEqual(['Disk', 'load', 'uptime']);
    expect(filterSnippets(s, 'UPTIME').map((x) => x.name)).toEqual(['uptime', 'load']);
    expect(filterSnippets(s, 'nothing')).toEqual([]);
  });
});
