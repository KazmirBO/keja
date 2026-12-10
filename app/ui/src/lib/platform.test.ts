import { describe, expect, it } from 'vitest';
import { isWindows } from './platform';

describe('isWindows', () => {
  it('recognizes WebView2 on Windows', () => {
    expect(isWindows('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0')).toBe(true);
  });
  it('does not take WebKitGTK on Linux or an empty name for Windows', () => {
    expect(isWindows('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15')).toBe(false);
    expect(isWindows('')).toBe(false);
  });
});
