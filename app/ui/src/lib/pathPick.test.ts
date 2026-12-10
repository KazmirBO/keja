import { describe, expect, it } from 'vitest';
import { inFolder, lastSegment } from './pathPick';

describe('lastSegment', () => {
  it('returns the file name from a Linux and a Windows path', () => {
    expect(lastSegment('/home/me/Downloads/hosts.mrmx')).toBe('hosts.mrmx');
    expect(lastSegment('  C:\\Users\\me\\Downloads\\hosts.mrmx ')).toBe('hosts.mrmx');
    expect(lastSegment('C:/Users/me/hosts.mrmx')).toBe('hosts.mrmx');
    expect(lastSegment('\\\\server\\share\\file.txt')).toBe('file.txt');
    expect(lastSegment('hosts.mrmx')).toBe('hosts.mrmx');
  });

  it('does not cut a name with a backslash on Linux', () => {
    expect(lastSegment('/home/me/odd\\name')).toBe('odd\\name');
  });

  it('is empty for an empty path and a bare directory', () => {
    expect(lastSegment('')).toBe('');
    expect(lastSegment('/home/me/')).toBe('');
    expect(lastSegment('C:\\Users\\me\\')).toBe('');
  });
});

describe('inFolder', () => {
  it('moves the name from the field to the picked folder', () => {
    expect(inFolder('/mnt/backups', '/home/me/Downloads/hosts.mrmx')).toBe('/mnt/backups/hosts.mrmx');
    expect(inFolder('D:\\Backups', 'C:\\Users\\me\\Downloads\\hosts.mrmx')).toBe('D:\\Backups\\hosts.mrmx');
  });

  it('does not double the separator in the root directory', () => {
    expect(inFolder('/', '/home/me/file')).toBe('/file');
    expect(inFolder('D:\\', 'C:\\a\\file')).toBe('D:\\file');
  });

  it('uses the fallback name when the field has none', () => {
    expect(inFolder('/mnt/backups', '', 'hosts.mrmx')).toBe('/mnt/backups/hosts.mrmx');
    expect(inFolder('/mnt/backups', '/home/me/', 'hosts.mrmx')).toBe('/mnt/backups/hosts.mrmx');
    expect(inFolder('/mnt/backups', '')).toBe('/mnt/backups/');
  });
});
