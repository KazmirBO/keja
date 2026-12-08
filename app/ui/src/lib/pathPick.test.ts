import { describe, expect, it } from 'vitest';
import { inFolder, lastSegment } from './pathPick';

describe('lastSegment', () => {
  it('zwraca nazwę pliku ze ścieżki Linuksa i Windows', () => {
    expect(lastSegment('/home/ja/Pobrane/hosty.mrmx')).toBe('hosty.mrmx');
    expect(lastSegment('  C:\\Users\\ja\\Downloads\\hosty.mrmx ')).toBe('hosty.mrmx');
    expect(lastSegment('C:/Users/ja/hosty.mrmx')).toBe('hosty.mrmx');
    expect(lastSegment('\\\\serwer\\udzial\\plik.txt')).toBe('plik.txt');
    expect(lastSegment('hosty.mrmx')).toBe('hosty.mrmx');
  });

  it('nie tnie nazwy z ukośnikiem wstecznym na Linuksie', () => {
    expect(lastSegment('/home/ja/dziwna\\nazwa')).toBe('dziwna\\nazwa');
  });

  it('jest pusty dla pustej ścieżki i samego katalogu', () => {
    expect(lastSegment('')).toBe('');
    expect(lastSegment('/home/ja/')).toBe('');
    expect(lastSegment('C:\\Users\\ja\\')).toBe('');
  });
});

describe('inFolder', () => {
  it('przenosi nazwę z pola do wskazanego folderu', () => {
    expect(inFolder('/mnt/kopie', '/home/ja/Pobrane/hosty.mrmx')).toBe('/mnt/kopie/hosty.mrmx');
    expect(inFolder('D:\\Kopie', 'C:\\Users\\ja\\Downloads\\hosty.mrmx')).toBe('D:\\Kopie\\hosty.mrmx');
  });

  it('nie podwaja separatora w katalogu głównym', () => {
    expect(inFolder('/', '/home/ja/plik')).toBe('/plik');
    expect(inFolder('D:\\', 'C:\\a\\plik')).toBe('D:\\plik');
  });

  it('używa nazwy zastępczej, gdy pole jej nie ma', () => {
    expect(inFolder('/mnt/kopie', '', 'hosty.mrmx')).toBe('/mnt/kopie/hosty.mrmx');
    expect(inFolder('/mnt/kopie', '/home/ja/', 'hosty.mrmx')).toBe('/mnt/kopie/hosty.mrmx');
    expect(inFolder('/mnt/kopie', '')).toBe('/mnt/kopie/');
  });
});
