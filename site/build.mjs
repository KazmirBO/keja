// Builds the project website (GitHub Pages) into a directory, `_site` by default:
//   node site/build.mjs [output directory] [list of published releases]
// The release list comes from the version headings of CHANGELOG.md ("## 0.2.1 - 2026-12-14"). With the
// second file (one line per release: the tag and its files, see .github/workflows/pages.yml) only the
// releases in it stay, and a file missing from a release is not linked. Without it all count as
// published. A release is [version, date, missing files],
// the screenshots from design/screenshots. No dependencies beyond Node.js.
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const out = resolve(process.argv[2] ?? join(root, '_site'));
const PLACEHOLDER = '/*@RELEASES@*/[]';

const changelog = readFileSync(join(root, 'CHANGELOG.md'), 'utf8');
const published =
  process.argv[3] === undefined
    ? null
    : new Map(
        readFileSync(resolve(process.argv[3]), 'utf8')
          .split('\n')
          .filter(Boolean)
          .map((line) => {
            const [tag, ...files] = line.trim().split(/\s+/);
            return [tag, new Set(files)];
          }),
      );
const packages = (v) => [`keja_${v}_amd64.deb`, `keja_${v}_x64-setup.exe`, `keja_${v}_aarch64.dmg`];
const releases = [...changelog.matchAll(/^## (\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?) - (\d{4}-\d{2}-\d{2})\s*$/gm)].map(
  (m) => [m[1], m[2]],
)
  .filter(([v]) => !published || published.has(`v${v}`))
  .map(([v, date]) => [v, date, published ? packages(v).filter((f) => !published.get(`v${v}`).has(f)) : []]);
if (!releases.some(([v]) => !v.includes('-'))) {
  throw new Error('No published stable release with a heading in CHANGELOG.md');
}

const template = readFileSync(join(root, 'site', 'index.html'), 'utf8');
if (template.split(PLACEHOLDER).length !== 2) {
  throw new Error(`site/index.html must contain ${PLACEHOLDER} exactly once`);
}
// `<` is escaped so that the data can never close the script element.
const data = JSON.stringify(releases).replace(/</g, '\\u003c');

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, 'img'), { recursive: true });
mkdirSync(join(out, 'fonts'), { recursive: true });
writeFileSync(join(out, 'index.html'), template.replace(PLACEHOLDER, () => data));
copyFileSync(join(root, 'site', 'favicon.svg'), join(out, 'favicon.svg'));
for (const name of readdirSync(join(root, 'site', 'fonts'))) {
  copyFileSync(join(root, 'site', 'fonts', name), join(out, 'fonts', name));
}
for (const name of readdirSync(join(root, 'design', 'screenshots')).filter((n) => n.endsWith('.webp'))) {
  copyFileSync(join(root, 'design', 'screenshots', name), join(out, 'img', name));
}
console.log(`${out}: ${releases.length} releases, newest ${releases[0][0]}`);
