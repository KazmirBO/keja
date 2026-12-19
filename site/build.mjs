// Builds the project website (GitHub Pages) into a directory, `_site` by default:
//   node site/build.mjs [output directory]
// The release list comes from the version headings of CHANGELOG.md ("## 0.2.1 - 2026-12-14"),
// the screenshots from design/screenshots. No dependencies beyond Node.js.
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const out = resolve(process.argv[2] ?? join(root, '_site'));
const PLACEHOLDER = '/*@RELEASES@*/[]';

const changelog = readFileSync(join(root, 'CHANGELOG.md'), 'utf8');
const releases = [...changelog.matchAll(/^## (\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?) - (\d{4}-\d{2}-\d{2})\s*$/gm)].map(
  (m) => [m[1], m[2]],
);
if (!releases.some(([v]) => !v.includes('-'))) {
  throw new Error('CHANGELOG.md: no stable release heading found');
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
