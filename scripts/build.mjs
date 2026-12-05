import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');
const publicDir = path.join(rootDir, 'public');

fs.rmSync(publicDir, { recursive: true, force: true });
fs.mkdirSync(publicDir, { recursive: true });

for (const dir of ['web', 'admin', 'data', 'assets']) {
  const src = path.join(rootDir, dir);
  const dest = path.join(publicDir, dir);
  if (fs.existsSync(src)) {
    fs.cpSync(src, dest, { recursive: true });
  }
}

const indexSrc = path.join(rootDir, 'web', 'index.html');
const indexDest = path.join(publicDir, 'index.html');
fs.copyFileSync(indexSrc, indexDest);

const fbConfigSrc = path.join(rootDir, 'firebase-applet-config.json');
if (fs.existsSync(fbConfigSrc)) {
  fs.copyFileSync(fbConfigSrc, path.join(publicDir, 'firebase-applet-config.json'));
}

console.log('Built static assets to public/ for Vercel deployment.');
