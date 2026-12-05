import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

app.use('/web', express.static(path.join(__dirname, 'web')));
app.use('/admin', express.static(path.join(__dirname, 'admin')));
app.use('/data', express.static(path.join(__dirname, 'data')));
app.use('/assets', express.static(path.join(__dirname, 'assets')));

app.get('/firebase-applet-config.json', (req, res) => {
  res.sendFile(path.join(__dirname, 'firebase-applet-config.json'));
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'web', 'index.html'));
});

app.get('/admin', (req, res) => {
  res.redirect('/admin/admin_prezzi.html');
});

if (!process.env.VERCEL) {
  app.listen(PORT, HOST, () => {
    console.log(`Milano Informa server listening on http://${HOST}:${PORT}`);
  });
}

export default app;
