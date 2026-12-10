#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Nicolas Malok
//
// Copie figée de la démonstration : parcourt le portail en mode démonstration et en tire un
// site statique (pages, fichiers statiques, réponses d'API), publiable sans serveur.
// Voir docs/demo-en-ligne.md.
//
//   node scripts/demo/snapshot.js build  <URL du portail> <dossier de sortie> <chemin public>
//   node scripts/demo/snapshot.js check  <dossier de sortie> <chemin public>
//
//   URL du portail   portail lancé avec OCELLANE_DEMO=true (http://127.0.0.1:5050)
//   chemin public    chemin sous lequel la copie sera servie (/ocellane/demo/)
//
// Variables : SNAPSHOT_RANGES (défaut « 24h,7d,6h », la première est la plage par défaut),
//             SNAPSHOT_MAX_DETAIL (défaut 40 pages de détail par plage : /ip/…, tableaux de hostgroup),
//             SNAPSHOT_DOC_URL (lien « démo complète » de la mention affichée sur chaque page).
// Dépendance : playwright (npm install playwright && npx playwright install chromium).
'use strict';

const fs = require('fs');
const http = require('http');
const path = require('path');
const { chromium } = require('playwright');

const RANGES = (process.env.SNAPSHOT_RANGES || '24h,7d,6h').split(',').map(s => s.trim()).filter(Boolean);
const MAX_DETAIL = parseInt(process.env.SNAPSHOT_MAX_DETAIL || '40', 10);
const DATA_DIR = 'snapshot-data';

// Pages jamais copiées : connexion, administration, actions, outils externes.
const SKIP = [/^\/login/, /^\/logout/, /^\/auth\//, /^\/admin\//, /^\/deploy\//, /^\/vms/, /^\/api\//, /^\/csp-report/,
  /^\/d\//];   // tableaux Grafana : absents de la démonstration
// Pages de détail, copiées dans la limite de MAX_DETAIL par plage.
const DETAIL = [/^\/ip\//, /^\/hostgroups\/.+\/dashboard$/, /^\/catalog\/.+/];
// Paramètres de requête qui ne désignent pas un objet : ignorés pour retrouver une réponse d'API.
const SOFT_PARAMS = ['range', 'hours', 'minutes', 'days', 'since', 'until', '_', 't', 'refresh', 'hostgroup'];

function normalizeKey(pathname, search) {
  const params = new URLSearchParams(search || '');
  const kept = [];
  for (const [k, v] of params) if (!SOFT_PARAMS.includes(k) && v !== '') kept.push([k, v]);
  kept.sort((a, b) => (a[0] + '=' + a[1]).localeCompare(b[0] + '=' + b[1]));
  return pathname + (kept.length ? '?' + kept.map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v)).join('&') : '');
}

function isSkipped(p) { return SKIP.some(re => re.test(p)); }
function isDetail(p) { return DETAIL.some(re => re.test(p)); }
function isFile(p) { return /\.[a-z0-9]{2,5}$/i.test(p) && !/^\/ip\//.test(p); }

function fileFor(outDir, pathname) {
  const clean = decodeURIComponent(pathname).replace(/^\/+/, '');
  if (clean.split('/').some(part => part === '..')) throw new Error('chemin refusé : ' + pathname);
  return path.join(outDir, clean);
}

function write(file, body) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, body);
}

// Réécrit les chemins absolus du portail vers la copie : les fichiers statiques sont communs à
// toutes les plages (base), les pages sont propres à chaque plage (prefix).
function rewriteHtml(html, base, prefix, shimTag) {
  let out = html.replace(/(\s(?:href|src|action|poster|data-href|data-url)=)(["'])\/(?!\/)([^"']*)/g,
    (m, attr, quote, rest) => `${attr}${quote}${rest.startsWith('static/') ? base : prefix}${rest}`);
  out = out.replace(/(<head[^>]*>)/i, `$1\n${shimTag}\n<meta name="robots" content="noindex">`);
  return out;
}

function rewriteCss(css, base) {
  return css.replace(/url\(\s*(["']?)\/(?!\/)/g, `url($1${base}`);
}

async function settle(page, pending, maxMs) {
  const start = Date.now();
  let quietSince = Date.now();
  while (Date.now() - start < maxMs) {
    if (pending.size > 0) quietSince = Date.now();
    if (Date.now() - quietSince > 1200) return;
    await page.waitForTimeout(200);
  }
}

async function build(origin, outDir, base) {
  if (!base.startsWith('/') || !base.endsWith('/')) throw new Error('le chemin public doit commencer et finir par /');
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const browser = await chromium.launch();
  const takenAt = new Date();
  const pagesByRange = {};
  const api = {};          // plage → { clé normalisée → fichier }
  const assets = new Set();
  let apiSeq = 0;
  const problems = [];

  for (const range of RANGES) {
    const isDefault = range === RANGES[0];
    const prefix = isDefault ? base : `${base}r/${range}/`;
    const rangeOut = isDefault ? outDir : path.join(outDir, 'r', range);
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: 'fr-FR' });
    await context.addCookies([{ name: 'nw_range', value: range, url: origin }]);
    const page = await context.newPage();
    const pending = new Set();
    const saves = [];
    api[range] = {};
    pagesByRange[range] = [];

    page.on('request', req => { if (req.resourceType() !== 'eventsource') pending.add(req); });
    page.on('requestfinished', req => pending.delete(req));
    page.on('requestfailed', req => pending.delete(req));
    page.on('response', resp => {
      const req = resp.request();
      const url = new URL(resp.url());
      if (url.origin !== origin || req.method() !== 'GET' || resp.status() !== 200) return;
      const type = req.resourceType();
      if (type === 'document' || type === 'eventsource') return;
      saves.push((async () => {
        let body;
        try { body = await resp.body(); } catch (e) { return; }
        if (type === 'fetch' || type === 'xhr') {
          const key = normalizeKey(url.pathname, url.search);
          if (api[range][key]) return;
          const name = `${DATA_DIR}/${String(++apiSeq).padStart(4, '0')}.json`;
          api[range][key] = name;
          write(path.join(outDir, name), body);
        } else if (!assets.has(url.pathname)) {
          assets.add(url.pathname);
          const isCss = (resp.headers()['content-type'] || '').includes('text/css');
          write(fileFor(outDir, url.pathname), isCss ? rewriteCss(body.toString('utf8'), base) : body);
        }
      })());
    });

    const shimTag = `<script src="${base}${DATA_DIR}/shim.js" data-range="${range}"></script>`;
    const queue = ['/'];
    const seen = new Set(queue);
    let details = 0;

    while (queue.length) {
      const p = queue.shift();
      let resp;
      try {
        resp = await page.goto(origin + p, { waitUntil: 'load', timeout: 60000 });
      } catch (e) { problems.push(`${range} ${p} : ${e.message.split('\n')[0]}`); continue; }
      if (!resp || resp.status() !== 200) { problems.push(`${range} ${p} : HTTP ${resp ? resp.status() : '?'}`); continue; }
      const html = await resp.text();
      await settle(page, pending, 30000);

      // Fenêtre « Preuves » : ouverte à la demande, une requête par alerte affichée.
      const lazy = await page.$$eval('.evidence-btn', els => els.map(b => {
        const q = new URLSearchParams();
        for (const [k, attr] of [['cid', 'cid'], ['src', 'src'], ['dst', 'dst'], ['ts', 'at']]) if (b.dataset[attr]) q.set(k, b.dataset[attr]);
        return '/api/evidence?' + q.toString();
      })).catch(() => []);
      for (const u of [...new Set(lazy)].slice(0, 80)) {
        await page.evaluate(url => fetch(url).then(r => r.text()).catch(() => null), u);
      }
      if (lazy.length) await settle(page, pending, 15000);

      write(path.join(fileFor(rangeOut, p), 'index.html'), rewriteHtml(html, base, prefix, shimTag));
      pagesByRange[range].push(p);

      const links = await page.$$eval('a[href]', as => as.map(a => a.getAttribute('href')));
      for (const href of links) {
        let u;
        try { u = new URL(href, origin + p); } catch (e) { continue; }
        if (u.origin !== origin) continue;
        const target = u.pathname.replace(/\/+$/, '') || '/';
        if (seen.has(target) || isSkipped(target)) continue;
        seen.add(target);
        if (isFile(target)) {                       // exports CSV : copiés tels quels
          const r = await context.request.get(origin + target).catch(() => null);
          if (r && r.ok()) write(fileFor(rangeOut, target), await r.body());
          continue;
        }
        if (isDetail(target)) { if (details >= MAX_DETAIL) continue; details++; }
        queue.push(target);
      }
    }
    await Promise.all(saves);
    await context.close();
    console.log(`plage ${range} : ${pagesByRange[range].length} pages, ${Object.keys(api[range]).length} réponses d'API`);
  }
  await browser.close();

  const shim = fs.readFileSync(path.join(__dirname, 'snapshot-shim.js'), 'utf8')
    .replace('"__SNAPSHOT__"', JSON.stringify({
      base, dataDir: DATA_DIR, ranges: RANGES, softParams: SOFT_PARAMS,
      takenAt: takenAt.toISOString(), docUrl: process.env.SNAPSHOT_DOC_URL || '', pages: pagesByRange, api,
    }));
  write(path.join(outDir, DATA_DIR, 'shim.js'), shim);

  const files = [];
  (function walk(d) { for (const f of fs.readdirSync(d)) { const full = path.join(d, f); fs.statSync(full).isDirectory() ? walk(full) : files.push(full); } })(outDir);
  const size = files.reduce((n, f) => n + fs.statSync(f).size, 0);
  console.log(`copie figée : ${files.length} fichiers, ${(size / 1048576).toFixed(1)} Mo, ${assets.size} fichiers statiques`);
  if (problems.length) { console.log('pages non copiées :'); problems.forEach(x => console.log('  ' + x)); }
  if (!pagesByRange[RANGES[0]].includes('/') || pagesByRange[RANGES[0]].length < 10) {
    throw new Error('copie incomplète : le portail a-t-il des données et tourne-t-il en mode démonstration ?');
  }
}

// Sert la copie comme le fera l'hébergement et vérifie chaque page de la plage par défaut :
// aucune requête hors de la copie, aucun fichier manquant, aucune erreur JavaScript.
async function check(outDir, base) {
  const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json',
    '.svg': 'image/svg+xml', '.png': 'image/png', '.webp': 'image/webp', '.woff2': 'font/woff2', '.woff': 'font/woff', '.csv': 'text/csv' };
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    if (!url.pathname.startsWith(base)) { res.writeHead(404); return res.end('hors de la copie'); }
    let file;
    try { file = fileFor(outDir, url.pathname.slice(base.length) || '/'); } catch (e) { res.writeHead(400); return res.end(); }
    if (fs.existsSync(file) && fs.statSync(file).isDirectory()) {
      if (!url.pathname.endsWith('/')) { res.writeHead(301, { Location: url.pathname + '/' + url.search }); return res.end(); }
      file = path.join(file, 'index.html');
    }
    if (!fs.existsSync(file)) { res.writeHead(404); return res.end('absent'); }
    res.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream' });
    fs.createReadStream(file).pipe(res);
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const meta = JSON.parse(fs.readFileSync(path.join(outDir, DATA_DIR, 'shim.js'), 'utf8').match(/var SNAPSHOT = (\{.*\});\n/)[1]);
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const errors = [];
  let current = '';
  page.on('pageerror', e => errors.push(`${current} : erreur JavaScript : ${e.message.split('\n')[0]}`));
  page.on('response', resp => {
    const u = new URL(resp.url());
    if (u.origin !== origin) return errors.push(`${current} : requête externe ${resp.url()}`);
    if (resp.status() >= 400) errors.push(`${current} : HTTP ${resp.status()} ${u.pathname}${u.search}`);
  });
  page.on('requestfailed', req => { if (!req.url().startsWith(origin)) errors.push(`${current} : requête externe ${req.url()}`); });
  for (const p of meta.pages[meta.ranges[0]]) {
    current = p;
    await page.goto(origin + base + p.replace(/^\//, ''), { waitUntil: 'load', timeout: 60000 });
    await page.waitForTimeout(1500);
    const marker = await page.$('#snapshot-note');
    if (!marker) errors.push(`${p} : mention « copie figée » absente`);
  }
  await browser.close();
  server.close();
  console.log(`vérification : ${meta.pages[meta.ranges[0]].length} pages ouvertes, ${errors.length} problème(s)`);
  [...new Set(errors)].slice(0, 60).forEach(e => console.log('  ' + e));
  if (errors.length) process.exit(1);
}

(async () => {
  const [mode, a, b, c] = process.argv.slice(2);
  if (mode === 'build' && a && b && c) await build(new URL(a).origin, path.resolve(b), c);
  else if (mode === 'check' && a && b) await check(path.resolve(a), b);
  else { console.error('usage : snapshot.js build <URL> <sortie> <chemin public> | check <sortie> <chemin public>'); process.exit(2); }
})().catch(e => { console.error('✗ ' + e.message); process.exit(1); });
