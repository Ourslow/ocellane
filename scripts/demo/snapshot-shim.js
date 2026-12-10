// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Nicolas Malok
//
// Copie figée de la démonstration (scripts/demo/snapshot.js) : ce script est chargé en premier
// sur chaque page copiée. Il sert les réponses d'API enregistrées, garde la navigation à
// l'intérieur de la copie et signale ce qui est figé. Il ne contacte aucun serveur.
(function () {
  'use strict';
  var SNAPSHOT = "__SNAPSHOT__";

  var base = SNAPSHOT.base;
  var defaultRange = SNAPSHOT.ranges[0];
  var range = (document.currentScript && document.currentScript.dataset.range) || defaultRange;
  var nativeFetch = window.fetch.bind(window);

  function prefixFor(r) { return r === defaultRange ? base : base + 'r/' + r + '/'; }

  // Chemin du portail (« /alerts ») correspondant à une adresse de la copie, ou null hors de la copie.
  function logicalPath(pathname) {
    if (pathname.indexOf(base) !== 0) return null;
    var rest = pathname.slice(base.length);
    var m = rest.match(/^r\/([^/]+)\/(.*)$/);
    if (m && SNAPSHOT.ranges.indexOf(m[1]) !== -1) rest = m[2];
    rest = rest.replace(/index\.html$/, '').replace(/\/+$/, '');
    return '/' + rest;
  }

  // Plage d'une adresse de la copie (la plage par défaut n'a pas de préfixe).
  function rangeOf(pathname) {
    var m = pathname.slice(base.length).match(/^r\/([^/]+)\//);
    return m && SNAPSHOT.ranges.indexOf(m[1]) !== -1 ? m[1] : defaultRange;
  }

  function decoded(p) { try { return decodeURIComponent(p); } catch (e) { return p; } }

  function hasPage(r, p) {
    var list = SNAPSHOT.pages[r] || [];
    return list.indexOf(p) !== -1 || list.indexOf(decoded(p)) !== -1 || list.map(decoded).indexOf(decoded(p)) !== -1;
  }

  // Adresse, dans la copie, d'une page du portail ; null si elle n'a pas été copiée.
  function pageUrl(p, wantedRange) {
    p = p.replace(/\/+$/, '') || '/';
    var r = hasPage(wantedRange, p) ? wantedRange : (hasPage(defaultRange, p) ? defaultRange : null);
    if (r === null) return null;
    return prefixFor(r) + (p === '/' ? '' : p.slice(1) + '/');
  }

  function isFile(p) { return /\.[a-z0-9]{2,5}$/i.test(p) && !/^\/ip\//.test(p); }

  // ── Message discret ─────────────────────────────────────────────────────────────────
  var toastTimer = null;
  function toast(text) {
    var el = document.getElementById('snapshot-toast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'snapshot-toast';
      el.setAttribute('role', 'status');
      el.style.cssText = 'position:fixed;left:50%;bottom:64px;transform:translateX(-50%);z-index:2147483647;' +
        'max-width:min(560px,92vw);padding:10px 16px;border-radius:10px;background:#1b2440;color:#fff;' +
        'font:500 14px/1.4 Inter,system-ui,sans-serif;box-shadow:0 8px 30px rgba(0,0,0,.35);border:1px solid #3b5bdb';
      (document.body || document.documentElement).appendChild(el);
    }
    el.textContent = text;
    el.style.display = 'block';
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.style.display = 'none'; }, 4200);
  }
  var MSG_FROZEN = 'Copie figée : ce filtre ne change pas les données affichées.';
  var MSG_MISSING = 'Cette page n’est pas incluse dans la copie figée.';
  var MSG_ACTION = 'Copie figée : aucune action n’est possible ici.';

  // ── Réponses d'API enregistrées ─────────────────────────────────────────────────────
  function normalizeKey(pathname, search) {
    var params = new URLSearchParams(search || '');
    var kept = [];
    params.forEach(function (v, k) { if (SNAPSHOT.softParams.indexOf(k) === -1 && v !== '') kept.push([k, v]); });
    kept.sort(function (a, b) { return (a[0] + '=' + a[1]).localeCompare(b[0] + '=' + b[1]); });
    return pathname + (kept.length ? '?' + kept.map(function (kv) {
      return encodeURIComponent(kv[0]) + '=' + encodeURIComponent(kv[1]);
    }).join('&') : '');
  }

  function jsonResponse(status, body) {
    return new Response(JSON.stringify(body), { status: status, headers: { 'Content-Type': 'application/json' } });
  }

  window.fetch = function (input, init) {
    var raw = (typeof input === 'string' || input instanceof URL) ? String(input) : input.url;
    var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
    var url;
    try { url = new URL(raw, window.location.href); } catch (e) { return nativeFetch(input, init); }
    if (url.origin !== window.location.origin || url.pathname.indexOf(base) === 0) return nativeFetch(input, init);
    if (method !== 'GET') {
      toast(MSG_ACTION);
      return Promise.resolve(jsonResponse(403, { ok: false, error: 'Copie figée : action indisponible.' }));
    }
    var key = normalizeKey(url.pathname, url.search);
    var file = (SNAPSHOT.api[range] || {})[key] || (SNAPSHOT.api[defaultRange] || {})[key];
    if (!file) return Promise.resolve(jsonResponse(404, { error: 'Non inclus dans la copie figée.' }));
    return nativeFetch(base + file);
  };

  // Flux d'alertes en direct : rien n'arrive dans une copie figée.
  window.EventSource = function () {
    this.readyState = 1;
    this.onopen = this.onmessage = this.onerror = null;
  };
  window.EventSource.prototype.addEventListener = function () {};
  window.EventSource.prototype.removeEventListener = function () {};
  window.EventSource.prototype.close = function () { this.readyState = 2; };

  // ── Navigation : tout reste dans la copie ───────────────────────────────────────────
  // Renvoie l'adresse à ouvrir, 'stay' (rien à faire), ou un message à afficher.
  function resolve(href) {
    var url;
    try { url = new URL(href, window.location.href); } catch (e) { return { go: null }; }
    if (url.origin !== window.location.origin) return { go: null };
    var here = logicalPath(window.location.pathname);
    var inside = logicalPath(url.pathname);
    var target = inside !== null ? inside : (url.pathname.replace(/\/+$/, '') || '/');
    if (isFile(target)) {
      return inside !== null ? { go: null } : { go: prefixFor(range) + target.slice(1) };
    }
    // Une adresse déjà dans la copie garde sa plage (changement de plage) ; une adresse du
    // portail (« /alerts ») s'ouvre dans la plage affichée.
    var wanted = inside !== null ? rangeOf(url.pathname) : range;
    if (target === here && wanted === range && url.search !== window.location.search) return { say: MSG_FROZEN };
    var dest = pageUrl(target, wanted);
    if (dest === null) return { say: MSG_MISSING };
    if (inside !== null && url.pathname === dest) return { go: null };
    return { go: dest + url.hash };
  }

  if (window.navigation && typeof window.navigation.addEventListener === 'function') {
    window.navigation.addEventListener('navigate', function (e) {
      if (!e.cancelable || e.hashChange || e.downloadRequest !== null || e.navigationType === 'traverse' || e.navigationType === 'reload') return;
      var r = resolve(e.destination.url);
      if (r.say) { e.preventDefault(); toast(r.say); return; }
      if (r.go) { e.preventDefault(); setTimeout(function () { window.location.assign(r.go); }, 0); }
    });
  } else {
    document.addEventListener('click', function (e) {
      var a = e.target.closest && e.target.closest('a[href]');
      if (!a || a.target === '_blank' || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey) return;
      var href = a.getAttribute('href');
      if (!href || href.charAt(0) === '#') return;
      var r = resolve(a.href);
      if (r.say) { e.preventDefault(); toast(r.say); }
      else if (r.go) { e.preventDefault(); window.location.assign(r.go); }
    }, true);
  }

  // Formulaires : rien ne s'envoie.
  document.addEventListener('submit', function (e) {
    var form = e.target;
    if (!form || !form.getAttribute) return;
    e.preventDefault();
    toast((form.getAttribute('method') || 'get').toLowerCase() === 'get' ? MSG_FROZEN : MSG_ACTION);
  }, true);

  // Sélecteur de plage : les plages copiées s'ouvrent, les autres sont signalées.
  document.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('#range-select button[data-range]');
    if (!b) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    var wanted = b.dataset.range;
    if (SNAPSHOT.ranges.indexOf(wanted) === -1) {
      var labels = SNAPSHOT.ranges.map(function (r) {
        var el = document.querySelector('#range-select button[data-range="' + r + '"]');
        return el ? el.textContent.trim() : r;
      });
      toast('Copie figée : seules les plages ' + labels.join(', ') + ' sont incluses.');
      return;
    }
    var here = logicalPath(window.location.pathname) || '/';
    window.location.assign(hasPage(wanted, here) ? prefixFor(wanted) + (here === '/' ? '' : here.slice(1) + '/') : prefixFor(wanted));
  }, true);

  document.addEventListener('change', function (e) {
    if (e.target && e.target.id === 'hostgroup-filter') {
      e.stopImmediatePropagation();
      e.target.selectedIndex = 0;
      toast(MSG_FROZEN);
    }
  }, true);

  // ── Mention permanente ──────────────────────────────────────────────────────────────
  document.addEventListener('DOMContentLoaded', function () {
    var d = new Date(SNAPSHOT.takenAt);
    var when = d.toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' }) +
      ' à ' + d.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
    var note = document.createElement('div');
    note.id = 'snapshot-note';
    note.setAttribute('role', 'note');
    note.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:2147483646;max-width:min(520px,92vw);' +
      'padding:8px 14px;border-radius:999px;background:#0f1730;color:#dfe6ff;border:1px solid #3b5bdb;' +
      'font:500 12.5px/1.35 Inter,system-ui,sans-serif;box-shadow:0 6px 24px rgba(0,0,0,.3)';
    note.appendChild(document.createTextNode('Copie figée du ' + when + ' · données fictives · filtres et actions inactifs'));
    if (SNAPSHOT.docUrl) {
      note.appendChild(document.createTextNode(' · '));
      var a = document.createElement('a');
      a.href = SNAPSHOT.docUrl;
      a.target = '_blank';
      a.rel = 'noopener';
      a.textContent = 'démo complète';
      a.style.cssText = 'color:#f2c14e;text-decoration:underline';
      note.appendChild(a);
    }
    document.body.appendChild(note);
  });
})();
