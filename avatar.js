

(function (root) {
  'use strict';

  var KEY = 'gina.avatar.v1';
  var ID_RE = /^[a-z0-9-]{1,24}$/;
  var MOODS = ['sleeping', 'milk', 'poop', 'pee', 'sleepy', 'cuddle', 'happy', 'calm'];
  var DEFAULT_MOOD = 'happy';
  var CLASSIC_DIR = 'assets/baby/';
  var AVATAR_DIR = 'assets/avatar/';
  var DEFAULT_SEL = { face: 'classic', outfit: 'none' };

  var CATALOG = {

    base: [
      { id: 'plain', label: 'ふつう', perMood: false, ext: 'svg' }
    ],
    faces: [
      { id: 'classic', label: 'いつもの絵', perMood: true, classic: true },
      { id: 'round', label: 'うぶげ', perMood: true, ext: 'svg' },
      { id: 'fluffy', label: 'ふわふわ', perMood: true, ext: 'svg' },
      { id: 'bangs', label: 'まえがみ', perMood: true, ext: 'svg' },
      { id: 'curl', label: 'くるりん', perMood: true, ext: 'svg' }
    ],
    outfits: [
      { id: 'none', label: 'はだぎ', perMood: false, none: true },
      { id: 'romper', label: 'ロンパース', perMood: false, ext: 'svg' },
      { id: 'bib', label: 'よだれかけ', perMood: false, ext: 'svg' },
      { id: 'pajama', label: 'ねまき', perMood: false, ext: 'svg' },
      { id: 'cotton', label: 'わたのきぐるみ', perMood: false, ext: 'svg' }
    ]
  };

  var KINDS = {
    icon: { cls: '', size: 160, alt: '' },
    card: { cls: 'wd-baby', size: 512, alt: 'イラストの赤ちゃん' },
    stage: { cls: 'st-img', size: 512, alt: 'イラストの赤ちゃん' },
    mini: { cls: 'wd-pic', size: 512, alt: '' }
  };

  var active = null;
  var dev = false;
  var failed = {};

  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function find(list, id) {
    if (typeof id !== 'string' || !ID_RE.test(id)) return null;
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
    return null;
  }

  function selectable(list, id) {
    var e = find(list, id);
    return !!e && (!e.trial || dev);
  }

  function setDev(on) {
    dev = !!on;
    active = null;
  }

  function normMood(mood) {
    return (typeof mood === 'string' && MOODS.indexOf(mood) >= 0) ? mood : DEFAULT_MOOD;
  }

  function normalize(sel) {
    sel = (sel && typeof sel === 'object') ? sel : {};
    return {
      face: selectable(CATALOG.faces, sel.face) ? sel.face : DEFAULT_SEL.face,
      outfit: selectable(CATALOG.outfits, sel.outfit) ? sel.outfit : DEFAULT_SEL.outfit
    };
  }

  function load(storage) {
    try {
      var raw = storage && storage.getItem(KEY);
      if (!raw) return normalize(null);
      var o = JSON.parse(raw);
      if (!o || typeof o !== 'object' || o.v !== 1) return normalize(null);
      return normalize(o);
    } catch (e) {
      return normalize(null);
    }
  }

  function save(storage, sel) {
    var s = normalize(sel);
    active = s;
    try {
      storage.setItem(KEY, JSON.stringify({ v: 1, face: s.face, outfit: s.outfit }));
      return true;
    } catch (e) {
      return false;
    }
  }

  function safeStorage() {
    try { return root.localStorage || null; } catch (e) { return null; }
  }

  function current() {
    if (!active) active = load(safeStorage());
    return active;
  }

  function fileOf(entry, mood) {
    var ext = entry.ext === 'svg' ? 'svg' : 'webp';
    return (entry.perMood ? mood : 'any') + '.' + ext;
  }

  function supports(entry, mood) {
    return !entry.moods || entry.moods.indexOf(mood) >= 0;
  }

  function choices(list, dev) {
    return (list || []).filter(function (e) { return !e.trial || !!dev; });
  }

  function ready() {
    return CATALOG.faces.some(function (e) { return !e.classic && !e.trial; });
  }

  function firstDressable(dev) {
    var fs = choices(CATALOG.faces, dev);
    for (var i = 0; i < fs.length; i++) if (!fs[i].classic) return fs[i].id;
    return null;
  }

  function classicLayers(mood) { return [CLASSIC_DIR + mood + '.webp']; }

  function layers(sel, mood) {
    mood = normMood(mood);
    var s = normalize(sel);
    var face = find(CATALOG.faces, s.face), outfit = find(CATALOG.outfits, s.outfit), base = CATALOG.base[0];
    if (!face || face.classic || !base || failed[s.face + '|' + s.outfit + '|' + mood]) return classicLayers(mood);
    var out = [];
    if (!supports(base, mood)) return classicLayers(mood);
    out.push(AVATAR_DIR + 'base/' + fileOf(base, mood));
    if (outfit && !outfit.none) {
      if (!supports(outfit, mood)) return classicLayers(mood);
      out.push(AVATAR_DIR + 'outfit/' + outfit.id + '/' + fileOf(outfit, mood));
    }
    if (!supports(face, mood)) return classicLayers(mood);
    out.push(AVATAR_DIR + 'face/' + face.id + '/' + fileOf(face, mood));
    return out;
  }

  function assetPaths() {
    var out = [];
    function add(prefix, e) {
      if (e.classic || e.none) return;
      var ms = e.perMood ? (e.moods || MOODS) : [null];
      ms.forEach(function (m) { out.push(AVATAR_DIR + prefix + fileOf(e, m)); });
    }
    if (CATALOG.base[0]) add('base/', CATALOG.base[0]);
    CATALOG.outfits.forEach(function (e) { add('outfit/' + e.id + '/', e); });
    CATALOG.faces.forEach(function (e) { add('face/' + e.id + '/', e); });
    return out;
  }

  function html(mood, kind, sel, label) {
    mood = normMood(mood);
    var k = KINDS[kind] || KINDS.card, kk = KINDS[kind] ? kind : 'card';
    var s = normalize(sel || current());
    var name = k.alt ? (label ? String(label) : k.alt) : '';
    var urls = layers(s, mood);
    var size = ' width="' + k.size + '" height="' + k.size + '" decoding="async"';
    if (urls.length === 1) {
      return '<img' + (k.cls ? ' class="' + esc(k.cls) + '"' : '') + ' src="' + esc(urls[0]) + '" alt="' + esc(name) + '"' + size + '>';
    }
    var a11y = name ? ' role="img" aria-label="' + esc(name) + '"' : ' aria-hidden="true"';
    return '<span class="av-stack' + (k.cls ? ' ' + esc(k.cls) : '') + '"' + a11y
      + ' data-av-kind="' + kk + '" data-av-mood="' + mood + '" data-av-face="' + esc(s.face) + '" data-av-outfit="' + esc(s.outfit) + '">'
      + urls.map(function (u) { return '<img class="av-layer" data-av-layer="1" src="' + esc(u) + '" alt=""' + size + '>'; }).join('')
      + '</span>';
  }

  function wireFallback(rootEl) {
    if (!rootEl || typeof rootEl.addEventListener !== 'function' || rootEl.__ginaAvatarWired) return false;
    rootEl.__ginaAvatarWired = true;
    rootEl.addEventListener('error', function (ev) {
      var t = ev && ev.target;
      if (!t || typeof t.getAttribute !== 'function' || t.getAttribute('data-av-layer') !== '1') return;
      var box = typeof t.closest === 'function' ? t.closest('.av-stack') : t.parentNode;
      if (!box || typeof box.getAttribute !== 'function') return;
      var s = normalize({ face: box.getAttribute('data-av-face'), outfit: box.getAttribute('data-av-outfit') });
      var mood = normMood(box.getAttribute('data-av-mood')), kind = box.getAttribute('data-av-kind');
      failed[s.face + '|' + s.outfit + '|' + mood] = true;
      box.outerHTML = html(mood, kind, s, box.getAttribute('aria-label') || '');
    }, true);
    return true;
  }

  var api = {
    KEY: KEY, ID_RE: ID_RE, MOODS: MOODS, CATALOG: CATALOG, DEFAULT: DEFAULT_SEL,
    normalize: normalize, load: load, save: save, current: current,
    layers: layers, html: html, assetPaths: assetPaths, wireFallback: wireFallback,
    choices: choices, ready: ready, firstDressable: firstDressable, setDev: setDev,
    _failed: failed
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.GinaAvatar = api;
})(typeof window !== 'undefined' ? window : globalThis);
