

(function (root) {
  'use strict';

  var TOKEN_KEY = 'gina.idToken';
  var EXP_MARGIN_SEC = 120;
  var REFRESH_LEAD_SEC = 900;
  var RETRY_MS = 605000;
  var STATS_KEY = 'gina.signinStats';
  var STATS_DAYS = 14;
  var MANUAL_KEY = 'gina.manualSignin';
  var SUB_KEY = 'gina.sub';
  var PROMPT_KEY = 'gina.promptAt';

  var READ_ACTIONS = ['dashboard', 'sleep', 'feedGrowth', 'listCareBoard', 'weaning', 'calendarMonth', 'docs', 'getSettingsStatus', 'accessLog', 'refreshFeedNow', 'whoami'];
  var CALL_TIMEOUT_MS = 90000;
  var SILENT_WAIT_MS = 3000;
  var ASK_WAIT_MS = 300;

  var CHANNEL_NAME = 'gina.auth';
  var SIGNOUT_KEY = 'gina.signedOutAt';
  var LOCK_NAME = 'gina.signin';
  var NATIVE_WAIT_MS = 10000;
  var NATIVE_LOCKED_RETRY_MS = 1500;
  var NATIVE_LOCKED_MAX = 20;

  var NATIVE_FAILED_RETRY_MS = 2000;
  var NATIVE_FAILED_MAX = 3;

  function b64urlDecode(s) {
    var b64 = s.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    if (typeof atob === 'function') {
      var bin = atob(b64);
      try { return decodeURIComponent(bin.split('').map(function (c) { return '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2); }).join('')); } catch (e) { return bin; }
    }
    return Buffer.from(b64, 'base64').toString('utf8');
  }

  function readClaims(token) {
    if (typeof token !== 'string') return null;
    var p = token.split('.');
    if (p.length !== 3) return null;
    try { return JSON.parse(b64urlDecode(p[1])); } catch (e) { return null; }
  }

  function tokenUsable(token, nowSec) {
    var c = readClaims(token);
    return !!(c && typeof c.exp === 'number' && c.exp - EXP_MARGIN_SEC > nowSec);
  }

  function classifyResponse(res) {
    if (!res || typeof res !== 'object') return 'error';
    if (res.ok === true) return 'ok';
    if (res.reason === 'auth_required') return 'login';
    if (res.reason === 'not_allowed') return 'denied';

    if (res.reason === 'read_only') return 'readonly';
    if (res.reason === 'rate_limited') return 'limited';
    return 'error';
  }

  function tokenTrusted(token, ctx) {
    var c = readClaims(token);
    if (!c) return false;
    var x = ctx || {};
    if (x.rejected && x.rejected.indexOf(token) >= 0) return false;
    if (x.signedOutAt && !(typeof c.iat === 'number' && c.iat > x.signedOutAt)) return false;
    return true;
  }

  function shouldAdopt(current, incoming, nowSec, ctx) {
    var x = ctx || {};
    if (!tokenUsable(incoming, nowSec) || !tokenTrusted(incoming, x)) return false;
    if (x.sub && readClaims(incoming).sub !== x.sub) return false;
    if (!tokenUsable(current, nowSec)) return true;
    return readClaims(incoming).exp > readClaims(current).exp;
  }

  function refreshDelayMs(token, nowSec) {
    var c = readClaims(token);
    if (!c || typeof c.exp !== 'number') return null;
    return Math.max(0, (c.exp - EXP_MARGIN_SEC - REFRESH_LEAD_SEC - nowSec) * 1000);
  }

  function isNativeShell(r) {
    var n = r && r.GINA_NATIVE;
    var h = r && r.webkit && r.webkit.messageHandlers && r.webkit.messageHandlers.ginaNative;
    return !!(n && n.v === 1 && h && typeof h.postMessage === 'function');
  }

  function nativeCaps(r) {
    if (!isNativeShell(r)) return [];
    var c = r.GINA_NATIVE.caps;
    if (!Array.isArray(c)) return [];
    var out = [];
    for (var i = 0; i < c.length; i++) if (typeof c[i] === 'string') out.push(c[i]);
    return out;
  }

  function outdatedShell(r, latest) {
    if (!isNativeShell(r) || nativeCaps(r).indexOf('update') >= 0) return null;
    var p = r.GINA_NATIVE.platform;
    if ((p !== 'ios' && p !== 'android') || !latest || typeof latest !== 'object') return null;
    return (p === 'ios' ? typeof latest.ios === 'string' && latest.ios : typeof latest.android === 'number' && latest.android > 0) ? p : null;
  }

  function checkShell() {
    if (!isNativeShell(root) || nativeCaps(root).indexOf('update') >= 0 || typeof root.fetch !== 'function') return;
    root.fetch('app-version.json?t=' + Date.now(), { cache: 'no-store' }).then(function (r) { return r.ok ? r.json() : null; }).then(function (v) {
      var p = outdatedShell(root, v);
      if (p && !state.outdated) { state.outdated = true; showOutdated(p); }
      else if (state.outdated && v && v[root.GINA_NATIVE.platform] === null) root.location.reload();
    }).catch(function () {   });
  }

  function showOutdated(platform) {
    var d = root.document, ios = platform === 'ios', app = (root.GINA_BRAND && root.GINA_BRAND.shortName) || 'このアプリ';
    var el = function (tag, cls, text) { var n = d.createElement(tag); if (cls) n.className = cls; if (text) n.textContent = text; return n; };
    var icon = function (size, path) {
      var s = el('span'); s.style.cssText = 'display:inline-flex;flex:none'; s.setAttribute('aria-hidden', 'true');
      s.innerHTML = '<svg viewBox="0 0 24 24" width="' + size + '" height="' + size + '" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="' + path + '"/></svg>';
      return s;
    };

    var line = function (tag, text) {
      var n = el(tag, 'gate-msg');
      text.split('／').forEach(function (w) { var s = el('span', '', w); s.style.display = 'inline-block'; n.appendChild(s); });
      return n;
    };
    var box = el('div', 'gate'), card = el('div', 'gate-card'), body = el('div'), css = el('style');
    box.id = 'updateGate';
    box.style.zIndex = '2147483647';
    box.setAttribute('role', 'alertdialog');
    box.setAttribute('aria-modal', 'true');
    box.setAttribute('aria-labelledby', 'updateGateTitle');
    box.setAttribute('aria-describedby', 'updateGateBody');

    css.textContent = 'html.outdated body > :not(#updateGate) { display: none !important; }';
    box.appendChild(css);
    var mark = icon(44, 'M12 3v12M7 10l5 5 5-5M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4');
    mark.style.color = 'var(--accent)';
    mark.style.marginBottom = '12px';
    card.appendChild(mark);
    var h = el('h1', '', '新しい版があります');
    h.id = 'updateGateTitle';
    h.tabIndex = -1;
    h.style.outline = 'none';
    card.appendChild(h);
    body.id = 'updateGateBody';
    body.appendChild(line('p', '更新すると、／記録の画面を／開けます。'));
    if (ios) {
      var ol = el('ol', 'gate-msg');
      ol.style.cssText = 'margin:12px 0 0;padding-left:1.5em';
      ol.appendChild(line('li', 'ホーム画面の／「TestFlight」を／開く'));
      ol.appendChild(line('li', '「' + app + '」の／「アップデート」を／押す'));
      body.appendChild(ol);
    } else body.appendChild(line('p', 'Google Play で／「更新」を／押してください。'));
    card.appendChild(body);
    if (!ios) {
      var a = el('a', 'wiz-primary');
      a.href = 'https://play.google.com/store/apps/details?id=com.thousandsays.ikujilog';
      a.style.cssText = 'display:flex;align-items:center;justify-content:center;gap:8px;box-sizing:border-box;margin-top:20px;text-decoration:none;border:1px solid var(--accent)';
      a.appendChild(el('span', '', 'Google Play を開く'));
      a.appendChild(icon(18, 'M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5'));
      card.appendChild(a);
    }
    var hint = line('p', '「' + (ios ? 'アップデート' : '更新') + '」が／出ないときは、／少し待って／開き直してください。');
    hint.style.cssText = 'margin-top:16px;font-size:13px;color:var(--sub)';
    card.appendChild(hint);
    box.appendChild(card);

    Array.prototype.forEach.call(d.querySelectorAll('dialog[open]'), function (n) { try { n.close(); } catch (e) { n.removeAttribute('open'); } });
    if (root.HTMLDialogElement) root.HTMLDialogElement.prototype.showModal = function () {};

    var html = d.documentElement, unstand = function () { if (html.classList.contains('standby')) html.classList.remove('standby'); };
    html.classList.add('outdated');
    unstand();
    if (root.MutationObserver) new root.MutationObserver(unstand).observe(html, { attributes: true, attributeFilter: ['class'] });
    d.body.appendChild(box);
    h.focus();
  }

  function nativeRequest(msg) {
    var t = msg && msg.t;
    if ((t !== 'theme' && t !== 'lock') || nativeCaps(root).indexOf(t) < 0) return null;
    var p = postNative(msg);
    return (p && typeof p.then === 'function') ? p : null;
  }

  function lockState(r) {
    if (!r || typeof r !== 'object' || (r.available !== '0' && r.available !== '1') || (r.enabled !== '0' && r.enabled !== '1')) return null;
    var label = (r.label === 'Face ID' || r.label === 'Touch ID') ? r.label : '生体認証';
    return { available: r.available === '1', enabled: r.enabled === '1', label: label };
  }

  function nativeVerdict(token, reason, nowSec, ctx) {
    if (typeof token === 'string' && token) {
      var sub = ctx && ctx.sub;
      if (sub && (readClaims(token) || {}).sub !== sub) return 'button';
      return (tokenUsable(token, nowSec) && tokenTrusted(token, ctx)) ? 'accept' : 'button';
    }
    if (reason === 'locked') return 'wait';
    return 'button';
  }

  function nativeAgainMs(token, nowSec) {
    var left = (readClaims(token) || {}).exp - nowSec;
    return left > 350 ? (left - 290) * 1000 : 60000;
  }

  function isLocalPreview(hostname) {
    return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
  }

  function bumpStats(raw, day, kind, ms) {
    var out = {}, src = (raw && typeof raw === 'object' && !Array.isArray(raw)) ? raw : {};
    Object.keys(src).filter(function (k) { return /^\d{4}-\d{2}-\d{2}$/.test(k) && src[k] && typeof src[k] === 'object'; })
      .concat(src[day] ? [] : [day]).sort().slice(-STATS_DAYS).forEach(function (k) { out[k] = {}; STATS_KINDS.forEach(function (f) {
        var v = src[k] && Number(src[k][f]); out[k][f] = isFinite(v) && v > 0 ? v : 0; }); });
    if (!out[day]) return out;
    if (STATS_KINDS.indexOf(kind) >= 0) out[day][kind]++;
    if (kind === 'auto' && isFinite(ms) && ms > 0) out[day].ms += Math.round(ms);
    return out;
  }

  var STATS_KINDS = ['attempt', 'auto', 'skip', 'button', 'gate', 'ms'];
  function dayJst() { return new Date(Date.now() + 9 * 3600000).toISOString().slice(0, 10); }
  function loadStats() { try { return JSON.parse(root.localStorage.getItem(STATS_KEY) || '{}') || {}; } catch (e) { return {}; } }
  function count(kind, ms) {
    try { root.localStorage.setItem(STATS_KEY, JSON.stringify(bumpStats(loadStats(), dayJst(), kind, ms))); } catch (e) {   }
  }
  function onLocalPreview() { return !!(root.location && isLocalPreview(root.location.hostname)); }

  function buildRequest(token, action, args) {
    return JSON.stringify({ kind: 'gina-api', idToken: token, action: action, args: args || [] });
  }

  var state = { token: null, waiters: [], ui: null, gis: null, channel: null, refreshTimer: null,
    signingIn: false, fallbackTimer: null, promptPending: false, sub: null, rejected: [], refreshedFor: null,
    lockRelease: null, lastPromptAt: 0, outdated: false, retryTimer: null, buttonShown: false, waiting: {},
    native: false, nativeAsk: null, nativeWaits: 0, nativeFails: 0, expiryTimer: null };

  function postNative(msg) {
    try { return root.webkit.messageHandlers.ginaNative.postMessage(msg); } catch (e) { return null; }
  }

  function steadyShell() { return nativeCaps(root).indexOf('update') >= 0; }

  function askNative(reason, again) {
    state.nativeAsk = reason;
    if (!again) checkShell();
    if (!again) { state.nativeWaits = 0; state.nativeFails = 0; if (reason !== 'interactive') { markPrompt(); count('attempt'); } }
    var p = postNative({ t: 'token', reason: reason });
    if (!p || typeof p.then !== 'function') { state.nativeAsk = null; if (state.signingIn) showButton(); return; }
    p.then(function (r) {
      r = (r && typeof r === 'object') ? r : {};
      nativeToken(typeof r.token === 'string' ? r.token : null, typeof r.reason === 'string' ? r.reason : 'failed', reason);
    }, function () { nativeToken(null, 'failed', reason); });
  }

  function nativeToken(token, reason, from) {
    if (!state.native || !state.nativeAsk) return;
    if (steadyShell() && state.nativeAsk === 'interactive' && from !== 'interactive' && !token) return;
    var asked = state.nativeAsk;
    var v = nativeVerdict(token, reason, nowSec(), trustCtx());
    if (v === 'wait' && state.nativeWaits < NATIVE_LOCKED_MAX) {

      state.nativeWaits++;
      setTimeout(function () { if (state.nativeAsk === asked) askNative(asked, true); }, NATIVE_LOCKED_RETRY_MS);
      return;
    }
    if (steadyShell() && !token && reason === 'failed' && asked !== 'interactive' && state.nativeFails < NATIVE_FAILED_MAX) {
      state.nativeFails++;
      setTimeout(function () { if (state.nativeAsk === asked) askNative(asked, true); }, NATIVE_FAILED_RETRY_MS);
      return;
    }
    state.nativeAsk = null;
    if (v === 'accept') {
      count(asked === 'interactive' ? 'button' : 'auto');
      acceptToken(token, false);
      return;
    }
    if (typeof token === 'string' && token) {
      var left = (readClaims(token) || {}).exp - nowSec();
      if (steadyShell() && left > 0 && left <= 120 && asked !== 'interactive') askAfterExpiry(left);
      else rejectToken(token, false);
    }
    if (state.signingIn) showButton();
  }

  function askAfterExpiry(left) {
    clearTimeout(state.expiryTimer);
    state.expiryTimer = setTimeout(function () {
      if (state.nativeAsk || tokenUsable(loadToken(), nowSec())) return;
      if (!(root.document && root.document.visibilityState === 'hidden')) promptSilently();
    }, (left + 5) * 1000);
  }

  function renderNativeButton(buttonEl) {
    if (!buttonEl || !root.document || typeof root.document.createElement !== 'function') return;
    var b = root.document.createElement('button');
    b.type = 'button';
    b.className = 'wiz-primary gate-native-btn';
    b.textContent = 'Google でログイン';
    b.addEventListener('click', function () { askNative('interactive'); });
    while (buttonEl.firstChild) buttonEl.removeChild(buttonEl.firstChild);
    buttonEl.appendChild(b);
  }

  function storeToken(t) {
    state.token = t;
    try { root.sessionStorage.setItem(TOKEN_KEY, t); } catch (e) {   }
  }
  function loadToken() {
    if (!state.token) {
      try { state.token = root.sessionStorage.getItem(TOKEN_KEY); } catch (e) { state.token = null; }
    }

    if (state.token && !tokenTrusted(state.token, trustCtx())) clearToken();
    if (state.token && !state.sub) state.sub = (readClaims(state.token) || {}).sub || null;
    if (!state.sub) state.sub = ssGet(SUB_KEY) || null;
    return state.token;
  }
  function clearToken() {
    state.token = null;
    try { root.sessionStorage.removeItem(TOKEN_KEY); } catch (e) {   }
  }
  function ssGet(k) { try { return root.sessionStorage.getItem(k); } catch (e) { return null; } }
  function ssSet(k, v) { try { if (v === null) root.sessionStorage.removeItem(k); else root.sessionStorage.setItem(k, v); } catch (e) {   } }

  function manualOnly() {
    if (ssGet(MANUAL_KEY) === '1') return true;
    try { return root.localStorage.getItem(MANUAL_KEY) === '1'; } catch (e) { return false; }
  }
  function setManual(localOnly) {
    if (localOnly) { ssSet(MANUAL_KEY, '1'); return; }
    try { root.localStorage.setItem(MANUAL_KEY, '1'); } catch (e) { ssSet(MANUAL_KEY, '1'); }
  }
  function clearManual() {
    ssSet(MANUAL_KEY, null);
    try { root.localStorage.removeItem(MANUAL_KEY); } catch (e) {   }
  }
  function lastPromptAt() { return state.lastPromptAt || Number(ssGet(PROMPT_KEY)) || 0; }
  function markPrompt() { state.lastPromptAt = Date.now(); ssSet(PROMPT_KEY, String(state.lastPromptAt)); }

  function tooSoon() { var at = lastPromptAt(); return at > 0 && at <= Date.now() && Date.now() - at < RETRY_MS - 5000; }
  function nowSec() { return Math.floor(Date.now() / 1000); }
  function signedOutAt() {
    try { return Number(root.localStorage.getItem(SIGNOUT_KEY)) || 0; } catch (e) { return 0; }
  }
  function trustCtx() { return { sub: state.sub, rejected: state.rejected, signedOutAt: signedOutAt() }; }

  function rejectToken(t, share) {
    if (!t || state.rejected.indexOf(t) >= 0) return;
    state.rejected.push(t);
    if (state.rejected.length > 20) state.rejected.shift();
    if (state.token === t) clearToken();
    if (share) post({ t: 'reject', token: t });
  }

  function withSignInLock(fn) {
    var locks = root.navigator && root.navigator.locks;
    if (!locks || typeof locks.request !== 'function') { fn(); return; }
    locks.request(LOCK_NAME, { ifAvailable: true }, function (lock) {
      if (!lock) return null;
      return new Promise(function (release) {
        state.lockRelease = release;
        setTimeout(releaseLock, SILENT_WAIT_MS * 3);
        fn();
      });
    });
  }
  function releaseLock() { if (state.lockRelease) { var r = state.lockRelease; state.lockRelease = null; r(); } }

  function openChannel() {
    if (state.native) return null;
    if (state.channel || typeof root.BroadcastChannel !== 'function') return state.channel;
    try { state.channel = new root.BroadcastChannel(CHANNEL_NAME); } catch (e) { state.channel = null; return null; }
    state.channel.onmessage = function (ev) {
      var m = ev && ev.data;
      if (!m || typeof m !== 'object') return;
      if (m.t === 'ask') {
        var mine = loadToken();
        if (tokenUsable(mine, nowSec())) post({ t: 'token', token: mine });
      } else if (m.t === 'token' && typeof m.token === 'string') {
        if (shouldAdopt(loadToken(), m.token, nowSec(), trustCtx())) acceptToken(m.token, false);
      } else if (m.t === 'reject' && typeof m.token === 'string') {
        rejectToken(m.token, false);
      } else if (m.t === 'signout') {
        forget();
        if (state.ui) state.ui.showLogin('signedout', false);
      }
    };
    return state.channel;
  }
  function post(msg) {
    var ch = openChannel();
    if (ch) { try { ch.postMessage(msg); } catch (e) {   } }
  }

  function acceptToken(token, share) {
    storeToken(token);
    state.sub = (readClaims(token) || {}).sub || null;
    ssSet(SUB_KEY, state.sub);
    clearManual();
    releaseLock();
    state.signingIn = false;
    state.buttonShown = false;
    clearTimeout(state.fallbackTimer);
    clearTimeout(state.retryTimer);
    state.retryTimer = null;
    if (share) post({ t: 'token', token: token });
    scheduleRefresh(token);
    if (state.ui) state.ui.hideLogin();
    var w = state.waiters; state.waiters = [];
    w.forEach(function (fn) { fn(token); });
  }

  function promptSilently() {
    if (manualOnly()) { if (state.signingIn) showButton(); return; }
    if (state.native) {
      if (!steadyShell() || state.nativeAsk !== 'interactive') askNative(state.signingIn || 'refresh');
      return;
    }
    if (!state.gis) { state.promptPending = true; return; }
    state.promptPending = false;

    if (tooSoon()) { if (state.signingIn) showButton(); return; }
    withSignInLock(function () {

      var t = loadToken();
      if (tokenUsable(t, nowSec()) && refreshDelayMs(t, nowSec()) > 0) { releaseLock(); return; }
      markPrompt();
      count('attempt');
      try {
        state.gis.prompt(function (n) {

          var skipped = n && typeof n.isSkippedMoment === 'function' && n.isSkippedMoment();
          if (skipped) { count('skip'); releaseLock(); if (state.signingIn) showButton(); }
        });
      } catch (e) { releaseLock(); if (state.signingIn) showButton(); }
    });
  }

  function showButton() {
    clearTimeout(state.fallbackTimer);
    if (state.buttonShown) return;
    state.buttonShown = true;
    count('gate');
    if (state.ui) state.ui.showLogin(state.signingIn === 'expired' ? 'expired' : 'start', false);
  }

  function beginSignIn(reason, skipAsk) {
    if (state.signingIn) return;
    state.signingIn = reason === 'expired' ? 'expired' : 'start';
    if (state.ui) state.ui.showLogin(state.signingIn, true);
    armRetry();
    clearTimeout(state.fallbackTimer);
    state.fallbackTimer = setTimeout(function () { if (state.signingIn) showButton(); }, state.native ? NATIVE_WAIT_MS : SILENT_WAIT_MS);
    if (!skipAsk && !state.native && openChannel()) {
      post({ t: 'ask' });
      setTimeout(function () { if (state.signingIn) promptSilently(); }, ASK_WAIT_MS);
    } else {
      promptSilently();
    }
  }

  function scheduleRefresh(token) {
    clearTimeout(state.refreshTimer);
    var ms = refreshDelayMs(token, nowSec());
    if (ms === null) return;
    if (ms === 0 && state.native && steadyShell()) ms = nativeAgainMs(token, nowSec());
    state.refreshTimer = setTimeout(function () {
      var doc = root.document;
      if (doc && doc.visibilityState === 'hidden') return;
      refreshOnce();
    }, ms);
  }

  function refreshOnce() {
    var t = loadToken();
    if (!t || (state.refreshedFor === t && !(state.native && steadyShell()))) return;
    state.refreshedFor = t;
    promptSilently();
    armRetry();
  }

  function armRetry() {
    clearTimeout(state.retryTimer);
    state.retryTimer = null;
    if (manualOnly()) return;
    state.retryTimer = setTimeout(function () {
      state.retryTimer = null;
      if (!retryWanted()) return;
      armRetry();
      if (!(root.document && root.document.visibilityState === 'hidden')) promptSilently();
    }, RETRY_MS);
  }

  function retryWanted() {
    if (state.signingIn) return true;
    var ms = refreshDelayMs(loadToken(), nowSec());
    return ms === 0;
  }
  function onVisible() {
    var doc = root.document;
    if (!doc || doc.visibilityState !== 'visible') return;
    checkShell();
    var t = loadToken();
    var ms = refreshDelayMs(t, nowSec());
    if (state.signingIn) { if ((state.native || !tooSoon()) && !manualOnly()) promptSilently(); return; }
    if (ms === 0) {
      if (tokenUsable(t, nowSec())) refreshOnce();
      else beginSignIn('expired');
    }
  }

  function needToken(reason, skipAsk) {
    if (onLocalPreview()) return Promise.reject(new Error('local'));
    var t = loadToken();
    if (t && tokenUsable(t, nowSec())) return Promise.resolve(t);
    clearToken();
    return new Promise(function (resolve) {
      state.waiters.push(resolve);
      beginSignIn(reason || 'start', skipAsk);
    });
  }

  function onCredential(resp) {
    if (!resp || !resp.credential) return;

    var silent = /^(fedcm_)?auto$/.test(String(resp.select_by || ''));
    if (silent && manualOnly()) { releaseLock(); return; }
    if (silent) count('auto', state.lastPromptAt ? Date.now() - state.lastPromptAt : 0);
    else count('button');
    acceptToken(resp.credential, true);
  }

  function call(action, args, retried) {

    if (retried || ready() || READ_ACTIONS.indexOf(action) < 0) return callNow(action, args, retried);
    var key = JSON.stringify([action, args || []]);
    if (!state.waiting[key]) {
      var done = function () { delete state.waiting[key]; };
      state.waiting[key] = callNow(action, args, retried);
      state.waiting[key].then(done, done);
    }
    return state.waiting[key];
  }

  function ready() { return !onLocalPreview() && tokenUsable(loadToken(), nowSec()); }

  function callNow(action, args, retried) {
    var cfg = root.GINA_CONFIG || {};

    return needToken(retried ? 'expired' : 'start', !!retried).then(function (token) {
      var ctl = READ_ACTIONS.indexOf(action) >= 0 && typeof AbortController === 'function' ? new AbortController() : null;
      var timer = ctl ? setTimeout(function () { ctl.abort(); }, CALL_TIMEOUT_MS) : null;
      var stop = function () { clearTimeout(timer); };
      var req = fetch(cfg.apiUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain;charset=utf-8' },
        body: buildRequest(token, action, args),
        redirect: 'follow',
        credentials: 'omit',
        cache: 'no-store',
        signal: ctl ? ctl.signal : undefined
      }).then(function (r) { return r.json(); });
      req.then(stop, stop);
      return req.then(function (res) { return { res: res, token: token }; });
    }).then(function (o) {
      var res = o.res;
      var kind = classifyResponse(res);
      if (kind === 'ok') return res.result;

      if (kind === 'login' || kind === 'denied') rejectToken(o.token, true);
      if (kind === 'login' && !retried) return call(action, args, true);
      if (kind === 'denied' && state.ui) state.ui.showDenied(res.email || '');
      var err = new Error(kind);
      err.reason = kind;
      throw err;
    });
  }

  function makeRunner(onOk, onErr) {
    return new Proxy({}, {
      get: function (_t, name) {
        if (name === 'withSuccessHandler') return function (f) { return makeRunner(f, onErr); };
        if (name === 'withFailureHandler') return function (g) { return makeRunner(onOk, g); };
        if (typeof name !== 'string') return undefined;
        return function () {
          var args = Array.prototype.slice.call(arguments);
          call(name, args).then(function (r) { if (onOk) onOk(r); }, function (e) { if (onErr) onErr(e); });
        };
      }
    });
  }

  function installRunner() {
    root.google = root.google || {};
    if (!root.google.script) root.google.script = { run: makeRunner(null, null) };
  }

  function initGis(buttonEl) {
    var cfg = root.GINA_CONFIG || {};
    var tries = 0;
    if (onLocalPreview()) { if (state.ui) state.ui.showError('local'); return; }
    if (isNativeShell(root)) {

      state.native = true;
      installRunner();
      renderNativeButton(buttonEl);
      checkShell();
      var tn = loadToken();
      if (tokenUsable(tn, nowSec())) scheduleRefresh(tn);
      if (root.document && root.document.addEventListener) root.document.addEventListener('visibilitychange', onVisible);
      return;
    }
    openChannel();
    var t0 = loadToken();
    if (tokenUsable(t0, nowSec())) scheduleRefresh(t0);
    if (root.document && root.document.addEventListener) root.document.addEventListener('visibilitychange', onVisible);
    (function wait() {
      var g = root.google && root.google.accounts && root.google.accounts.id;
      if (!g) { if (tries++ < 100) return setTimeout(wait, 100); if (state.ui) state.ui.showError('gis'); return; }
      installRunner();

      g.initialize({ client_id: cfg.clientId, callback: onCredential, auto_select: true, cancel_on_tap_outside: false,
        use_fedcm_for_prompt: true, use_fedcm_for_button: true, button_auto_select: true, itp_support: true });
      if (buttonEl) g.renderButton(buttonEl, { type: 'standard', theme: 'filled_blue', size: 'large', text: 'signin_with', shape: 'pill', locale: 'ja',
        click_listener: markPrompt });
      state.gis = g;
      if (state.promptPending) promptSilently();
    })();
  }

  function forget() {
    clearToken();
    clearTimeout(state.refreshTimer);
    clearTimeout(state.retryTimer);
    state.retryTimer = null;
    state.sub = null;
    ssSet(SUB_KEY, null);
    state.waiting = {};
    state.refreshedFor = null;
    state.nativeAsk = null;
    state.signingIn = false;
    state.buttonShown = false;
    clearTimeout(state.fallbackTimer);
  }

  function signOut(localOnly) {
    forget();
    setManual(!!localOnly);
    if (!localOnly) {
      try { root.localStorage.setItem(SIGNOUT_KEY, String(nowSec())); } catch (e) {   }
      post({ t: 'signout' });
    }
    if (state.native) { postNative({ t: 'signout' }); return; }
    try { root.google.accounts.id.disableAutoSelect(); } catch (e) {   }
    try { root.navigator.credentials.preventSilentAccess(); } catch (e) {   }
  }

  var api = {
    readClaims: readClaims, tokenUsable: tokenUsable, classifyResponse: classifyResponse, buildRequest: buildRequest,
    isLocalPreview: isLocalPreview, isNativeShell: isNativeShell, nativeVerdict: nativeVerdict, nativeAgainMs: nativeAgainMs, outdatedShell: outdatedShell,
    nativeCaps: nativeCaps, nativeRequest: nativeRequest, lockState: lockState,
    isNative: function () { return state.native; }, shouldAdopt: shouldAdopt, tokenTrusted: tokenTrusted, refreshDelayMs: refreshDelayMs,
    bumpStats: bumpStats, RETRY_MS: RETRY_MS, EXP_MARGIN_SEC: EXP_MARGIN_SEC, REFRESH_LEAD_SEC: REFRESH_LEAD_SEC,
    call: call, ready: ready, renew: function () { if (!ready()) beginSignIn('expired'); }, stats: loadStats, installRunner: installRunner, initGis: initGis, signOut: signOut,
    currentEmail: function () { var c = readClaims(loadToken()); return (c && c.email) || ''; },
    setUi: function (ui) { state.ui = ui; }
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.GinaGate = api;
})(typeof window !== 'undefined' ? window : globalThis);
