/* Blackhat & Co. cookie consent + Google Analytics loader.
 *
 * - Nothing is sent to Google, and no Google script loads, until the visitor accepts.
 * - Choice is kept in localStorage ("bh_consent"), re-asked after 12 months. No cookie is set by this file.
 * - GA4 runs with ad storage, ad personalisation and Google signals switched off.
 *
 * >>> Paste your GA4 Measurement ID below (Admin > Data streams > Web). Leave empty to disable GA. <<<
 */
(function () {
  'use strict';

  var GA_ID = 'G-8D5PG3J3Q6'; // GA4 web stream for blackhatandco.com

  var KEY = 'bh_consent', MAX_AGE = 365 * 864e5, VERSION = 1;
  var doc = document, state = null, banner = null, gaLoaded = false;

  /* ---------- storage ---------- */
  function read() {
    try {
      var s = JSON.parse(localStorage.getItem(KEY));
      if (s && s.v === VERSION && typeof s.a === 'boolean' && Date.now() - s.ts < MAX_AGE) return s;
    } catch (e) {}
    return null;
  }
  function write(a) {
    state = { v: VERSION, a: a, ts: Date.now() };
    try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) {}
  }

  /* ---------- Google Analytics ---------- */
  function gtag() { window.dataLayer.push(arguments); }
  function loadGA() {
    if (!GA_ID) return;
    window['ga-disable-' + GA_ID] = false;
    if (gaLoaded) { gtag('consent', 'update', { analytics_storage: 'granted' }); return; }
    gaLoaded = true;
    window.dataLayer = window.dataLayer || [];
    gtag('consent', 'default', { analytics_storage: 'denied', ad_storage: 'denied', ad_user_data: 'denied', ad_personalization: 'denied' });
    gtag('consent', 'update', { analytics_storage: 'granted' });
    gtag('js', new Date());
    gtag('config', GA_ID, { allow_google_signals: false, allow_ad_personalization_signals: false });
    var s = doc.createElement('script');
    s.async = true;
    s.src = 'https://www.googletagmanager.com/gtag/js?id=' + encodeURIComponent(GA_ID);
    doc.head.appendChild(s);
  }
  function unloadGA() {
    if (!GA_ID) return;
    window['ga-disable-' + GA_ID] = true;
    if (gaLoaded) gtag('consent', 'update', { analytics_storage: 'denied' });
    // remove GA cookies (_ga, _ga_XXXX) on this host and its parent domain
    var host = location.hostname, parts = host.split('.'), domains = [host, '.' + host];
    if (parts.length > 2) domains.push('.' + parts.slice(-2).join('.'));
    else if (parts.length === 2) domains.push('.' + host);
    doc.cookie.split(';').forEach(function (c) {
      var n = c.split('=')[0].trim();
      if (n === '_ga' || n.indexOf('_ga_') === 0 || n === '_gid' || n.indexOf('_gat') === 0) {
        domains.forEach(function (d) { doc.cookie = n + '=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/; domain=' + d; });
        doc.cookie = n + '=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
      }
    });
  }
  function apply(a) { if (a) loadGA(); else unloadGA(); }

  /* ---------- UI ---------- */
  var CSS = [
    '.bhc{position:fixed;left:20px;bottom:20px;z-index:600;width:min(440px,calc(100vw - 40px));background:#0a0a0a;color:#f4f4f1;',
    'border:1px solid rgba(255,255,255,.18);border-top:3px solid #e5161c;padding:20px 20px 18px;font-family:"Space Grotesk","Helvetica Neue",Arial,sans-serif;',
    'font-size:.92rem;line-height:1.5;box-shadow:0 24px 60px rgba(0,0,0,.55);transform:translateY(24px);opacity:0;visibility:hidden;',
    'transition:transform .6s cubic-bezier(.16,1,.3,1),opacity .4s ease,visibility 0s linear .6s;max-height:calc(100vh - 40px);overflow:hidden auto}',
    '.bhc.is-open{transform:none;opacity:1;visibility:visible;transition-delay:0s}',
    '.bhc *{box-sizing:border-box}',
    '.bhc__eyebrow{font-family:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;font-size:.7rem;letter-spacing:.1em;text-transform:uppercase;color:#e5161c;margin:0 0 10px}',
    '.bhc p{margin:0}',
    '.bhc__text{opacity:.88}',
    '.bhc__row{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-top:16px}',
    '.bhc__btn{appearance:none;cursor:pointer;flex:1 1 0;min-width:120px;padding:.8em 1em;font-family:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;font-size:.74rem;letter-spacing:.1em;text-transform:uppercase;',
    'border:1px solid #f4f4f1;background:transparent;color:#f4f4f1;transition:background .25s ease,color .25s ease,border-color .25s ease}',
    '.bhc__btn:hover{background:#f4f4f1;color:#0a0a0a}',
    '.bhc__btn--yes{background:#e5161c;border-color:#e5161c;color:#fff}',
    '.bhc__btn--yes:hover{background:#fff;border-color:#fff;color:#0a0a0a}',
    '.bhc__more{appearance:none;cursor:pointer;background:none;border:0;padding:0;margin-top:12px;color:#8a8a85;font-family:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;font-size:.7rem;letter-spacing:.1em;text-transform:uppercase;text-decoration:underline;text-underline-offset:3px}',
    '.bhc__more:hover{color:#f4f4f1}',
    '.bhc__details{display:none;margin-top:12px;padding-top:12px;border-top:1px solid rgba(255,255,255,.14);font-size:.84rem;opacity:.9}',
    '.bhc__details.is-open{display:block;max-height:42vh;overflow-y:auto}',
    '.bhc__details dt{font-family:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;font-size:.68rem;letter-spacing:.08em;text-transform:uppercase;color:#f4f4f1;margin-top:10px}',
    '.bhc__details dt:first-child{margin-top:0}',
    '.bhc__details dd{margin:2px 0 0;color:rgba(244,244,241,.75)}',
    '.bhc__details a{text-decoration:underline;text-underline-offset:3px}',
    '.bhc :focus-visible{outline:2px solid #e5161c;outline-offset:3px}',
    'html.cursor-on .bhc,html.cursor-on .bhc *{cursor:auto}',
    'html.cursor-on .bhc button,html.cursor-on .bhc a{cursor:pointer}',
    '@media (max-width:520px){.bhc{left:10px;right:10px;bottom:10px;width:auto;padding:16px}.bhc__btn{min-width:0}}',
    '@media (prefers-reduced-motion:reduce){.bhc{transition:none;transform:none}}'
  ].join('');

  function build() {
    if (banner) return banner;
    var st = doc.createElement('style');
    st.textContent = CSS;
    doc.head.appendChild(st);

    banner = doc.createElement('div');
    banner.className = 'bhc';
    banner.setAttribute('role', 'dialog');
    banner.setAttribute('aria-labelledby', 'bhcTitle');
    banner.setAttribute('aria-describedby', 'bhcText');
    banner.innerHTML =
      '<p class="bhc__eyebrow" id="bhcTitle">// Cookies &amp; analytics</p>' +
      '<p class="bhc__text" id="bhcText">With your OK we use Google Analytics, which sets cookies, to see which pages are useful. Nothing is counted and nothing goes to Google unless you accept.</p>' +
      '<div class="bhc__row">' +
        '<button type="button" class="bhc__btn bhc__btn--yes" data-bhc="yes">Accept analytics</button>' +
        '<button type="button" class="bhc__btn" data-bhc="no">Decline</button>' +
      '</div>' +
      '<button type="button" class="bhc__more" aria-expanded="false" aria-controls="bhcDetails">Details</button>' +
      '<dl class="bhc__details" id="bhcDetails">' +
        '<dt>Essential</dt><dd>Remembers this choice in your browser (local storage). Always on.</dd>' +
                '<dt>Google Analytics (optional)</dt><dd>Sets the _ga cookies and sends usage data to Google. Off unless you accept. Advertising features and Google signals stay disabled.</dd>' +
        '<dd style="margin-top:10px"><a href="/privacy/#cookies">Read the privacy page</a></dd>' +
      '</dl>';
    doc.body.appendChild(banner);

    var more = banner.querySelector('.bhc__more'), details = banner.querySelector('.bhc__details');
    more.addEventListener('click', function () {
      var open = !details.classList.contains('is-open');
      details.classList.toggle('is-open', open);
      more.setAttribute('aria-expanded', open ? 'true' : 'false');
      more.textContent = open ? 'Hide details' : 'Details';
    });
    banner.addEventListener('click', function (e) {
      var b = e.target.closest('[data-bhc]');
      if (!b) return;
      choose(b.getAttribute('data-bhc') === 'yes');
    });
    banner.addEventListener('keydown', function (e) { if (e.key === 'Escape' && state) close(); });
    return banner;
  }

  function open(focus) {
    build();
    banner.classList.add('is-open');
    if (focus) { var b = banner.querySelector(state && state.a ? '[data-bhc="no"]' : '[data-bhc="yes"]'); if (b) b.focus(); }
  }
  function close() { if (banner) banner.classList.remove('is-open'); }

  function choose(a) {
    write(a);
    apply(a);
    close();
    try { window.dispatchEvent(new CustomEvent('bh:consent', { detail: { analytics: a } })); } catch (e) {}
  }

  /* wait until the home page preloader has finished so the banner doesn't sit on top of it */
  function whenReady(cb) {
    var l = doc.querySelector('.loader');
    if (!l) return cb();
    var t0 = Date.now();
    (function wait() {
      if (getComputedStyle(l).display === 'none' || Date.now() - t0 > 9000) cb(); else setTimeout(wait, 250);
    })();
  }

  function init() {
    state = read();
    if (state) apply(state.a);
    else whenReady(function () { setTimeout(function () { open(false); }, 600); });

    doc.addEventListener('click', function (e) {
      var t = e.target.closest && e.target.closest('[data-cookie-settings]');
      if (t) { e.preventDefault(); open(true); }
    });
    window.bhConsent = {
      open: function () { open(true); },
      get: function () { return state ? state.a : null; },
      reset: function () { try { localStorage.removeItem(KEY); } catch (e) {} state = null; unloadGA(); open(true); }
    };
  }

  if (doc.readyState === 'loading') doc.addEventListener('DOMContentLoaded', init); else init();
})();
