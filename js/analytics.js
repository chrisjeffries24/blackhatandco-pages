/* Blackhat & Co. first-party analytics beacon.
   Cookieless: stores nothing in the browser and sends no IP-derived id; the server keeps only a
   daily-rotating hash. Honours Do Not Track and Global Privacy Control. */
(function () {
  'use strict';
  /* The collector (analytics/server.js) needs a Node service, which GitHub Pages cannot run.
     Leave false on the live site; set true only where that service is deployed (see Dockerfile). */
  var ENABLED = false;
  if (!ENABLED) return;
  var nav = navigator;
  if (nav.doNotTrack === '1' || window.doNotTrack === '1' || nav.globalPrivacyControl) return;
  try { if (localStorage.getItem('bh_ignore') === '1') return; } catch (e) {}

  var ENDPOINT = '/_/e';

  function send(payload) {
    var body = JSON.stringify(payload);
    try {
      if (nav.sendBeacon && nav.sendBeacon(ENDPOINT, new Blob([body], { type: 'text/plain' }))) return;
    } catch (e) {}
    try { fetch(ENDPOINT, { method: 'POST', body: body, keepalive: true, headers: { 'Content-Type': 'text/plain' } }); } catch (e) {}
  }

  function page() {
    var q = new URLSearchParams(location.search);
    send({
      k: 'pv',
      p: location.pathname,
      r: document.referrer || '',
      w: window.innerWidth || 0,
      l: nav.language || '',
      s: q.get('utm_source') || q.get('ref') || ''
    });
  }

  function track(name) { if (name) send({ k: 'ev', p: location.pathname, n: String(name) }); }
  window.bhTrack = track;

  /* auto events: downloads, mail links, contact form */
  document.addEventListener('click', function (e) {
    var a = e.target.closest && e.target.closest('a[href]');
    if (!a) return;
    var href = a.getAttribute('href') || '';
    if (/^mailto:/i.test(href)) track('mailto_click');
    else if (/\/downloads\//i.test(href)) track('download: ' + href.split('?')[0].split('/').pop().toLowerCase());
  }, true);
  document.addEventListener('submit', function (e) {
    if (e.target && e.target.id === 'contactForm') track('contact_form_submit');
  }, true);

  /* consent choices (fired by js/consent.js) */
  window.addEventListener('bh:consent', function (e) {
    track(e.detail && e.detail.analytics ? 'consent_accept' : 'consent_decline');
  });

  if (document.visibilityState === 'prerender') {
    document.addEventListener('visibilitychange', function once() { document.removeEventListener('visibilitychange', once); page(); });
  } else page();
})();
