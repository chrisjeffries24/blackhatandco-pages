/* Case-file type filter. Chips are built here, so without JavaScript every card simply shows. */
(function () {
  var list = document.getElementById('casegal');
  if (!list) return;
  var cards = [].slice.call(list.querySelectorAll('.casecard[data-type]'));
  var LABEL = {
    'phishing': 'Phishing infrastructure', 'threat-data': 'Threat data and exposure', 'actor': 'Threat actor profiles', 'exposure': 'Exposure scans', 'supply': 'Software supply chain', 'disclosure': 'Regulatory filings', 'influence': 'Influence operations',
    'method': 'Method and tooling', 'health': 'Health evidence', 'food': 'Food and climate evidence', 'market': 'Market and competition'
  };
  var counts = {};
  cards.forEach(function (c) { var t = c.getAttribute('data-type'); counts[t] = (counts[t] || 0) + 1; });
  var nav = document.createElement('div');
  nav.className = 'casefilter mono';
  nav.setAttribute('role', 'group');
  nav.setAttribute('aria-label', 'Filter case files by type');
  var status = document.createElement('p');
  status.className = 'casefilter__status mono';
  status.setAttribute('aria-live', 'polite');
  var buttons = {};
  function add(key, text, n) {
    var b = document.createElement('button');
    b.type = 'button';
    b.setAttribute('data-filter', key);
    b.innerHTML = text + ' <span>' + n + '</span>';
    b.addEventListener('click', function () { apply(key, true); });
    buttons[key] = b;
    nav.appendChild(b);
  }
  add('all', 'All', cards.length);
  Object.keys(LABEL).forEach(function (k) { if (counts[k]) add(k, LABEL[k], counts[k]); });
  function apply(key, push) {
    if (!buttons[key]) key = 'all';
    var shown = 0;
    cards.forEach(function (c) {
      var on = key === 'all' || c.getAttribute('data-type') === key;
      c.hidden = !on;
      if (on) shown++;
    });
    Object.keys(buttons).forEach(function (k) { buttons[k].setAttribute('aria-pressed', String(k === key)); });
    status.textContent = key === 'all' ? 'Showing all ' + shown + ' case files' : 'Showing ' + shown + ' case file' + (shown === 1 ? '' : 's') + ': ' + LABEL[key];
    if (push && history.replaceState) history.replaceState(null, '', key === 'all' ? location.pathname : '#' + key);
  }
  list.parentNode.insertBefore(nav, list);
  list.parentNode.insertBefore(status, list);
  apply(location.hash.replace('#', ''), false);
  window.addEventListener('hashchange', function () { apply(location.hash.replace('#', ''), false); });
})();
