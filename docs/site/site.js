// Deep links open their collapsed ancestors; j/k move between rule panels; / searches search.json.
(function () {
  function reveal() {
    var el = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (!el) return;
    for (var p = el; p; p = p.parentElement) if (p.tagName === 'DETAILS') p.open = true;
    var own = el.querySelector(':scope > details.rulepath'); if (own) own.open = true;
    el.scrollIntoView();
    if (el.classList.contains('rule')) el.focus({ preventScroll: true });
  }
  window.addEventListener('hashchange', reveal);
  reveal();

  document.querySelectorAll('[data-toggle]').forEach(function (b) {
    b.addEventListener('click', function () {
      var open = b.dataset.toggle === 'open';
      document.querySelectorAll('main details').forEach(function (d) { d.open = open; });
    });
  });

  document.querySelectorAll('[data-section]').forEach(function (b) {
    b.addEventListener('click', function () {
      var open = b.dataset.section === 'open';
      for (var el = b.closest('h2').nextElementSibling; el && el.tagName !== 'H2'; el = el.nextElementSibling)
        el.querySelectorAll('details').forEach(function (d) { d.open = open; });
    });
  });

  var panels = Array.prototype.slice.call(document.querySelectorAll('.rule'));
  var box = document.getElementById('q'), hits = document.getElementById('hits'), index = null;
  document.addEventListener('keydown', function (e) {
    if (e.target === box) { if (e.key === 'Escape') { box.blur(); hits.innerHTML = ''; } return; }
    if (e.key === '/') { e.preventDefault(); box.focus(); return; }
    if ((e.key !== 'j' && e.key !== 'k') || !panels.length) return;
    var y = window.scrollY + 2, cur = -1;
    panels.forEach(function (p, i) { if (p.offsetTop <= y) cur = i; });
    var next = Math.min(panels.length - 1, Math.max(0, cur + (e.key === 'j' ? 1 : -1)));
    history.replaceState(null, '', '#' + panels[next].id);
    panels[next].scrollIntoView();
    panels[next].focus({ preventScroll: true });
  });

  function search() {
    var words = box.value.toLowerCase().split(/\s+/).filter(Boolean);
    if (!words.length) { hits.innerHTML = ''; return; }
    var found = index.filter(function (e) {
      var t = (e.title + ' ' + e.text).toLowerCase();
      return words.every(function (w) { return t.indexOf(w) >= 0; });
    }).slice(0, 25);
    hits.innerHTML = found.map(function (e) {
      return '<a href="' + e.url + '"><small>' + e.kind + '</small> ' + e.title.replace(/</g, '&lt;') + '</a>';
    }).join('') || '<small>no match</small>';
  }
  box.addEventListener('input', function () {
    if (index) return search();
    fetch('search.json').then(function (r) { return r.json(); }).then(function (j) { index = j; search(); })
      .catch(function () { hits.innerHTML = '<small>search needs the site served over http</small>'; });
  });
})();
