// Tiny progressive enhancement (loaded from 'self', so it passes the strict CSP).
document.querySelectorAll('form[data-confirm]').forEach(function (f) {
  f.addEventListener('submit', function (e) { if (!confirm(f.dataset.confirm)) e.preventDefault(); });
});
document.querySelectorAll('.drop').forEach(function (z) {
  var input = z.querySelector('input[type=file]'), label = z.querySelector('.name');
  ['dragenter', 'dragover'].forEach(function (n) { z.addEventListener(n, function (e) { e.preventDefault(); z.classList.add('over'); }); });
  ['dragleave', 'drop'].forEach(function (n) { z.addEventListener(n, function () { z.classList.remove('over'); }); });
  z.addEventListener('drop', function (e) { e.preventDefault(); if (e.dataTransfer.files.length) { input.files = e.dataTransfer.files; show(); } });
  input.addEventListener('change', show);
  function show() { if (input.files.length) label.textContent = input.files[0].name + ' (' + Math.round(input.files[0].size / 1024) + ' KB)'; }
});
// Password strength meter (advisory only - the server enforces the real policy).
document.querySelectorAll('input[data-meter]').forEach(function (i) {
  var out = document.getElementById(i.dataset.meter);
  i.addEventListener('input', function () {
    var v = i.value, s = 0;
    if (v.length >= 12) s++; if (/[a-z]/.test(v) && /[A-Z]/.test(v)) s++; if (/\d/.test(v)) s++; if (/[^A-Za-z0-9]/.test(v)) s++;
    out.textContent = v ? ['Too weak', 'Weak', 'Fair', 'Good', 'Strong'][s] : '-';
    out.className = 'badge ' + (s >= 4 ? 'ok' : s >= 2 ? 'warn' : 'bad');
  });
});
