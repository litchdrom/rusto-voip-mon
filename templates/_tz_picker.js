// TZ dropdown: form-submit on change.
//
// The form posts the chosen offset to /tz, which stores it in the
// session cookie and redirects back to `next`. The redirect target is
// the current URL without the tz parameters, so the freshly-set
// cookie is not shadowed by a stale URL param (the server strips them
// too, but doing it here means the noscript fallback works as well).
(function() {
  const select = document.getElementById('tz-select');
  const form   = document.getElementById('tz-form');
  const next   = document.getElementById('tz-next');
  const status = document.getElementById('tz-status');
  if (!select || !form) {
    return;
  }
  if (next && !next.value) {
    const u = new URL(window.location.href);
    u.searchParams.delete('tz_offset_secs');
    u.searchParams.delete('tz_offset_hours');
    next.value = u.pathname + u.search;
  }
  select.addEventListener('change', function() {
    if (status) {
      status.textContent = 'applying...';
      status.className = 'tz-status tz-status-pending';
    }
    setTimeout(function() {
      form.submit();
    }, 100);
  });
})();
