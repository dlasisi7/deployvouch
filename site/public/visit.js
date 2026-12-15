// Counts one arrival per tab, with the ?from= tag and the referring site. No cookies.
(() => {
  try {
    if (navigator.doNotTrack === '1' || navigator.globalPrivacyControl || sessionStorage.getItem('visit')) return;
    const ref = document.referrer ? new URL(document.referrer).host : '';
    if (ref === location.host) return;
    const q = new URLSearchParams(location.search);
    const from = q.get('from') || q.get('utm_source') || '';
    const body = new Blob([JSON.stringify({ path: location.pathname, from, ref })], { type: 'application/json' });
    if (navigator.sendBeacon('/api/visit', body)) sessionStorage.setItem('visit', '1');
  } catch (e) {}
})();
