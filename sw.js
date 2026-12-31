// Billing Work Tool -- daily work notification. The Google script sends an empty "wake-up" push at about 8:30 am;
// this worker then fetches the person's own Hindi message (counts only) and shows it.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
function idbGet(k) {
  return new Promise((res) => {
    const r = indexedDB.open('bwt', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onsuccess = () => { try { const q = r.result.transaction('k').objectStore('k').get(k); q.onsuccess = () => res(q.result); q.onerror = () => res(null); } catch (e) { res(null); } };
    r.onerror = () => res(null);
  });
}
self.addEventListener('push', (e) => e.waitUntil((async () => {
  let t = '🔔 आज का काम', b = 'अपना काम देखने के लिए टैप करें', tab = '', extra = [];
  try {
    const c = await idbGet('push');
    if (c && c.url) {
      const r = await fetch(`${c.url}?action=pmsg&key=${encodeURIComponent(c.key)}&uid=${encodeURIComponent(c.uid)}&t=${Date.now()}`);
      const j = await r.json(); if (j.ok && j.t) { t = j.t; b = j.b || ''; tab = j.tab || ''; extra = j.x || []; }
    }
  } catch (err) { /* show the plain message */ }
  await self.registration.showNotification(t, { body: b, icon: 'icon-192.png', badge: 'icon-192.png', tag: 'bwt-daily', renotify: true, data: { tab } });
  for (let i = 0; i < extra.length; i++) await self.registration.showNotification(extra[i].t, { body: extra[i].b || '', icon: 'icon-192.png', badge: 'icon-192.png', tag: 'bwt-daily-' + i, renotify: true, data: { tab: extra[i].tab || '' } });
})()));
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const url = new URL('./' + (e.notification.data && e.notification.data.tab ? '?tab=' + e.notification.data.tab : ''), self.registration.scope).href;
  e.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of all) if (c.url.startsWith(self.registration.scope)) { try { await c.navigate(url); } catch (err) {} return c.focus(); }
    return self.clients.openWindow(url);
  })());
});
