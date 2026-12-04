/* Ashton's Origami service worker: shows notifications sent by the app's server and opens the right page when one is tapped.
   It doesn't cache anything; the app always loads fresh from the server. */
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));

self.addEventListener("push", e => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (err) { d = {body: e.data ? e.data.text() : ""}; }
  e.waitUntil(self.registration.showNotification(d.title || "Ashton's Origami", {
    body: d.body || "",
    tag: d.tag || undefined,
    icon: "/icon-192.png",
    badge: "/icon-192.png",
    data: {url: d.url || "./"}
  }));
});

self.addEventListener("notificationclick", e => {
  e.notification.close();
  const url = new URL((e.notification.data && e.notification.data.url) || "./", self.registration.scope).href;
  e.waitUntil((async () => {
    const wins = await self.clients.matchAll({type: "window", includeUncontrolled: true});
    for (const w of wins) {
      if (w.url.startsWith(self.registration.scope)) {
        await w.focus();
        w.postMessage({go: new URL(url).hash.replace(/^#\/?/, "")});
        return;
      }
    }
    await self.clients.openWindow(url);
  })());
});

self.addEventListener("pushsubscriptionchange", e => {
  // the device replaced its subscription: tell the app the new one (the page does the same when it next opens)
  e.waitUntil((async () => {
    try {
      const old = e.oldSubscription;
      const opts = old ? old.options : null;
      const sub = e.newSubscription || (opts ? await self.registration.pushManager.subscribe(opts) : null);
      if (sub) await fetch("/api/push", {method: "POST", credentials: "same-origin", headers: {"Content-Type": "application/json", "X-AO": "1"},
        body: JSON.stringify({act: "subscribe", subscription: sub.toJSON(), origin: self.location.origin})});
    } catch (err) { /* the page re-subscribes on its next visit */ }
  })());
});
