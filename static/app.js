// Small helpers shared by every page (no inline scripts: the CSP forbids them).

// Share links use the server's public address (its real network address or
// SHARE_BASE_URL), not whatever host this page was opened with.
function baseUrl() {
  const meta = document.querySelector('meta[name="share-base-url"]');
  return (meta && meta.content) || location.origin;
}

function toast(message) {
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = message;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 2000);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Lien copié");
  } catch {
    window.prompt("Copiez ce lien :", text);
  }
}

// Anti-CSRF token of the session, sent with every upload API call.
function csrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return (meta && meta.content) || "";
}

// Key of an end-to-end encrypted share whose key travels in the link. The
// server never has it: it is kept in this browser when the share is created.
function storedShareKey(id) {
  try {
    const key = localStorage.getItem("share-key:" + id);
    return key && /^[\w-]+$/.test(key) ? key : null;
  } catch {
    return null;
  }
}

document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-copy]");
  if (!btn) return;
  let link = baseUrl() + btn.dataset.copy;
  const id = btn.dataset.keyFor;
  if (id) {
    const fromPage = location.pathname === "/s/" + id && /^#k=[\w-]+$/.test(location.hash) ? location.hash.slice(3) : null;
    const key = fromPage || storedShareKey(id);
    if (!key) {
      toast("Clé absente de ce navigateur : utilisez le lien complet copié à la création.");
      return;
    }
    link += "#k=" + key;
  }
  copyText(link);
});

// Disk space of the server (pages with #disk): refreshed every 15 seconds so
// the figure stays current, and shared with the upload page, which refuses a
// selection that cannot fit.
const Disk = (() => {
  const el = document.getElementById("disk");
  const listeners = [];
  let info = el ? { usable: Number(el.dataset.usable), used_pct: Number(el.dataset.used) } : null;

  function apply(d) {
    info = d;
    if (!el || !d) return;
    for (const node of el.querySelectorAll("[data-disk]")) {
      if (d[node.dataset.disk] !== undefined) node.textContent = d[node.dataset.disk];
    }
    const bar = el.querySelector(".disk-bar");
    bar.firstElementChild.style.width = d.used_pct + "%";
    bar.setAttribute("aria-valuenow", d.used_pct);
    bar.setAttribute("aria-label", `Disque utilisé à ${d.used_pct} %`);
    el.classList.toggle("low", d.low);
    el.querySelector("[data-disk-warn]").hidden = !d.low;
    listeners.forEach((f) => f(d));
  }

  async function refresh() {
    if (!el) return info;
    try {
      const res = await fetch(el.closest("[data-disk-url]")?.dataset.diskUrl || "/api/disk", { credentials: "same-origin" });
      if (res.ok) apply(await res.json());
    } catch { /* offline: keep the last figure */ }
    return info;
  }

  if (el) {
    el.querySelector(".disk-bar").firstElementChild.style.width = info.used_pct + "%";
    setInterval(() => document.visibilityState === "visible" && refresh(), 15000);
    document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && refresh());
  }
  return { get: () => info, refresh, onChange: (f) => listeners.push(f) };
})();

// Keeps the link's #fragment (the decryption key) across the password form,
// whose redirect would otherwise drop it.
document.addEventListener("submit", (e) => {
  const form = e.target.closest("form[data-keep-hash]");
  if (form && location.hash) form.action = form.getAttribute("action") + location.hash;
});

document.addEventListener("submit", (e) => {
  const form = e.target.closest("form[data-confirm]");
  if (form && !window.confirm(form.dataset.confirm)) e.preventDefault();
});

// Recherche dans la liste des partages : masque les lignes qui ne correspondent pas.
document.addEventListener("input", (e) => {
  if (!e.target.matches("[data-filter]")) return;
  const q = e.target.value.trim().toLowerCase();
  document.querySelectorAll("tr.share-row").forEach((row) => {
    row.hidden = q !== "" && !row.textContent.toLowerCase().includes(q);
  });
});

// Déconnexion : on efface aussi la clé mémorisée sur cet appareil avant de quitter.
document.addEventListener("submit", (e) => {
  const form = e.target;
  if (!form.matches || !form.matches('form[action="/logout"]') || form.dataset.cleared) return;
  e.preventDefault();
  const go = () => { form.dataset.cleared = "1"; form.submit(); };
  try {
    const req = indexedDB.deleteDatabase("share-device");
    req.onsuccess = go;
    req.onerror = go;
    req.onblocked = go;
  } catch {
    go();
  }
});
