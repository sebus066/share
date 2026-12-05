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
