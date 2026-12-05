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

document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-copy]");
  if (btn) copyText(baseUrl() + btn.dataset.copy);
});

document.addEventListener("submit", (e) => {
  const form = e.target.closest("form[data-confirm]");
  if (form && !window.confirm(form.dataset.confirm)) e.preventDefault();
});
