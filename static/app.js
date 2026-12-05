// Small helpers shared by every page (no inline scripts: the CSP forbids them).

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

document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-copy]");
  if (btn) copyText(location.origin + btn.dataset.copy);
});

document.addEventListener("submit", (e) => {
  const form = e.target.closest("form[data-confirm]");
  if (form && !window.confirm(form.dataset.confirm)) e.preventDefault();
});
