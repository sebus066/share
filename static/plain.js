// Cloud partagé : fichiers en clair, dossiers partageables.
// Tout le texte est inséré avec textContent (jamais innerHTML).
(() => {
  "use strict";

  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const $ = (id) => document.getElementById(id);
  const ROLE_LABEL = { owner: "Propriétaire", write: "Modification", read: "Lecture seule" };

  // Chemin courant : pile de { id, name } ; la racine a id = null.
  let path = [{ id: null, name: "Accueil" }];
  let current = { folder: null, role: null };

  function showError(message) {
    const el = $("plain-error");
    el.textContent = message;
    el.hidden = !message;
  }

  async function api(url, { method = "GET", body, raw = false, headers = {} } = {}) {
    const opts = { method, credentials: "same-origin", headers: { ...headers } };
    if (method !== "GET") opts.headers["X-CSRF-Token"] = csrf;
    if (body instanceof Blob) {
      opts.body = body;
    } else if (body !== undefined) {
      opts.body = JSON.stringify(body);
      opts.headers["content-type"] = "application/json";
    }
    const res = await fetch(url, opts);
    if (raw) return res;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Erreur ${res.status}`);
    return data;
  }

  function fmtSize(n) {
    if (n < 1024) return `${n} o`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} Ko`;
    if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} Mo`;
    return `${(n / 1024 / 1024 / 1024).toFixed(2)} Go`;
  }

  function fmtDate(ts) {
    return new Date(ts * 1000).toLocaleString("fr-FR", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
  }

  function button(label, onClick, extra = "") {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn btn-small btn-ghost" + (extra ? " " + extra : "");
    b.textContent = label;
    b.addEventListener("click", onClick);
    return b;
  }

  function renderPath() {
    const nav = $("plain-path");
    nav.replaceChildren();
    path.forEach((step, i) => {
      if (i > 0) nav.append(" / ");
      if (i === path.length - 1) {
        const span = document.createElement("span");
        span.textContent = step.name;
        nav.append(span);
      } else {
        const a = document.createElement("a");
        a.href = "#";
        a.textContent = step.name;
        a.addEventListener("click", (e) => {
          e.preventDefault();
          path = path.slice(0, i + 1);
          load().catch((err) => showError(err.message));
        });
        nav.append(a);
      }
    });
  }

  function row(name, meta, actions) {
    const li = document.createElement("li");
    li.className = "plain-row";
    const title = document.createElement("span");
    title.className = "plain-name";
    title.textContent = name;
    const info = document.createElement("span");
    info.className = "plain-meta muted small";
    info.textContent = meta;
    li.append(title, info, ...actions);
    return li;
  }

  async function load() {
    showError("");
    const data = await api(path.at(-1).id ? `/api/plain/list?folder=${encodeURIComponent(path.at(-1).id)}` : "/api/plain/list");
    current = { folder: data.folder, role: data.folder ? data.folder.role : null };
    renderPath();
    // À la racine, on crée ses propres dossiers ; dans un dossier, il faut le droit de modification.
    const canWrite = path.length === 1 || current.role === "owner" || current.role === "write";
    $("plain-new-folder").hidden = !canWrite;
    $("plain-upload-label").hidden = !canWrite;
    $("plain-share").hidden = current.role !== "owner";

    const list = $("plain-list");
    list.replaceChildren();
    for (const f of data.folders) {
      const actions = [button("Ouvrir", () => {
        path.push({ id: f.id, name: f.name });
        load().catch((err) => showError(err.message));
      })];
      if (f.role === "owner") {
        actions.push(button("Renommer", () => renameFolder(f)));
        actions.push(button("Supprimer", () => deleteFolder(f), "danger"));
      } else if (f.role === "write") {
        actions.push(button("Renommer", () => renameFolder(f)));
      }
      const meta = f.owner && f.role !== "owner" ? `Partagé par ${f.owner} · ${ROLE_LABEL[f.role]}` : ROLE_LABEL[f.role];
      list.append(row("📁 " + f.name, meta, actions));
    }
    for (const file of data.files) {
      const link = document.createElement("a");
      link.className = "btn btn-small btn-ghost";
      link.href = `/api/plain/files/${file.id}`;
      link.textContent = "Télécharger";
      link.setAttribute("download", "");
      const actions = [link];
      if (file.role === "owner" || file.role === "write") {
        actions.push(button("Supprimer", () => deleteFile(file), "danger"));
      }
      list.append(row(file.name, `${fmtSize(file.size)} · ${fmtDate(file.created_at)}`, actions));
    }
    $("plain-empty").hidden = data.folders.length + data.files.length > 0;
  }

  async function newFolder() {
    const name = prompt("Nom du dossier ?");
    if (!name) return;
    await api("/api/plain/folders", { method: "POST", body: { name, parent: path.at(-1).id } });
    await load();
  }

  async function renameFolder(f) {
    const name = prompt("Nouveau nom ?", f.name);
    if (!name || name === f.name) return;
    await api(`/api/plain/folders/${f.id}/rename`, { method: "POST", body: { name } });
    await load();
  }

  async function deleteFolder(f) {
    if (!confirm(`Supprimer le dossier « ${f.name} » et tout son contenu ? Cette action est définitive.`)) return;
    await api(`/api/plain/folders/${f.id}/delete`, { method: "POST" });
    await load();
  }

  async function deleteFile(file) {
    if (!confirm(`Supprimer « ${file.name} » ? Cette action est définitive.`)) return;
    await api(`/api/plain/files/${file.id}/delete`, { method: "POST" });
    await load();
  }

  async function uploadFiles(files) {
    const folder = path.at(-1).id;
    for (const file of files) {
      const q = new URLSearchParams({ name: file.name });
      if (folder) q.set("folder", folder);
      await api(`/api/plain/files?${q}`, { method: "POST", body: file });
    }
    await load();
  }

  // ---- Partage ----

  function openShare() {
    $("plain-share-dialog").hidden = false;
    $("plain-share-result").hidden = true;
    $("plain-share-ident").focus();
    loadMembers().catch((err) => showError(err.message));
  }

  function closeShare() {
    $("plain-share-dialog").hidden = true;
  }

  async function loadMembers() {
    const folder = path.at(-1).id;
    const data = await api(`/api/plain/folders/${folder}/members`);
    const ul = $("plain-members");
    ul.replaceChildren();
    if (!data.members.length) {
      const li = document.createElement("li");
      li.className = "muted small";
      li.textContent = "Personne pour l'instant.";
      ul.append(li);
    }
    for (const m of data.members) {
      const li = document.createElement("li");
      li.className = "plain-member";
      const label = document.createElement("span");
      label.textContent = m.label + (m.pending ? " (invitation en attente)" : "");
      const select = document.createElement("select");
      for (const [value, text] of [["read", "Lecture seule"], ["write", "Modification"]]) {
        const opt = document.createElement("option");
        opt.value = value;
        opt.textContent = text;
        opt.selected = m.role === value;
        select.append(opt);
      }
      select.addEventListener("change", () =>
        api(`/api/plain/members/${m.id}/role`, { method: "POST", body: { role: select.value } }).catch((err) => showError(err.message)),
      );
      const remove = button("Retirer", async () => {
        await api(`/api/plain/members/${m.id}/delete`, { method: "POST" });
        await loadMembers();
      }, "danger");
      li.append(label, select, remove);
      ul.append(li);
    }
  }

  async function shareSubmit(e) {
    e.preventDefault();
    const result = $("plain-share-result");
    result.hidden = true;
    const identifier = $("plain-share-ident").value.trim();
    const role = $("plain-share-role").value;
    try {
      const data = await api(`/api/plain/folders/${path.at(-1).id}/members`, { method: "POST", body: { identifier, role } });
      $("plain-share-ident").value = "";
      result.hidden = false;
      result.replaceChildren();
      if (data.status === "added") {
        result.textContent = `${data.username} a maintenant accès à ce dossier.`;
      } else {
        result.append(`Invitation envoyée à ${data.email}. Donnez-lui ce lien pour créer son compte : `);
        const input = document.createElement("input");
        input.readOnly = true;
        input.value = data.url;
        input.className = "plain-invite-url";
        input.addEventListener("focus", () => input.select());
        result.append(input);
      }
      await loadMembers();
    } catch (err) {
      showError(err.message);
    }
  }

  // ---- Branchements ----

  $("plain-new-folder").addEventListener("click", () => newFolder().catch((err) => showError(err.message)));
  $("plain-file").addEventListener("change", (e) => {
    const files = [...e.target.files];
    e.target.value = "";
    uploadFiles(files).catch((err) => showError(err.message));
  });
  $("plain-share").addEventListener("click", openShare);
  $("plain-share-close").addEventListener("click", closeShare);
  $("plain-share-form").addEventListener("submit", shareSubmit);

  load().catch((err) => showError(err.message));
})();
