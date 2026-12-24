// Cloud partagé : fichiers en clair, dossiers partageables.
// Tout le texte est inséré avec textContent (jamais innerHTML).
(() => {
  "use strict";

  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const $ = (id) => document.getElementById(id);
  const ROLE_LABEL = { owner: "Propriétaire", write: "Modification", read: "Lecture seule" };

  // Chemin courant : pile de { id, name } ; la racine a id = null.
  const HOME = { id: null, name: "Accueil" };
  let path = [HOME];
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

  // ---- Affichage : liste, icônes ou liste simplifiée ----

  function pref(name, fallback, allowed) {
    try {
      const v = localStorage.getItem("plain-" + name);
      return allowed.includes(v) ? v : fallback;
    } catch { return fallback; }
  }
  function savePref(name, value) {
    try { localStorage.setItem("plain-" + name, value); } catch { /* stockage désactivé */ }
  }

  let layout = pref("layout", "list", ["list", "icons", "compact"]);
  let sort = pref("sort", "name", ["name", "date", "size"]);
  let thumbsOn = pref("thumbs", "on", ["on", "off"]) === "on";
  let listing = { folders: [], files: [] };

  const collator = new Intl.Collator("fr", { numeric: true, sensitivity: "base" });
  const plainText = (t) => t.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
  const SORTS = {
    name: (a, b) => collator.compare(a.name, b.name),
    date: (a, b) => b.created_at - a.created_at,
    size: (a, b) => b.size - a.size,
  };

  const run = (fn) => Promise.resolve().then(fn).catch((err) => showError(err.message));

  function row(kind, item, meta, entries, onOpen) {
    const li = document.createElement("li");
    li.className = "plain-row";
    const main = document.createElement("button");
    main.type = "button";
    main.className = "plain-main";
    main.title = item.name;
    const icon = document.createElement("span");
    icon.className = "plain-icon";
    icon.append(PlainViewer.icon({ kind, name: item.name }));
    const title = document.createElement("span");
    title.className = "plain-name";
    title.textContent = item.name;
    const info = document.createElement("span");
    info.className = "plain-meta muted small";
    info.textContent = meta;
    main.append(icon, title, info);
    main.addEventListener("click", () => run(onOpen));
    const more = document.createElement("button");
    more.type = "button";
    more.className = "icon-btn plain-more";
    more.textContent = "⋯";
    more.setAttribute("aria-label", `Actions pour ${item.name}`);
    more.setAttribute("aria-haspopup", "menu");
    more.addEventListener("click", (e) => { e.stopPropagation(); openMenu(entries, more); });
    li.addEventListener("contextmenu", (e) => { e.preventDefault(); openMenu(entries, more, e); });
    li.append(main, more);
    return li;
  }

  function closeMenu() { $("plain-menu").hidden = true; }

  function openMenu(entries, anchor, point = null) {
    const menu = $("plain-menu");
    menu.replaceChildren();
    for (const [label, action, danger] of entries) {
      const b = document.createElement("button");
      b.type = "button";
      b.setAttribute("role", "menuitem");
      b.className = "drive-menu-item" + (danger ? " danger" : "");
      b.textContent = label;
      b.addEventListener("click", () => { closeMenu(); run(action); });
      menu.append(b);
    }
    menu.hidden = false;
    const r = anchor.getBoundingClientRect();
    const x = point ? point.clientX : r.right - menu.offsetWidth;
    const y = point ? point.clientY : r.bottom + 4;
    menu.style.left = `${Math.max(8, Math.min(x, innerWidth - menu.offsetWidth - 8)) + scrollX}px`;
    menu.style.top = `${Math.max(8, Math.min(y, innerHeight - menu.offsetHeight - 8)) + scrollY}px`;
    menu.firstChild.focus();
  }

  // Vignettes : chargées une à une, seulement pour ce qui est visible à l'écran.
  const THUMB_MAX_BYTES = 25 * 1024 * 1024;
  const thumbs = new Map(); // id de fichier -> URL, ou null si illisible
  const waiting = new Map(); // élément affiché -> fichier
  let filling = false;
  let heicOk = true; // seul Safari lit les photos HEIC de l'iPhone
  const seen = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      seen.unobserve(e.target);
      waiting.set(e.target, e.target.plainFile);
    }
    fillThumbs();
  }, { rootMargin: "150px" });

  async function thumbFor(file) {
    if (thumbs.has(file.id)) return thumbs.get(file.id);
    const heic = /\.hei[cf]$/i.test(file.name);
    if (heic && !heicOk) return null;
    let url = null;
    const res = await fetch(`/api/plain/files/${file.id}`, { credentials: "same-origin" });
    if (!res.ok) return null;
    try {
      const bitmap = await createImageBitmap(await res.blob());
      const scale = Math.min(1, 320 / Math.max(bitmap.width, bitmap.height));
      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1, Math.round(bitmap.width * scale));
      canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      canvas.getContext("2d").drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      bitmap.close();
      url = URL.createObjectURL(await new Promise((ok) => canvas.toBlob(ok, "image/webp", 0.8)));
    } catch {
      if (heic) heicOk = false;
    }
    thumbs.set(file.id, url);
    return url;
  }

  async function fillThumbs() {
    if (filling) return;
    filling = true;
    while (waiting.size) {
      const [el, file] = waiting.entries().next().value;
      waiting.delete(el);
      if (!el.isConnected || !thumbsOn) continue;
      const url = await thumbFor(file).catch(() => null);
      if (!url || !el.isConnected || !thumbsOn) continue;
      const img = document.createElement("img");
      img.alt = "";
      img.src = url;
      el.replaceChildren(img);
    }
    filling = false;
  }

  function enterFolder(f) {
    path.push({ id: f.id, name: f.name });
    $("plain-search").value = "";
    return load();
  }

  function saveFile(file) {
    const a = document.createElement("a");
    a.href = `/api/plain/files/${file.id}`;
    a.download = file.name;
    a.click();
  }

  async function openFile(file) {
    if (!PlainViewer.kindOf(file)) return saveFile(file);
    showError("");
    const res = await fetch(`/api/plain/files/${file.id}`, { credentials: "same-origin" });
    if (!res.ok) throw new Error(`Lecture impossible (erreur ${res.status}).`);
    await PlainViewer.open(file, await res.blob());
  }

  function render() {
    const query = plainText($("plain-search").value.trim());
    const matches = (x) => plainText(x.name).includes(query);
    const folders = listing.folders.filter(matches).sort(SORTS.name);
    const files = listing.files.filter(matches).sort(SORTS[sort]);
    const list = $("plain-list");
    seen.disconnect();
    waiting.clear();
    closeMenu();
    list.className = "plain-list " + layout;
    list.replaceChildren();
    for (const f of folders) {
      const entries = [["Ouvrir", () => enterFolder(f)]];
      if (f.role === "owner") entries.push(["Partager…", () => openShare({ folder: f.id, name: f.name })]);
      if (f.role !== "read") entries.push(["Renommer…", () => renameFolder(f)]);
      if (f.role === "owner") entries.push(["Supprimer…", () => deleteFolder(f), true]);
      const meta = f.owner && f.role !== "owner" ? `Partagé par ${f.owner} · ${ROLE_LABEL[f.role]}` : ROLE_LABEL[f.role];
      list.append(row("folder", f, layout === "compact" ? "" : meta, entries, () => enterFolder(f)));
    }
    for (const file of files) {
      const entries = [];
      if (PlainViewer.kindOf(file)) entries.push(["Aperçu", () => openFile(file)]);
      entries.push(["Télécharger", () => saveFile(file)]);
      if (file.role === "owner") entries.push(["Créer un lien…", () => openShare({ file: file.id, name: file.name })]);
      if (file.role !== "read") entries.push(["Supprimer…", () => deleteFile(file), true]);
      const meta = layout === "compact" ? fmtSize(file.size) : `${fmtSize(file.size)} · ${fmtDate(file.created_at)}`;
      const li = row("file", file, meta, entries, () => openFile(file));
      if (thumbsOn && layout !== "compact" && file.size <= THUMB_MAX_BYTES && PlainViewer.isImage(file.name)) {
        const icon = li.querySelector(".plain-icon");
        icon.plainFile = file;
        seen.observe(icon);
      }
      list.append(li);
    }
    const empty = $("plain-empty");
    empty.hidden = folders.length + files.length > 0;
    empty.textContent = query ? "Aucun résultat dans ce dossier." : "Ce dossier est vide.";
  }

  // ---- Disques : l'interne, et les externes (dossiers racine marqués `disk`) ----

  function selectDisk(root) {
    path = [root];
    $("plain-search").value = "";
    return load();
  }

  async function renderDisks(folders) {
    const disks = folders.filter((f) => f.disk);
    const box = $("plain-disks");
    box.hidden = !disks.length;
    if (!disks.length) return;
    const main = await api("/api/plain/disk").catch(() => null);
    const entries = [
      { root: HOME, name: "Disque interne", detail: main ? `${main.usable_text} disponibles` : "" },
      ...disks.map((f) => ({
        root: { id: f.id, name: f.name },
        name: f.name,
        detail: f.disk.connected ? `Externe · ${f.disk.usable_text} disponibles` : "Débranché",
        off: !f.disk.connected,
      })),
    ];
    box.replaceChildren(...entries.map((d) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "plain-disk" + (d.off ? " off" : "");
      b.dataset.root = d.root.id || "";
      const name = document.createElement("strong");
      name.textContent = d.name;
      const detail = document.createElement("span");
      detail.className = "small";
      detail.textContent = d.detail;
      b.append(name, detail);
      b.addEventListener("click", () => run(() => selectDisk(d.root)));
      return b;
    }));
    markDisk();
  }

  function markDisk() {
    for (const b of $("plain-disks").children) {
      b.setAttribute("aria-pressed", String(b.dataset.root === (path[0].id || "")));
    }
  }

  async function load() {
    showError("");
    const here = path.at(-1);
    const data = await api(here.id ? `/api/plain/list?folder=${encodeURIComponent(here.id)}` : "/api/plain/list");
    if (here !== path.at(-1)) return; // un autre dossier a été ouvert entre-temps
    current = { folder: data.folder, role: data.folder ? data.folder.role : null };
    renderPath();
    // À la racine, on crée ses propres dossiers ; dans un dossier, il faut le droit de modification.
    const canWrite = !here.id || current.role === "owner" || current.role === "write";
    $("plain-new-folder").hidden = !canWrite;
    $("plain-upload-label").hidden = !canWrite;
    $("plain-share").hidden = current.role !== "owner";
    if (!here.id) await renderDisks(data.folders);
    else markDisk();
    // Les disques ont leurs boutons : ils ne sont pas répétés dans la liste.
    listing = { folders: data.folders.filter((f) => !f.disk), files: data.files };
    render();
    const scope = document.querySelector("[data-disk-url]");
    if (scope) {
      scope.dataset.diskUrl = here.id ? `/api/plain/disk?folder=${encodeURIComponent(here.id)}` : "/api/plain/disk";
      Disk.refresh();
    }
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

  // ---- Envoi, avec progression ----

  let sending = null; // requête en cours

  function sendFile(file, folder, onProgress) {
    return new Promise((resolve, reject) => {
      const q = new URLSearchParams({ name: file.name });
      if (folder) q.set("folder", folder);
      const xhr = new XMLHttpRequest();
      sending = xhr;
      xhr.open("POST", `/api/plain/files?${q}`);
      xhr.setRequestHeader("X-CSRF-Token", csrf);
      xhr.upload.onprogress = (e) => { if (e.lengthComputable) onProgress(e.loaded / e.total); };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) return resolve();
        let message = xhr.status === 413 ? "fichier trop gros pour le serveur" : `erreur ${xhr.status}`;
        try { message = JSON.parse(xhr.responseText).error || message; } catch { /* réponse du proxy */ }
        reject(new Error(message));
      };
      xhr.onerror = () => reject(new Error("connexion interrompue"));
      xhr.onabort = () => reject(new DOMException("Annulé", "AbortError"));
      xhr.send(file);
    });
  }

  async function uploadFiles(files) {
    if (!files.length) return;
    if (sending) throw new Error("Un envoi est déjà en cours.");
    const folder = path.at(-1).id;
    const failed = [];
    $("plain-progress").hidden = false;
    try {
      for (const [i, file] of files.entries()) {
        const show = (p) => {
          $("plain-progress-text").textContent = `${file.name} · ${i + 1} sur ${files.length} · ${Math.round(p * 100)} %`;
          $("plain-progress-bar").value = p * 100;
        };
        show(0);
        try {
          await sendFile(file, folder, show);
        } catch (err) {
          if (err.name === "AbortError") break;
          failed.push(`${file.name} (${err.message})`);
        }
      }
    } finally {
      sending = null;
      $("plain-progress").hidden = true;
    }
    await load();
    if (path[0].id) await renderDisks((await api("/api/plain/list")).folders);
    if (failed.length) throw new Error(`Non envoyé : ${failed.join(", ")}`);
  }

  // ---- Partage : lien public ou accès avec un compte ----

  let target = null; // { folder | file, name }
  let outgoing = null; // { text, url }

  function shareError(message) {
    $("plain-share-error").textContent = message;
    $("plain-share-error").hidden = !message;
  }
  const runShare = (fn) => {
    shareError("");
    return Promise.resolve().then(fn).catch((err) => shareError(err.message));
  };

  function setShareTab(byLink) {
    $("plain-tab-link").setAttribute("aria-pressed", String(byLink));
    $("plain-tab-account").setAttribute("aria-pressed", String(!byLink));
    $("plain-link-form").hidden = !byLink;
    $("plain-account").hidden = byLink;
    $("plain-people").hidden = byLink;
    $("plain-share-result").hidden = true;
    shareError("");
    if (!byLink) runShare(loadMembers);
  }

  function openShare(what) {
    target = what;
    $("plain-share-title").textContent = `Partager « ${what.name} »`;
    $("plain-share-tabs").hidden = !what.folder; // un fichier seul ne se partage que par lien
    $("plain-link-help").textContent = "La personne ouvre le lien et télécharge, sans créer de compte. "
      + (what.folder ? "C'est une copie du dossier à cet instant : les fichiers ajoutés ensuite n'y seront pas." : "C'est une copie du fichier.")
      + " Pour supprimer le lien : page « Mes partages ».";
    $("plain-link-form").reset();
    $("plain-share-form").reset();
    $("plain-members").replaceChildren();
    setShareTab(true);
    $("plain-share-dialog").hidden = false;
    $("plain-link-pass").focus();
  }

  function closeShare() { $("plain-share-dialog").hidden = true; }

  function showResult(message, url, text) {
    outgoing = { text, url };
    $("plain-result-text").textContent = message;
    $("plain-result-url").value = url;
    $("plain-result-send").hidden = !navigator.share;
    $("plain-result-copy").textContent = "Copier le lien";
    $("plain-share-result").hidden = false;
    $("plain-share-result").scrollIntoView({ block: "nearest" });
  }

  async function linkSubmit() {
    const password = $("plain-link-pass").value.trim();
    const expiry = $("plain-link-expiry");
    const { name, folder, file } = target;
    const button = $("plain-link-form").querySelector("button");
    $("plain-share-result").hidden = true;
    button.disabled = true;
    try {
      const { url } = await api("/api/plain/links", {
        method: "POST",
        body: { folder, file, password: password || null, expires_in: expiry.value ? Number(expiry.value) : null },
      });
      let text = `Voici « ${name} » à télécharger`;
      if (expiry.value) text += ` (lien valable ${expiry.selectedOptions[0].textContent})`;
      if (password) text += ", protégé par un mot de passe";
      showResult(password ? "Le lien est prêt. Le mot de passe n'est pas dans le message : donnez-le à part." : "Le lien est prêt.", url, text);
    } finally {
      button.disabled = false;
    }
  }

  function accessResult(message) {
    showResult(message, `${location.origin}/cloud-partage`, `Voici l'accès au dossier « ${target.name} », à retrouver dans le Cloud partagé`);
  }

  async function giveAccess(identifier, role) {
    const data = await api(`/api/plain/folders/${target.folder}/members`, { method: "POST", body: { identifier, role } });
    if (data.status === "added") {
      accessResult(`${data.username} a maintenant accès à ce dossier.`);
    } else {
      showResult(
        `Invitation créée pour ${data.email}. Envoyez-lui ce lien pour créer son compte. Il est valable 14 jours.`,
        data.url,
        `Voici l'accès au dossier « ${target.name} ». Lien pour créer le compte, valable 14 jours`,
      );
    }
  }

  async function loadMembers() {
    const folder = target.folder;
    const data = await api(`/api/plain/folders/${folder}/members`);
    if (target.folder !== folder) return;
    const ul = $("plain-members");
    ul.replaceChildren();
    if (!data.members.length) {
      const li = document.createElement("li");
      li.className = "small";
      li.textContent = "Personne pour l'instant.";
      ul.append(li);
    }
    for (const m of data.members) {
      const li = document.createElement("li");
      li.className = "plain-member";
      const label = document.createElement("span");
      label.textContent = m.label + (m.pending ? " (invitation en attente)" : "");
      const select = document.createElement("select");
      select.setAttribute("aria-label", `Droit de ${m.label}`);
      for (const [value, text] of [["read", "Lecture seule"], ["write", "Modification"]]) {
        const opt = document.createElement("option");
        opt.value = value;
        opt.textContent = text;
        opt.selected = m.role === value;
        select.append(opt);
      }
      select.addEventListener("change", () => runShare(async () => {
        try {
          await api(`/api/plain/members/${m.id}/role`, { method: "POST", body: { role: select.value } });
        } finally {
          await loadMembers();
        }
      }));
      // Le serveur ne garde pas le lien d'une invitation : on la remplace par une nouvelle.
      const send = m.pending
        ? button("Nouveau lien", () => runShare(async () => {
            await api(`/api/plain/members/${m.id}/delete`, { method: "POST" });
            try { await giveAccess(m.label, m.role); } finally { await loadMembers(); }
          }))
        : button("Envoyer le lien…", () => accessResult(`Lien du Cloud partagé pour ${m.label}.`));
      const remove = button("Retirer", () => {
        if (!confirm(`Retirer l'accès de ${m.label} ?`)) return;
        runShare(async () => {
          await api(`/api/plain/members/${m.id}/delete`, { method: "POST" });
          await loadMembers();
        });
      }, "danger");
      li.append(label, select, send, remove);
      ul.append(li);
    }
  }

  async function shareSubmit() {
    $("plain-share-result").hidden = true;
    await giveAccess($("plain-share-ident").value.trim(), $("plain-share-role").value);
    $("plain-share-ident").value = "";
    await loadMembers();
  }

  async function copyResult() {
    try {
      await navigator.clipboard.writeText(outgoing.url);
    } catch {
      $("plain-result-url").select(); // sans HTTPS, le presse-papiers est refusé
      if (!document.execCommand("copy")) throw new Error("Copie impossible : sélectionnez le lien à la main.");
    }
    $("plain-result-copy").textContent = "Copié";
  }

  // ---- Branchements ----

  $("plain-new-folder").addEventListener("click", () => run(newFolder));
  $("plain-file").addEventListener("change", (e) => {
    const files = [...e.target.files];
    e.target.value = "";
    run(() => uploadFiles(files));
  });
  $("plain-progress-cancel").addEventListener("click", () => { if (sending) sending.abort(); });

  $("plain-layout").value = layout;
  $("plain-sort").value = sort;
  $("plain-thumbs").checked = thumbsOn;
  $("plain-search").addEventListener("input", render);
  $("plain-layout").addEventListener("change", (e) => { layout = e.target.value; savePref("layout", layout); render(); });
  $("plain-sort").addEventListener("change", (e) => { sort = e.target.value; savePref("sort", sort); render(); });
  $("plain-thumbs").addEventListener("change", (e) => {
    thumbsOn = e.target.checked;
    savePref("thumbs", thumbsOn ? "on" : "off");
    render();
  });

  $("plain-share").addEventListener("click", () => openShare({ folder: path.at(-1).id, name: path.at(-1).name }));
  $("plain-share-close").addEventListener("click", closeShare);
  $("plain-tab-link").addEventListener("click", () => setShareTab(true));
  $("plain-tab-account").addEventListener("click", () => setShareTab(false));
  $("plain-link-form").addEventListener("submit", (e) => { e.preventDefault(); runShare(linkSubmit); });
  $("plain-share-form").addEventListener("submit", (e) => { e.preventDefault(); runShare(shareSubmit); });
  $("plain-result-url").addEventListener("focus", (e) => e.target.select());
  $("plain-result-copy").addEventListener("click", () => runShare(copyResult));
  $("plain-result-send").addEventListener("click", () => runShare(() =>
    navigator.share(outgoing).catch((err) => { if (err.name !== "AbortError") throw err; })));

  $("preview-close").addEventListener("click", () => PlainViewer.close());
  document.addEventListener("click", (e) => { if (!$("plain-menu").contains(e.target)) closeMenu(); });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    if (!$("plain-menu").hidden) closeMenu();
    else if (!$("preview").hidden) PlainViewer.close();
    else closeShare();
  });
  window.addEventListener("scroll", closeMenu, { passive: true });

  load().catch((err) => showError(err.message));
})();
