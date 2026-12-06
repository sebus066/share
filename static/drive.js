// Cloud personnel : tout est chiffré et déchiffré dans le navigateur. La clé du
// cloud n'existe qu'en mémoire, déverrouillée par la phrase secrète (ou la
// phrase de récupération). Le serveur ne voit que du chiffré.

(() => {
  const C = ShareCrypto;
  const ALGO = "aes-256-gcm";
  const CT = C.CHUNK + C.TAG; // taille d'un morceau chiffré
  const $ = (id) => document.getElementById(id);
  const csrf = document.querySelector('meta[name="csrf-token"]').content;

  let key = null; // clé du cloud (ShareKey), en mémoire seulement
  let folder = null; // dossier courant : null = racine
  let trail = []; // chemin jusqu'au dossier courant
  let current = null; // fichier dont l'historique est affiché

  function showError(msg) {
    const box = $("drive-error");
    box.textContent = msg;
    box.hidden = !msg;
  }

  function show(id) {
    for (const s of ["gate-loading", "gate-setup", "gate-recovery", "gate-unlock", "cloud"]) {
      $(s).hidden = s !== id;
    }
  }

  function fmt(b) {
    const u = ["o", "Ko", "Mo", "Go", "To"];
    let i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return (i ? b.toFixed(1).replace(".", ",") : b) + " " + u[i];
  }

  function date(ts) {
    return new Date(ts * 1000).toLocaleString("fr-FR", { dateStyle: "medium", timeStyle: "short" });
  }

  async function api(path, { method = "GET", body, raw = false } = {}) {
    const opts = { method, credentials: "same-origin", headers: {} };
    if (method !== "GET") opts.headers["X-CSRF-Token"] = csrf;
    if (body instanceof Blob) {
      opts.body = body;
    } else if (body !== undefined) {
      opts.body = JSON.stringify(body);
      opts.headers["content-type"] = "application/json";
    }
    const res = await fetch(path, opts);
    if (raw) return res;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Erreur ${res.status}`);
    return data;
  }

  // Un index unique par chiffrement : le serveur le compte.
  async function newIndex() {
    return (await api("/api/drive/index", { method: "POST" })).index;
  }

  // Nom chiffré avec son propre index.
  async function encName(name) {
    const name_index = await newIndex();
    return { name: await key.encryptName(name, name_index), name_index };
  }

  async function decName(item) {
    try {
      return await key.decryptName(item.name, item.name_index);
    } catch {
      return "(nom illisible)";
    }
  }

  // ---- Clé du cloud ----

  async function derive(pass, salt) {
    return C.ShareKey.fromPassphrase(ALGO, pass, C.unb64u(salt));
  }

  async function onSetup(e) {
    e.preventDefault();
    const pass = $("setup-pass").value;
    if (pass.length < 12) return showError("La phrase secrète doit faire au moins 12 caractères.");
    if (pass !== $("setup-pass2").value) return showError("Les deux phrases ne sont pas identiques.");
    showError("");
    const master = C.ShareKey.random(ALGO);
    const saltP = C.randomSalt();
    const recovery = C.generatePassphrase();
    const saltR = C.randomSalt();
    const wrapP = await derive(pass, saltP);
    const wrapR = await derive(recovery, saltR);
    await api("/api/drive/keys", {
      method: "POST",
      body: {
        algo: ALGO,
        salt: saltP,
        check: await master.makeCheck(),
        wrapped_key: await C.wrapKey(wrapP, master.raw),
        recovery_salt: saltR,
        recovery_wrapped: await C.wrapKey(wrapR, master.raw),
      },
    });
    key = master;
    $("recovery-phrase").textContent = recovery;
    show("gate-recovery");
  }

  async function unlockWith(getKey, state, pass) {
    showError("");
    try {
      const kek = await getKey(pass, state);
      const master = await C.unwrapKey(kek, ALGO, state.wrapped);
      if (!(await master.verify(state.check))) throw new Error("bad key");
      key = master;
      await enter();
    } catch {
      showError("Phrase incorrecte.");
    }
  }

  let keyState = null;

  async function onUnlock(e) {
    e.preventDefault();
    const pass = $("unlock-pass").value;
    await unlockWith(
      (p, s) => derive(p, s.salt),
      { salt: keyState.salt, wrapped: keyState.wrapped_key, check: keyState.check },
      pass,
    );
  }

  async function onRecover(e) {
    e.preventDefault();
    const phrase = $("recover-phrase").value.trim();
    await unlockWith(
      (p, s) => derive(p, s.salt),
      { salt: keyState.recovery_salt, wrapped: keyState.recovery_wrapped, check: keyState.check },
      phrase,
    );
  }

  async function enter() {
    show("cloud");
    folder = null;
    trail = [];
    await load();
  }

  // ---- Navigation et listing ----

  function renderCrumbs() {
    const nav = $("crumbs");
    nav.replaceChildren();
    const root = document.createElement("button");
    root.type = "button";
    root.className = "link";
    root.textContent = "Cloud";
    root.addEventListener("click", () => openFolder(null, []));
    nav.append(root);
    for (let i = 0; i < trail.length; i++) {
      const sep = document.createElement("span");
      sep.textContent = " / ";
      const b = document.createElement("button");
      b.type = "button";
      b.className = "link";
      b.textContent = trail[i].name;
      const path = trail.slice(0, i + 1);
      b.addEventListener("click", () => openFolder(path.at(-1), path));
      nav.append(sep, b);
    }
  }

  async function openFolder(target, path) {
    folder = target;
    trail = path;
    current = null;
    $("history").hidden = true;
    await load();
  }

  async function load() {
    showError("");
    const data = await api("/api/drive/list" + (folder ? `?folder=${folder.id}` : ""));
    renderCrumbs();
    const quota = data.quota == null ? "illimité" : fmt(data.quota);
    $("drive-quota").textContent = `Espace utilisé : ${fmt(data.used)} sur ${quota}.`;
    const body = $("items");
    body.replaceChildren();

    for (const f of data.folders) {
      const name = await decName(f);
      const tr = row(`📁 ${name}`, "", "", date(f.created_at));
      const open_ = button("Ouvrir", () => openFolder({ id: f.id, name }, [...trail, { id: f.id, name }]));
      const ren = button("Renommer", () => rename("folder", f.id, name));
      const del = button("Supprimer", () => removeFolder(f.id, name), true);
      const mv = button("Déplacer", () => moveItem("folder", f.id, name));
      tr.lastChild.append(open_, ren, mv, del);
      body.append(tr);
    }
    for (const f of data.files) {
      const name = await decName(f);
      const size = f.size == null ? "—" : fmt(C.plainSize(f.size));
      const tr = row(name, size, String(f.versions), date(f.created_at));
      const hist = button("Historique", () => showHistory(f.id, name));
      const ren = button("Renommer", () => rename("file", f.id, name));
      const del = button("Supprimer", () => removeFile(f.id, name), true);
      const mv = button("Déplacer", () => moveItem("file", f.id, name));
      tr.lastChild.append(hist, ren, mv, del);
      body.append(tr);
    }
    if (!data.folders.length && !data.files.length) {
      const tr = row("Ce dossier est vide.", "", "", "");
      body.append(tr);
    }
  }

  function row(...cells) {
    const tr = document.createElement("tr");
    for (const text of cells.slice(0, 4)) {
      const td = document.createElement("td");
      td.textContent = text;
      tr.append(td);
    }
    const actions = document.createElement("td");
    actions.className = "actions";
    tr.append(actions);
    return tr;
  }

  function button(label, onClick, danger = false) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn btn-small" + (danger ? " btn-danger" : "");
    b.textContent = label;
    b.addEventListener("click", async () => {
      try {
        await onClick();
      } catch (err) {
        showError(err.message);
      }
    });
    return b;
  }

  // ---- Dossiers et fichiers ----

  async function newFolder() {
    const name = window.prompt("Nom du nouveau dossier :");
    if (!name || !name.trim()) return;
    const enc = await encName(name.trim());
    await api("/api/drive/folders", { method: "POST", body: { parent: folder ? folder.id : null, ...enc } });
    await load();
  }

  async function rename(kind, id, oldName) {
    const name = window.prompt("Nouveau nom :", oldName);
    if (!name || !name.trim() || name === oldName) return;
    const enc = await encName(name.trim());
    await api(`/api/drive/${kind === "folder" ? "folders" : "files"}/${id}/update`, { method: "POST", body: enc });
    await load();
  }

  // Choix du dossier de destination : arbre des dossiers, noms déchiffrés.
  // Un dossier ne peut pas aller dans lui-même ni dans ses sous-dossiers.
  async function moveItem(kind, id, name) {
    const folders = await api("/api/drive/folders/tree");
    const names = new Map();
    for (const f of folders) names.set(f.id, await decName(f));
    const banned = new Set(kind === "folder" ? [id] : []);
    if (kind === "folder") {
      let grew = true;
      while (grew) {
        grew = false;
        for (const f of folders) {
          if (!banned.has(f.id) && f.parent && banned.has(f.parent)) { banned.add(f.id); grew = true; }
        }
      }
    }
    const panel = $("move");
    const select = $("move-target");
    select.replaceChildren();
    const add = (value, label) => {
      const o = document.createElement("option");
      o.value = value;
      o.textContent = label;
      select.append(o);
    };
    add("", "Racine du cloud");
    for (const f of folders) {
      if (!banned.has(f.id)) add(f.id, names.get(f.id));
    }
    $("move-title").textContent = `Déplacer « ${name} » vers :`;
    panel.hidden = false;
    $("move-go").onclick = async () => {
      const parent = select.value || null;
      const path = kind === "folder" ? `/api/drive/folders/${id}/update` : `/api/drive/files/${id}/update`;
      const body = kind === "folder" ? { parent } : { folder: parent };
      await api(path, { method: "POST", body });
      panel.hidden = true;
      await load();
    };
  }

  async function changePassphrase(e) {
    e.preventDefault();
    const pass = $("newpass").value;
    if (pass.length < 12) return showError("La phrase secrète doit faire au moins 12 caractères.");
    if (pass !== $("newpass2").value) return showError("Les deux phrases ne sont pas identiques.");
    showError("");
    const salt = C.randomSalt();
    const kek = await C.ShareKey.fromPassphrase(ALGO, pass, C.unb64u(salt));
    await api("/api/drive/keys/passphrase", {
      method: "POST",
      body: { salt, wrapped_key: await C.wrapKey(kek, key.raw) },
    });
    $("newpass").value = "";
    $("newpass2").value = "";
    $("pass-ok").textContent = "Phrase secrète modifiée.";
    $("pass-ok").hidden = false;
  }

  async function removeFolder(id, name) {
    if (!window.confirm(`Supprimer le dossier « ${name} » et tout ce qu'il contient ? Cette action est définitive.`)) return;
    await api(`/api/drive/folders/${id}/delete`, { method: "POST" });
    await load();
  }

  async function removeFile(id, name) {
    if (!window.confirm(`Supprimer « ${name} » et tout son historique ? Cette action est définitive.`)) return;
    await api(`/api/drive/files/${id}/delete`, { method: "POST" });
    await load();
  }

  // ---- Envoi (nouveau fichier ou nouvelle version) ----

  async function sendFile(file, fileId) {
    const size = file.size;
    const encSize = C.encryptedSize(size);
    const enc_index = await newIndex();
    let versionId;
    if (fileId) {
      ({ version_id: versionId } = await api(`/api/drive/files/${fileId}/versions`, {
        method: "POST",
        body: { size: encSize, enc_index },
      }));
    } else {
      const named = await encName(file.name);
      ({ version_id: versionId } = await api("/api/drive/files", {
        method: "POST",
        body: { folder: folder ? folder.id : null, ...named, enc_index, size: encSize },
      }));
    }
    const n = C.chunkCount(size);
    let offset = 0;
    for (let i = 0; i < n; i++) {
      const start = i * C.CHUNK;
      const plain = new Uint8Array(await file.slice(start, Math.min(size, start + C.CHUNK)).arrayBuffer());
      const ct = await key.encryptChunk(enc_index, i, i === n - 1, plain);
      const res = await api(`/api/drive/versions/${versionId}?offset=${offset}`, {
        method: "PUT",
        body: new Blob([ct]),
        raw: true,
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || `Envoi interrompu (erreur ${res.status}).`);
      }
      offset += ct.length;
      $("drive-progress").textContent = `Envoi de « ${file.name} » : ${Math.floor(((i + 1) / n) * 100)} %`;
      $("drive-progress").hidden = false;
    }
    await api(`/api/drive/versions/${versionId}/complete`, { method: "POST" });
    $("drive-progress").hidden = true;
  }

  async function onFiles(input, fileId) {
    const files = [...input.files];
    input.value = "";
    let failure = null;
    for (const f of files) {
      try {
        await sendFile(f, fileId);
      } catch (err) {
        failure = err;
        break;
      }
    }
    // load() clears the error box, so the failure is shown after it.
    await load();
    if (failure) showError(failure.message);
    if (fileId && current) await showHistory(current.id, current.name);
  }

  // ---- Historique ----

  async function showHistory(id, name) {
    current = { id, name };
    $("history").hidden = false;
    $("history-title").textContent = `Historique de « ${name} »`;
    const versions = await api(`/api/drive/files/${id}/versions`);
    const body = $("versions");
    body.replaceChildren();
    for (const v of versions) {
      const tr = row(date(v.created_at), fmt(C.plainSize(v.size)), v.complete ? "" : "incomplète");
      const actions = tr.lastChild;
      if (v.complete) {
        actions.append(button("Télécharger", () => download(v, name)));
      }
      actions.append(button("Supprimer", () => removeVersion(v.id, name), true));
      body.append(tr);
    }
  }

  async function removeVersion(vid, name) {
    if (!window.confirm(`Supprimer cette version de « ${name} » ?`)) return;
    const res = await api(`/api/drive/versions/${vid}/delete`, { method: "POST" });
    if (res.file_removed) current = null;
    await load();
    if (current) await showHistory(current.id, current.name);
    else $("history").hidden = true;
  }

  async function download(v, name) {
    const res = await api(`/api/drive/versions/${v.id}`, { raw: true });
    if (!res.ok) throw new Error(`Téléchargement impossible (erreur ${res.status}).`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    const plain = C.plainSize(v.size);
    const n = C.chunkCount(plain);
    const parts = [];
    for (let i = 0; i < n; i++) {
      const slice = bytes.subarray(i * CT, Math.min(bytes.length, (i + 1) * CT));
      parts.push(await key.decryptChunk(v.enc_index, i, i === n - 1, slice));
    }
    const url = URL.createObjectURL(new Blob(parts));
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  // ---- Démarrage ----

  async function start() {
    if (!C.available()) {
      show("gate-loading");
      $("gate-loading").querySelector("p").textContent =
        "Le cloud doit être ouvert en HTTPS (ou sur localhost) pour pouvoir chiffrer vos fichiers.";
      return;
    }
    keyState = await api("/api/drive/keys");
    if (!keyState.configured) {
      show("gate-setup");
    } else {
      show("gate-unlock");
    }
  }

  $("setup-form").addEventListener("submit", (e) => onSetup(e).catch((err) => showError(err.message)));
  $("unlock-form").addEventListener("submit", onUnlock);
  $("recover-form").addEventListener("submit", onRecover);
  $("recovery-saved").addEventListener("change", (e) => {
    $("recovery-continue").disabled = !e.target.checked;
  });
  $("recovery-continue").addEventListener("click", () => enter().catch((err) => showError(err.message)));
  $("btn-folder").addEventListener("click", () => newFolder().catch((err) => showError(err.message)));
  $("move-cancel").addEventListener("click", () => ($("move").hidden = true));
  $("pass-form").addEventListener("submit", (e) => changePassphrase(e).catch((err) => showError(err.message)));
  $("file-input").addEventListener("change", (e) => onFiles(e.target));
  $("version-input").addEventListener("change", (e) => current && onFiles(e.target, current.id));

  start().catch((err) => showError(err.message || "Impossible de charger le cloud."));
})();
