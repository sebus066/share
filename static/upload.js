// Upload page: sends each file in chunks so large files work and a failed
// chunk is retried from where the server stopped. With end-to-end encryption
// (crypto.js), each chunk is encrypted in the browser before it leaves.

(() => {
  const CHUNK = 8 * 1024 * 1024;
  const RETRIES = 5;

  const form = document.getElementById("upload-form");
  const input = document.getElementById("file-input");
  const dropzone = document.getElementById("dropzone");
  const list = document.getElementById("file-list");
  const submit = document.getElementById("submit");
  const errorBox = document.getElementById("upload-error");
  const progress = document.getElementById("progress");
  const fill = document.getElementById("progress-fill");
  const progressText = document.getElementById("progress-text");
  const maxSize = Number(form.dataset.maxSize) || 0;

  let files = [];
  let busy = false;

  // ---- Encryption settings ----
  const encAlgo = document.getElementById("enc-algo");
  const encMode = document.getElementById("enc-mode");
  const encModeRow = document.getElementById("enc-mode-row");
  const encPassRow = document.getElementById("enc-pass-row");
  const encPass = document.getElementById("enc-pass");
  const encNote = document.getElementById("enc-note");
  const encBox = document.getElementById("enc-box");

  const NOTES = {
    none: "Les fichiers partent tels quels : le serveur peut les lire.",
    link: "Fichiers, noms de fichiers et message sont chiffrés dans votre navigateur. La clé est ajoutée au lien après « # » : elle n'est jamais envoyée au serveur. Toute personne qui a le lien complet peut ouvrir les fichiers. Le nom du partage reste lisible par le serveur.",
    passphrase: "Fichiers, noms de fichiers et message sont chiffrés dans votre navigateur avec une clé tirée de la phrase secrète. Le destinataire devra la saisir : envoyez-la par un autre canal que le lien. Sans elle, personne ne pourra ouvrir les fichiers, pas même vous. Le nom du partage reste lisible par le serveur.",
  };

  function refreshEnc() {
    const on = !!encAlgo.value;
    encModeRow.hidden = !on;
    encPassRow.hidden = !on || encMode.value !== "passphrase";
    encNote.textContent = NOTES[on ? encMode.value : "none"];
    encBox.classList.toggle("on", on);
  }
  if (!ShareCrypto.available()) {
    encAlgo.disabled = true;
    encBox.classList.add("off");
    document.getElementById("enc-unavailable").hidden = false;
  }
  encAlgo.addEventListener("change", () => { refreshEnc(); checkDisk(); });
  Disk.onChange(() => checkDisk());
  encMode.addEventListener("change", refreshEnc);
  document.getElementById("enc-generate").addEventListener("click", () => {
    encPass.value = ShareCrypto.generatePassphrase();
    encPass.focus();
    showError("");
  });
  refreshEnc();

  const fmt = (b) => {
    const u = ["o", "Ko", "Mo", "Go", "To"];
    let i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return (i ? b.toFixed(1).replace(".", ",") : b) + " " + u[i];
  };

  function showError(msg) {
    errorBox.textContent = msg;
    errorBox.hidden = !msg;
  }

  // Space the selection will take on the server (ciphertext is slightly larger).
  function neededBytes() {
    const encrypted = !encAlgo.disabled && encAlgo.value;
    return files.reduce((s, f) => s + (encrypted ? ShareCrypto.encryptedSize(f.size) : f.size), 0);
  }

  // Refuses a selection the server's disk cannot hold, as soon as it is made.
  let diskBlocked = false;
  function checkDisk() {
    if (busy) return true;
    const disk = Disk.get();
    const need = neededBytes();
    const tooBig = !!disk && files.length > 0 && need > disk.usable;
    if (tooBig) {
      showError(`Pas assez d'espace sur le serveur : votre sélection fait ${fmt(need)}, il reste ${disk.usable_text || fmt(disk.usable)} disponibles.`);
    } else if (diskBlocked) {
      showError("");
    }
    diskBlocked = tooBig;
    submit.disabled = tooBig;
    return !tooBig;
  }

  function renderList() {
    list.replaceChildren(...files.map((f, i) => {
      const li = document.createElement("li");
      const icon = document.createElement("span");
      icon.className = "file-icon";
      const m = /\.([^.]{1,4})$/.exec(f.name);
      icon.textContent = m && m.index > 0 ? m[1].toLowerCase() : "fich";
      li.append(icon);
      const name = document.createElement("span");
      name.className = "file-name";
      name.textContent = f.name;
      const size = document.createElement("span");
      size.className = "muted small";
      size.textContent = fmt(f.size);
      li.append(name, size);
      if (!busy) {
        const rm = document.createElement("button");
        rm.type = "button";
        rm.className = "link remove";
        rm.textContent = "Retirer";
        rm.addEventListener("click", () => { files.splice(i, 1); renderList(); });
        li.append(rm);
      }
      return li;
    }));
    checkDisk();
  }

  function addFiles(fileList) {
    for (const f of fileList) {
      if (!files.some((x) => x.name === f.name && x.size === f.size)) files.push(f);
    }
    showError("");
    renderList();
  }

  document.getElementById("pick").addEventListener("click", (e) => { e.stopPropagation(); input.click(); });
  dropzone.addEventListener("click", () => !busy && input.click());
  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); }
  });
  input.addEventListener("change", () => { addFiles(input.files); input.value = ""; });
  ["dragenter", "dragover"].forEach((t) => dropzone.addEventListener(t, (e) => {
    e.preventDefault();
    dropzone.classList.add("over");
  }));
  ["dragleave", "drop"].forEach((t) => dropzone.addEventListener(t, (e) => {
    e.preventDefault();
    dropzone.classList.remove("over");
  }));
  dropzone.addEventListener("drop", (e) => !busy && addFiles(e.dataTransfer.files));

  async function api(method, url, body, isJson = true) {
    const res = await fetch(url, {
      method,
      headers: isJson
        ? { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() }
        : { "X-CSRF-Token": csrfToken() },
      body: isJson ? JSON.stringify(body) : body,
      credentials: "same-origin",
    });
    let data = null;
    try { data = await res.json(); } catch { /* not JSON */ }
    if (res.status === 401) throw new Error("Session expirée : reconnectez-vous.");
    return { res, data };
  }

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  // Body of the chunk that starts at `offset` of the stored file, and the
  // matching position in the original file (for the progress bar).
  async function chunkAt(file, offset, index, key) {
    if (!key) return { body: file.slice(offset, Math.min(offset + CHUNK, file.size)), plainEnd: Math.min(offset + CHUNK, file.size) };
    const C = ShareCrypto.CHUNK;
    const i = Math.floor(offset / (C + ShareCrypto.TAG));
    const start = i * C;
    const end = Math.min(start + C, file.size);
    const plain = new Uint8Array(await file.slice(start, end).arrayBuffer());
    const last = i === ShareCrypto.chunkCount(file.size) - 1;
    return { body: await key.encryptChunk(index, i, last, plain), plainEnd: end };
  }

  async function uploadFile(shareId, file, index, key, onProgress) {
    const meta = key
      ? { name: await key.encryptName(file.name, index), size: ShareCrypto.encryptedSize(file.size), index }
      : { name: file.name, size: file.size };
    const { res, data } = await api("POST", `/api/shares/${shareId}/files`, meta);
    if (!res.ok) throw new Error(data?.error || `Erreur ${res.status}`);
    const fid = data.id;
    const stored = meta.size;
    let offset = 0;
    let failures = 0;
    while (offset < stored) {
      try {
        const chunk = await chunkAt(file, offset, index, key);
        const r = await api("PUT", `/api/shares/${shareId}/files/${fid}?offset=${offset}`, chunk.body, false);
        if (r.res.ok || r.res.status === 409) {
          // 409: the server has a different offset; continue from there.
          offset = r.data.uploaded;
          failures = 0;
          const C = ShareCrypto.CHUNK;
          onProgress(r.res.ok ? chunk.plainEnd : key ? Math.floor(offset / (C + ShareCrypto.TAG)) * C : offset);
          continue;
        }
        if (r.res.status >= 400 && r.res.status < 500) throw Object.assign(new Error(r.data?.error || `Erreur ${r.res.status}`), { fatal: true });
        throw new Error(`Erreur ${r.res.status}`);
      } catch (err) {
        if (err.fatal || ++failures > RETRIES) throw err;
        progressText.textContent = `Connexion perdue, nouvel essai (${failures}/${RETRIES})…`;
        await sleep(1000 * 2 ** (failures - 1));
      }
    }
    onProgress(file.size);
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (busy) return;
    if (!files.length) return showError("Ajoutez au moins un fichier.");
    const total = files.reduce((s, f) => s + f.size, 0);
    if (maxSize && total > maxSize) return showError(`Le partage dépasse la taille maximale (${fmt(maxSize)}).`);
    await Disk.refresh();
    if (!checkDisk()) return;

    const fd = new FormData(form);
    const maxDl = fd.get("max_downloads");
    const expires = fd.get("expires_in");
    const meta = {
      name: fd.get("name") || null,
      description: (fd.get("description") || "").trim() || null,
      password: fd.get("password") || null,
      max_downloads: maxDl ? Number(maxDl) : null,
      expires_in: expires ? Number(expires) : null,
    };

    const algo = encAlgo.disabled ? "" : encAlgo.value;
    const mode = encMode.value;
    const passphrase = encPass.value;
    if (algo && mode === "passphrase" && passphrase.trim().length < 10) {
      encPass.focus();
      return showError("La phrase secrète doit contenir au moins 10 caractères.");
    }

    busy = true;
    submit.disabled = true;
    showError("");
    renderList();
    progress.hidden = false;
    form.querySelectorAll("input, select, textarea").forEach((el) => (el.disabled = true));

    let done = 0;
    const update = (current) => {
      const pct = total ? ((done + current) / total) * 100 : 100;
      fill.style.width = pct.toFixed(1) + "%";
      progressText.textContent = `${fmt(done + current)} / ${fmt(total)} (${Math.floor(pct)} %)`;
    };

    try {
      let key = null;
      if (algo) {
        progressText.textContent = "Préparation du chiffrement…";
        let salt = null;
        if (mode === "passphrase") {
          salt = ShareCrypto.randomSalt();
          key = await ShareCrypto.ShareKey.fromPassphrase(algo, passphrase, ShareCrypto.unb64u(salt));
        } else {
          key = ShareCrypto.ShareKey.random(algo);
        }
        meta.encryption = { algo, key_mode: mode, salt, check: await key.makeCheck() };
        if (meta.description) meta.description = await key.encryptMessage(meta.description);
      }
      const created = await api("POST", "/api/shares", meta);
      if (!created.res.ok) throw new Error(created.data?.error || `Erreur ${created.res.status}`);
      const shareId = created.data.id;
      for (const [index, f] of files.entries()) {
        await uploadFile(shareId, f, index, key, update);
        done += f.size;
      }
      const fin = await api("POST", `/api/shares/${shareId}/complete`);
      if (!fin.res.ok) throw new Error(fin.data?.error || `Erreur ${fin.res.status}`);

      let url = baseUrl() + fin.data.url;
      let local = fin.data.url;
      if (key && mode === "link") {
        const secret = key.linkSecret();
        url += "#k=" + secret;
        local += "#k=" + secret;
        // Lets the dashboard copy the full link later, from this browser only.
        try { localStorage.setItem("share-key:" + shareId, secret); } catch { /* storage disabled */ }
        document.getElementById("done-text").textContent =
          "Ce lien contient la clé de déchiffrement : toute personne qui l'a peut ouvrir les fichiers.";
      } else if (key) {
        document.getElementById("done-pass-value").textContent = passphrase;
        document.getElementById("done-pass").hidden = false;
        document.getElementById("done-text").textContent =
          "Envoyez ce lien, et la phrase secrète par un autre moyen.";
      }
      document.getElementById("share-url").value = url;
      document.getElementById("share-link").href = local;
      document.getElementById("copy-url").addEventListener("click", () => copyText(url));
      // Feuille de partage du téléphone ou de l'ordinateur (Mail, Messages, AirDrop…), quand le navigateur la propose.
      const nativeBtn = document.getElementById("native-share");
      if (navigator.share && nativeBtn) {
        nativeBtn.hidden = false;
        nativeBtn.onclick = () => navigator.share({ title: "Partage share", url }).catch(() => { /* annulé par l'utilisateur */ });
      }
      form.hidden = true;
      document.getElementById("done").hidden = false;
    } catch (err) {
      showError(err.message || "L'envoi a échoué.");
      busy = false;
      submit.disabled = false;
      form.querySelectorAll("input, select, textarea").forEach((el) => (el.disabled = false));
      if (!ShareCrypto.available()) encAlgo.disabled = true;
      renderList();
    }
  });
})();
