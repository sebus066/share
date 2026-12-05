// Upload page: sends each file in chunks so large files work and a failed
// chunk is retried from where the server stopped.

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

  async function uploadFile(shareId, file, onProgress) {
    const { res, data } = await api("POST", `/api/shares/${shareId}/files`, { name: file.name, size: file.size });
    if (!res.ok) throw new Error(data?.error || `Erreur ${res.status}`);
    const fid = data.id;
    let offset = 0;
    let failures = 0;
    while (offset < file.size) {
      const end = Math.min(offset + CHUNK, file.size);
      try {
        const r = await api("PUT", `/api/shares/${shareId}/files/${fid}?offset=${offset}`, file.slice(offset, end), false);
        if (r.res.ok || r.res.status === 409) {
          // 409: the server has a different offset; continue from there.
          offset = r.data.uploaded;
          failures = 0;
          onProgress(offset);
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

    const fd = new FormData(form);
    const maxDl = fd.get("max_downloads");
    const expires = fd.get("expires_in");
    const meta = {
      name: fd.get("name") || null,
      description: fd.get("description") || null,
      password: fd.get("password") || null,
      max_downloads: maxDl ? Number(maxDl) : null,
      expires_in: expires ? Number(expires) : null,
    };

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
      const created = await api("POST", "/api/shares", meta);
      if (!created.res.ok) throw new Error(created.data?.error || `Erreur ${created.res.status}`);
      const shareId = created.data.id;
      for (const f of files) {
        await uploadFile(shareId, f, update);
        done += f.size;
      }
      const fin = await api("POST", `/api/shares/${shareId}/complete`);
      if (!fin.res.ok) throw new Error(fin.data?.error || `Erreur ${fin.res.status}`);

      const url = baseUrl() + fin.data.url;
      document.getElementById("share-url").value = url;
      document.getElementById("share-link").href = fin.data.url;
      document.getElementById("copy-url").addEventListener("click", () => copyText(url));
      form.hidden = true;
      document.getElementById("done").hidden = false;
    } catch (err) {
      showError(err.message || "L'envoi a échoué.");
      busy = false;
      submit.disabled = false;
      form.querySelectorAll("input, select, textarea").forEach((el) => (el.disabled = false));
      renderList();
    }
  });
})();
