// Page of an end-to-end encrypted share: gets the key (from the link's
// #fragment or a passphrase), then decrypts file names, the message and the
// files themselves in the browser. The server only ever sends ciphertext.

(() => {
  const root = document.getElementById("enc-share");
  if (!root) return;
  const { algo, salt, check, share } = root.dataset;
  const usesPassphrase = root.dataset.passphrase === "true";
  const isOwner = root.dataset.owner === "true";
  const errorBox = document.getElementById("enc-error");
  const list = document.getElementById("enc-files");
  const passForm = document.getElementById("enc-pass-form");
  // Above this size, ask where to save (when the browser can) so the file is
  // written as it is decrypted instead of being held in memory.
  const STREAM_THRESHOLD = 512 * 1024 * 1024;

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

  if (!ShareCrypto.available()) {
    showError("Ce partage est chiffré : il doit être ouvert en HTTPS pour pouvoir être déchiffré.");
    return;
  }

  async function unlock(key) {
    const files = [...list.querySelectorAll("li[data-file]")];
    for (const li of files) {
      const index = Number(li.dataset.index);
      const name = await key.decryptName(li.dataset.name, index);
      li.dataset.plainName = name;
      li.querySelector(".file-name").textContent = name;
      const m = /\.([^.]{1,4})$/.exec(name);
      li.querySelector(".file-icon").textContent = m && m.index > 0 ? m[1].toLowerCase() : "fich";
      li.querySelector(".file-size").textContent = fmt(ShareCrypto.plainSize(Number(li.dataset.bytes)));
      const btn = li.querySelector("[data-download]");
      btn.setAttribute("aria-label", "Télécharger " + name);
      btn.disabled = false;
      btn.addEventListener("click", () => download(key, li, btn));
    }
    if (root.dataset.message) {
      const msg = document.getElementById("enc-message");
      msg.textContent = await key.decryptMessage(root.dataset.message);
      msg.hidden = false;
    }
    if (passForm) passForm.hidden = true;
    list.hidden = false;
    document.getElementById("enc-foot").hidden = false;
    showError("");
  }

  async function download(key, li, btn) {
    const label = btn.innerHTML;
    const name = li.dataset.plainName;
    const encSize = Number(li.dataset.bytes);
    const plain = ShareCrypto.plainSize(encSize);
    const n = ShareCrypto.chunkCount(plain);
    const C = ShareCrypto.CHUNK + ShareCrypto.TAG;
    const index = Number(li.dataset.index);

    // Where the decrypted bytes go: a file on disk, or memory then a Blob.
    let writable = null;
    const parts = [];
    if (plain > STREAM_THRESHOLD && window.showSaveFilePicker) {
      try {
        const handle = await window.showSaveFilePicker({ suggestedName: name });
        writable = await handle.createWritable();
      } catch (e) {
        if (e.name === "AbortError") return;
      }
    }

    btn.disabled = true;
    showError("");
    try {
      const res = await fetch(`/s/${share}/f/${li.dataset.file}`, { credentials: "same-origin" });
      if (res.status === 410) throw new Error("Ce partage n'est plus disponible (expiré ou limite de téléchargements atteinte).");
      if (!res.ok || !res.body) throw new Error(`Téléchargement impossible (erreur ${res.status}).`);
      const reader = res.body.getReader();
      let i = 0;
      let buf = new Uint8Array(Math.min(C, encSize));
      let filled = 0;
      let received = 0;
      const flush = async () => {
        const out = await key.decryptChunk(index, i, i === n - 1, buf.subarray(0, filled));
        if (writable) await writable.write(out);
        else parts.push(out);
        i++;
        filled = 0;
        const remaining = encSize - i * C;
        if (i < n) buf = new Uint8Array(Math.min(C, remaining));
      };
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        let pos = 0;
        while (pos < value.length) {
          if (i >= n) throw new Error("Fichier plus long que prévu : il a peut-être été altéré.");
          const take = Math.min(buf.length - filled, value.length - pos);
          buf.set(value.subarray(pos, pos + take), filled);
          filled += take;
          pos += take;
          if (filled === buf.length) await flush();
        }
        received += value.length;
        btn.textContent = `${Math.floor((received / encSize) * 100)} %`;
      }
      if (i !== n) throw new Error("Fichier incomplet : le téléchargement a été interrompu ou le fichier a été altéré.");

      if (writable) {
        await writable.close();
      } else {
        const url = URL.createObjectURL(new Blob(parts));
        const a = document.createElement("a");
        a.href = url;
        a.download = name;
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60_000);
      }
      btn.innerHTML = "✓<span class=\"hide-sm\"> Téléchargé</span>";
      setTimeout(() => { btn.innerHTML = label; btn.disabled = false; }, 3000);
    } catch (err) {
      if (writable) await writable.abort().catch(() => {});
      showError(err.message || "Le téléchargement a échoué.");
      btn.innerHTML = label;
      btn.disabled = false;
    }
  }

  async function tryKey(key) {
    if (!(await key.verify(check))) return false;
    await unlock(key);
    return true;
  }

  async function start() {
    if (usesPassphrase) {
      passForm.hidden = false;
      const input = document.getElementById("enc-pass");
      const submit = document.getElementById("enc-pass-submit");
      passForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        submit.disabled = true;
        submit.textContent = "Déchiffrement…";
        try {
          const key = await ShareCrypto.ShareKey.fromPassphrase(algo, input.value, ShareCrypto.unb64u(salt));
          if (!(await tryKey(key))) {
            showError("Phrase secrète incorrecte.");
            input.select();
          }
        } catch (err) {
          showError(err.message);
        } finally {
          submit.disabled = false;
          submit.textContent = "Déchiffrer";
        }
      });
      return;
    }

    const m = /^#k=([\w-]+)$/.exec(location.hash);
    let secret = m ? m[1] : null;
    if (!secret && isOwner) {
      try { secret = localStorage.getItem("share-key:" + share); } catch { /* storage disabled */ }
    }
    if (!secret) {
      showError("Lien incomplet : la clé de déchiffrement (la partie après « # ») manque. Demandez le lien complet à l'expéditeur.");
      return;
    }
    let key;
    try {
      key = ShareCrypto.ShareKey.fromLink(algo, secret);
    } catch {
      key = null;
    }
    if (!key || !(await tryKey(key))) {
      showError("La clé contenue dans le lien est incorrecte. Vérifiez que le lien a été copié en entier.");
      return;
    }
    if (isOwner && m) {
      try { localStorage.setItem("share-key:" + share, secret); } catch { /* storage disabled */ }
    }
  }

  // A key pasted into the address bar afterwards only changes the fragment.
  window.addEventListener("hashchange", () => location.reload());

  start().catch((err) => showError(err.message || "Déchiffrement impossible."));
})();
