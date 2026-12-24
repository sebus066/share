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
  let myPriv = null; // clé privée de partage (CryptoKey), en mémoire seulement
  let myPubKey = null; // clé publique de partage de ce compte (base64url)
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
    const check = await master.makeCheck();
    await api("/api/drive/keys", {
      method: "POST",
      body: {
        algo: ALGO,
        salt: saltP,
        check,
        wrapped_key: await C.wrapKey(wrapP, master.raw),
        recovery_salt: saltR,
        recovery_wrapped: await C.wrapKey(wrapR, master.raw),
      },
    });
    key = master;
    keyState = { ...keyState, check };
    await rememberOnDevice(master);
    $("recovery-phrase").textContent = recovery;
    show("gate-recovery");
  }

  // ---- Mémoire de l'appareil : évite de retaper la phrase à chaque visite ----
  // La clé du cloud est scellée par une clé AES non exportable, stockée dans IndexedDB.
  // Elle reste donc liée à ce profil de navigateur. Déconnexion ou « Verrouiller » l'effacent.

  const DEVICE_DB = "share-device";

  function openDeviceDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DEVICE_DB, 1);
      req.onupgradeneeded = () => req.result.createObjectStore("kv");
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function deviceRun(mode, fn) {
    const db = await openDeviceDb();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction("kv", mode);
        const req = fn(tx.objectStore("kv"));
        tx.oncomplete = () => resolve(req ? req.result : undefined);
        tx.onerror = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }

  const deviceGet = (k) => deviceRun("readonly", (st) => st.get(k));
  const devicePut = (k, v) => deviceRun("readwrite", (st) => st.put(v, k));

  /** Efface la clé mémorisée sur cet appareil. */
  async function forgetDevice() {
    try {
      await deviceRun("readwrite", (st) => st.clear());
    } catch {
      // Stockage indisponible : rien à effacer.
    }
  }

  async function rememberOnDevice(master, check = keyState.check) {
    try {
      const device = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, device, master.raw));
      await devicePut("device", device);
      await devicePut("sealed", { iv, ct, check });
    } catch {
      // Sans IndexedDB, on demande simplement la phrase à chaque visite.
    }
  }

  /** Recharge la clé mémorisée, si elle correspond bien à ce cloud. */
  async function restoreFromDevice() {
    try {
      const device = await deviceGet("device");
      const sealed = await deviceGet("sealed");
      if (!device || !sealed || sealed.check !== keyState.check) return null;
      const raw = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: sealed.iv }, device, sealed.ct));
      const master = new C.ShareKey(ALGO, raw);
      if (!(await master.verify(keyState.check))) throw new Error("clé incohérente");
      return master;
    } catch {
      await forgetDevice();
      return null;
    }
  }

  async function unlockWith(getKey, state, pass) {
    showError("");
    try {
      const kek = await getKey(pass, state);
      const master = await C.unwrapKey(kek, ALGO, state.wrapped);
      if (!(await master.verify(state.check))) throw new Error("bad key");
      key = master;
      await rememberOnDevice(master);
    } catch {
      showError("Phrase incorrecte.");
      return;
    }
    await enter().catch((err) => showError(err.message));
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
    await ensureKeypair();
    await load();
    await loadShared();
    // Partages destinés à des personnes qui viennent de créer leur compte.
    await finalizePending().catch(() => {});
  }

  // ---- Partage avec d'autres comptes : paire de clés, par compte ----

  /** Crée la paire de clés au premier usage ; la clé privée est scellée avec la clé du cloud. */
  async function ensureKeypair() {
    const state = await api("/api/drive/keys");
    if (state.pub_key) {
      myPubKey = state.pub_key;
      myPriv = await C.importPrivate(await C.openSlot(key, 3, state.priv_wrapped));
      return;
    }
    const pair = await C.generatePair();
    await api("/api/drive/keypair", {
      method: "POST",
      body: { pub_key: pair.pub, priv_wrapped: await C.sealSlot(key, 3, pair.priv) },
    });
    myPubKey = pair.pub;
    myPriv = await C.importPrivate(pair.priv);
  }

  /**
   * Envoie la clé des partages faits à une adresse invitée, une fois que cette
   * personne a créé son compte et son cloud. La clé est d'abord ouverte avec la
   * clé de l'expéditeur, puis rechiffrée pour le destinataire : le serveur ne la voit jamais.
   */
  async function finalizePending() {
    const { pending } = await api("/api/drive/pending");
    const self = await C.importPublic(myPubKey);
    for (const p of pending) {
      try {
        const info = await api(`/api/drive/users/${encodeURIComponent(p.username)}/pubkey`);
        const raw = await C.openFromPeer(myPriv, self, p.self_wrapped);
        const wrapped = await C.sealForPeer(myPriv, await C.importPublic(info.pub_key), raw);
        await api(`/api/drive/shares/${p.share_id}/recipients`, {
          method: "POST",
          body: { recipients: [{ username: info.username, wrapped_key: wrapped }] },
        });
      } catch (err) {
        // Pas encore de cloud pour ce compte, ou partage indisponible : on réessaiera à la prochaine ouverture.
        console.warn("Partage en attente non envoyé :", err);
      }
    }
  }

  // ---- Affichage : grille ou liste, comme un gestionnaire de fichiers ----

  const DRAG_TYPE = "application/x-share-item";
  let view = localStorage.getItem("cloud-view") === "list" ? "list" : "grid";
  let menuFor = null; // élément dont le menu est ouvert

  function setView(next) {
    view = next;
    try { localStorage.setItem("cloud-view", next); } catch { /* stockage désactivé */ }
    $("items").className = "items " + next;
    $("view-grid").setAttribute("aria-pressed", String(next === "grid"));
    $("view-list").setAttribute("aria-pressed", String(next === "list"));
  }

  // ---- Icônes : dossier orange et document, dessinés en SVG ----

  const NS = "http://www.w3.org/2000/svg";
  function svgEl(tag, attrs = {}) {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
    return el;
  }

  // Dégradés partagés par toutes les icônes de dossier.
  function ensureIconDefs() {
    const sprite = svgEl("svg", { class: "icon-defs", "aria-hidden": "true" });
    const defs = svgEl("defs");
    const grad = (id, from, to) => {
      const g = svgEl("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 });
      g.append(svgEl("stop", { offset: 0, "stop-color": from }), svgEl("stop", { offset: 1, "stop-color": to }));
      return g;
    };
    defs.append(
      grad("grad-folder-back", "#ff8f52", "#e8590c"),
      grad("grad-folder-front", "#ffb287", "#f07632"),
    );
    sprite.append(defs);
    document.body.prepend(sprite);
  }

  function makeIcon(item) {
    if (item.kind === "folder") {
      const svg = svgEl("svg", { viewBox: "0 0 120 96", class: "icon-art" });
      svg.append(
        svgEl("path", {
          d: "M6 14Q6 8 12 8H42L52 18H108Q114 18 114 24V84Q114 90 108 90H12Q6 90 6 84Z",
          fill: "url(#grad-folder-back)", stroke: "#1d1b16", "stroke-width": 2.2, "stroke-linejoin": "round",
        }),
        svgEl("rect", { x: 6, y: 28, width: 108, height: 62, rx: 8, fill: "url(#grad-folder-front)", stroke: "#1d1b16", "stroke-width": 2.2 }),
      );
      return svg;
    }
    return fileIcon(item.name);
  }

  // Types de fichiers : couleur, pictogramme et étiquette d'extension, comme un gestionnaire de fichiers.
  const KINDS = {
    pdf: { color: "#d93025" },
    word: { color: "#1a73e8" },
    excel: { color: "#188038" },
    ppt: { color: "#d24726" },
    image: { color: "#8e24aa", glyph: "image" },
    video: { color: "#c2185b", glyph: "play" },
    audio: { color: "#00838f", glyph: "note" },
    archive: { color: "#b06000", glyph: "zip" },
    text: { color: "#5f6368", glyph: "lines" },
    code: { color: "#3c4043", glyph: "code" },
    other: { color: "#5f6368" },
  };
  const EXT_KIND = {
    pdf: "pdf",
    doc: "word", docx: "word", odt: "word", rtf: "word",
    xls: "excel", xlsx: "excel", ods: "excel", csv: "excel",
    ppt: "ppt", pptx: "ppt", odp: "ppt",
    jpg: "image", jpeg: "image", png: "image", gif: "image", webp: "image", heic: "image", bmp: "image", svg: "image",
    mp4: "video", mov: "video", mkv: "video", avi: "video", webm: "video",
    mp3: "audio", wav: "audio", flac: "audio", m4a: "audio", ogg: "audio", aac: "audio",
    zip: "archive", rar: "archive", "7z": "archive", tar: "archive", gz: "archive",
    txt: "text", md: "text", log: "text",
    js: "code", ts: "code", py: "code", rs: "code", html: "code", css: "code", json: "code", xml: "code", sh: "code",
  };

  /** Pictogramme posé sur la page, dans la zone blanche au-dessus de l'étiquette. */
  function fileGlyph(name, color) {
    const g = svgEl("g");
    const add = (tag, attrs) => g.append(svgEl(tag, attrs));
    switch (name) {
      case "image":
        add("path", { d: "M24 58L40 40L52 52L58 46L72 58Z", fill: color });
        add("circle", { cx: 62, cy: 40, r: 4, fill: color });
        break;
      case "play":
        add("path", { d: "M42 38V60L62 49Z", fill: color });
        break;
      case "note":
        add("rect", { x: 50, y: 36, width: 4, height: 22, fill: color });
        add("circle", { cx: 45, cy: 60, r: 5, fill: color });
        add("path", { d: "M54 36Q66 42 60 52", fill: "none", stroke: color, "stroke-width": 3 });
        break;
      case "zip":
        [36, 43, 50].forEach((y, i) => add("rect", { x: 42, y, width: 12, height: 5, fill: i % 2 ? "#fffdf8" : color, stroke: color, "stroke-width": 1 }));
        break;
      case "lines":
        [38, 46, 54].forEach((y) => add("rect", { x: 30, y, width: 36, height: 3, rx: 1.5, fill: color }));
        break;
      case "code":
        add("path", { d: "M40 38L30 48L40 58M56 38L66 48L56 58", fill: "none", stroke: color, "stroke-width": 3, "stroke-linecap": "round", "stroke-linejoin": "round" });
        break;
      default:
        break;
    }
    return g;
  }

  function fileIcon(name) {
    const svg = svgEl("svg", { viewBox: "0 0 96 112", class: "icon-art" });
    const m = /\.([^.]{1,5})$/.exec(name);
    const ext = m && m.index > 0 ? m[1].toLowerCase() : "";
    const kind = KINDS[EXT_KIND[ext] || "other"];
    svg.append(
      svgEl("path", { d: "M10 4H62L86 28V104Q86 108 82 108H10Q6 108 6 104V8Q6 4 10 4Z", fill: "#fffdf8", stroke: "#1d1b16", "stroke-width": 2 }),
      svgEl("path", { d: "M62 4V24Q62 28 66 28H86", fill: "#f4f0e6", stroke: "#1d1b16", "stroke-width": 2 }),
    );
    if (kind.glyph) svg.append(fileGlyph(kind.glyph, kind.color));
    if (ext) {
      const label = ext.toUpperCase();
      svg.append(
        svgEl("rect", { x: 14, y: 66, width: 68, height: 24, rx: 4, fill: kind.color }),
        svgEl("text", {
          x: 48, y: 83, "text-anchor": "middle", fill: "#ffffff", "font-weight": 700,
          "font-family": "ui-sans-serif, system-ui, sans-serif",
          "font-size": label.length > 5 ? 11 : label.length > 3 ? 13 : 16,
        }),
      );
      svg.lastChild.textContent = label;
    }
    return svg;
  }

  function closeMenu() {
    $("drive-menu").hidden = true;
    menuFor = null;
  }

  // Menu d'un élément : ouvert par le bouton « ⋯ » (près du bouton) ou par le
  // clic droit (à la souris).
  function openMenu(item, anchor, point = null) {
    const menu = $("drive-menu");
    if (!menu.hidden && menuFor === item && !point) return closeMenu();
    menu.replaceChildren();
    const entries = item.kind === "folder"
      ? [
          ["Ouvrir", () => openFolder({ id: item.id, name: item.name }, [...trail, { id: item.id, name: item.name }])],
          ["Télécharger (ZIP)", () => downloadFolder(item)],
          ["Partager…", () => openShare(item)],
          ["Renommer", () => rename("folder", item.id, item.name)],
          ["Déplacer…", () => moveItem("folder", item.id, item.name)],
          ["Supprimer", () => removeFolder(item.id, item.name), true],
        ]
      : [
          ...(viewerKind(item) ? [["Ouvrir", () => openPreview(item)]] : []),
          ["Télécharger", () => downloadFile(item)],
          ["Historique", () => showHistory(item.id, item.name)],
          ["Ajouter une version", () => { current = { id: item.id, name: item.name }; $("version-input").click(); }],
          ["Partager…", () => openShare(item)],
          ["Renommer", () => rename("file", item.id, item.name)],
          ["Déplacer…", () => moveItem("file", item.id, item.name)],
          ["Supprimer", () => removeFile(item.id, item.name), true],
        ];
    for (const [label, action, danger] of entries) {
      const b = document.createElement("button");
      b.type = "button";
      b.setAttribute("role", "menuitem");
      b.className = "drive-menu-item" + (danger ? " danger" : "");
      b.textContent = label;
      b.addEventListener("click", () => {
        closeMenu();
        Promise.resolve().then(action).catch((err) => showError(err.message));
      });
      menu.append(b);
    }
    if (point) {
      menu.style.top = `${point.y + window.scrollY}px`;
      menu.style.left = `${Math.max(8, point.x + window.scrollX - 8)}px`;
    } else {
      const r = anchor.getBoundingClientRect();
      menu.style.top = `${r.bottom + window.scrollY + 4}px`;
      menu.style.left = `${Math.max(8, r.right + window.scrollX - 180)}px`;
    }
    menu.hidden = false;
    menuFor = item;
  }

  document.addEventListener("click", (e) => {
    if (!$("drive-menu").contains(e.target) && !(e.target.dataset && e.target.dataset.more !== undefined)) closeMenu();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { closeMenu(); closePreview(); }
  });
  window.addEventListener("scroll", closeMenu, { passive: true });

  // Un élément déposé sur un dossier (ou sur la racine via le fil d'Ariane) :
  // soit des fichiers du bureau (envoi), soit un élément du cloud (déplacement).
  function bindDropTarget(el, target) {
    const accepts = (e) => {
      const types = [...e.dataTransfer.types];
      if (types.includes("Files")) return "upload";
      if (types.includes(DRAG_TYPE)) return "move";
      return null;
    };
    el.addEventListener("dragover", (e) => {
      const what = accepts(e);
      if (!what) return;
      if (what === "move" && dragged && target && target.id === dragged.id) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = what === "move" ? "move" : "copy";
      el.classList.add("drop-target");
    });
    el.addEventListener("dragleave", (e) => {
      if (!el.contains(e.relatedTarget)) el.classList.remove("drop-target");
    });
    el.addEventListener("drop", async (e) => {
      const what = accepts(e);
      if (!what) return;
      e.preventDefault();
      e.stopPropagation();
      el.classList.remove("drop-target");
      try {
        if (what === "upload") {
          await uploadFiles([...e.dataTransfer.files], target, null);
        } else {
          const { kind, id, name } = dragged;
          if (target && target.id === id) return;
          const body = kind === "folder" ? { parent: target ? target.id : null } : { folder: target ? target.id : null };
          await api(`/api/drive/${kind === "folder" ? "folders" : "files"}/${id}/update`, { method: "POST", body });
          await load();
        }
      } catch (err) {
        await load();
        showError(err.message);
      }
    });
  }

  let dragged = null; // élément du cloud en cours de glissement

  // Zone de dépôt : tout le dossier courant reçoit les fichiers du bureau.
  function bindDropZone() {
    const zone = $("drop-zone");
    let depth = 0;
    const hasFiles = (e) => [...e.dataTransfer.types].includes("Files");
    zone.addEventListener("dragenter", (e) => {
      if (!hasFiles(e)) return;
      depth++;
      $("drop-hint").hidden = false;
    });
    zone.addEventListener("dragleave", () => {
      depth = Math.max(0, depth - 1);
      if (depth === 0) $("drop-hint").hidden = true;
    });
    zone.addEventListener("dragover", (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "copy";
    });
    zone.addEventListener("drop", async (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth = 0;
      $("drop-hint").hidden = true;
      await uploadFiles([...e.dataTransfer.files], folder, null);
    });
    // Un fichier lâché à côté de la zone ne doit pas ouvrir la page du fichier.
    for (const type of ["dragover", "drop"]) {
      window.addEventListener(type, (e) => {
        if (hasFiles(e) && !zone.contains(e.target)) e.preventDefault();
      });
    }
  }

  function renderCrumbs() {
    const nav = $("crumbs");
    nav.replaceChildren();
    const crumb = (label, target, path) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "link crumb";
      b.textContent = label;
      b.addEventListener("click", () => openFolder(target, path));
      bindDropTarget(b, target);
      return b;
    };
    nav.append(crumb("Cloud", null, []));
    for (let i = 0; i < trail.length; i++) {
      const sep = document.createElement("span");
      sep.className = "crumb-sep";
      sep.textContent = "›";
      const path = trail.slice(0, i + 1);
      nav.append(sep, crumb(trail[i].name, path.at(-1), path));
    }
  }

  async function openFolder(target, path) {
    folder = target;
    trail = path;
    current = null;
    $("history").hidden = true;
    await load();
  }

  // ---- Listing ----

  async function load() {
    showError("");
    closeMenu();
    const data = await api("/api/drive/list" + (folder ? `?folder=${folder.id}` : ""));
    renderCrumbs();
    const quota = data.quota == null ? "illimité" : fmt(data.quota);
    $("drive-quota").textContent = `Espace utilisé : ${fmt(data.used)} sur ${quota}.`;

    const items = [];
    for (const f of data.folders) {
      items.push({ kind: "folder", id: f.id, name: await decName(f), created_at: f.created_at, size: null, versions: null, raw: f });
    }
    for (const f of data.files) {
      items.push({
        kind: "file",
        id: f.id,
        name: await decName(f),
        created_at: f.created_at,
        size: f.size == null ? null : C.plainSize(f.size),
        versions: f.versions,
        raw: f,
      });
    }
    // Dossiers d'abord, puis par nom.
    items.sort((a, b) => (a.kind === b.kind ? a.name.localeCompare(b.name, "fr") : a.kind === "folder" ? -1 : 1));

    const box = $("items");
    box.replaceChildren();
    const withThumbs = [];
    // Titres de section, comme dans le cloud Google (visibles en vue grille seulement).
    let headFolders = false;
    let headFiles = false;
    for (const it of items) {
      if (it.kind === "folder" && !headFolders && items.some((x) => x.kind === "folder")) {
        box.append(sectionHead("Dossiers"));
        headFolders = true;
      }
      if (it.kind !== "folder" && !headFiles) {
        box.append(sectionHead("Fichiers"));
        headFiles = true;
      }
      const el = card(it);
      box.append(el);
      if (isImage(it)) withThumbs.push([it, el]);
    }
    $("drop-empty").hidden = items.length > 0;
    setView(view);
    fillThumbs(withThumbs);
  }

  function sectionHead(label) {
    const h = document.createElement("p");
    h.className = "section-h";
    h.setAttribute("role", "presentation");
    h.textContent = label;
    return h;
  }

  function card(item) {
    const el = document.createElement("div");
    el.className = "drive-item " + item.kind;
    el.setAttribute("role", "listitem");
    el.tabIndex = 0;
    el.draggable = true;
    el.title = item.name;

    const icon = document.createElement("span");
    icon.className = "drive-icon";
    icon.append(makeIcon(item));
    icon.setAttribute("aria-hidden", "true");

    const name = document.createElement("span");
    name.className = "drive-name";
    name.textContent = item.name;

    const meta = document.createElement("span");
    meta.className = "drive-meta";
    if (item.kind === "file") {
      const size = document.createElement("span");
      size.className = "m-size";
      size.textContent = item.size == null ? "—" : fmt(item.size);
      const sep = document.createElement("span");
      sep.className = "m-sep";
      sep.textContent = " · ";
      meta.append(size, sep);
    }
    const when = document.createElement("span");
    when.className = "m-date";
    when.textContent = date(item.created_at);
    meta.append(when);

    const more = document.createElement("button");
    more.type = "button";
    more.className = "drive-more";
    more.dataset.more = "";
    more.textContent = "⋯";
    more.setAttribute("aria-label", `Actions pour ${item.name}`);
    more.addEventListener("click", (e) => { e.stopPropagation(); openMenu(item, more); });

    const owner = document.createElement("span");
    owner.className = "m-owner";
    owner.textContent = "moi";

    el.append(icon, name, owner, meta, more);

    const open = () => {
      if (item.kind === "folder") openFolder({ id: item.id, name: item.name }, [...trail, { id: item.id, name: item.name }]);
      else if (viewerKind(item)) openPreview(item).catch((err) => showError(err.message));
      else showHistory(item.id, item.name).catch((err) => showError(err.message));
    };
    el.addEventListener("dblclick", open);
    el.addEventListener("contextmenu", (e) => {
      e.preventDefault();
      openMenu(item, el, { x: e.clientX, y: e.clientY });
    });
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter") open();
      if (e.key === " ") { e.preventDefault(); openMenu(item, el); }
    });

    el.addEventListener("dragstart", (e) => {
      dragged = item;
      e.dataTransfer.effectAllowed = "copyMove";
      e.dataTransfer.setData(DRAG_TYPE, item.id);
      el.classList.add("dragging");
    });
    el.addEventListener("dragend", () => {
      dragged = null;
      el.classList.remove("dragging");
      document.querySelectorAll(".drop-target").forEach((n) => n.classList.remove("drop-target"));
    });
    if (item.kind === "folder") bindDropTarget(el, { id: item.id, name: item.name });
    return el;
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

  // Choix du dossier de destination (menu « Déplacer… »).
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

  // ---- Partage par lien : copie chiffrée avec sa propre clé ----
  // Le lien contient la clé du partage (après le #), jamais le compte.
  // Les fichiers sont déchiffrés ici avec la clé du cloud, puis rechiffrés
  // avec la clé du partage et envoyés comme un partage ordinaire.

  let shareTarget = null;

  // Tous les fichiers d'un élément, avec leur chemin relatif dans le partage.
  async function collectFiles(item, prefix) {
    if (item.kind === "file") {
      if (!item.raw || !item.raw.version) return [];
      return [{ path: prefix + item.name, vid: item.raw.version, size: item.raw.size, enc_index: item.raw.enc_index }];
    }
    const base = prefix + item.name + "/";
    const data = await api(`/api/drive/list?folder=${item.id}`);
    const out = [];
    for (const f of data.files) {
      out.push(...(await collectFiles({ kind: "file", id: f.id, name: await decName(f), raw: f }, base)));
    }
    for (const d of data.folders) {
      out.push(...(await collectFiles({ kind: "folder", id: d.id, name: await decName(d) }, base)));
    }
    return out;
  }

  async function copyToShare(entries, options) {
    const S = C.ShareKey.random(ALGO);
    const restricted = options.people.length > 0 || options.invites.length > 0;
    const { id } = await api("/api/shares", {
      method: "POST",
      body: {
        expires_in: options.expires_in,
        max_downloads: options.max_downloads,
        restricted,
        from_drive: true,
        encryption: { algo: ALGO, key_mode: "link", check: await S.makeCheck() },
      },
    });
    for (let index = 0; index < entries.length; index++) {
      const e = entries[index];
      const label = e.path.split("/").pop();
      const plainSize = C.plainSize(e.size);
      const encSize = C.encryptedSize(plainSize);
      const fileRes = await api(`/api/shares/${id}/files`, {
        method: "POST",
        body: { name: await S.encryptName(e.path, index), size: encSize, index },
      });
      // Lecture du fichier du cloud, puis écriture dans le partage morceau par morceau.
      const res = await api(`/api/drive/versions/${e.vid}`, { raw: true });
      if (!res.ok) throw new Error(`Lecture impossible de « ${label} » (erreur ${res.status}).`);
      const bytes = new Uint8Array(await res.arrayBuffer());
      const n = C.chunkCount(plainSize);
      let offset = 0;
      for (let i = 0; i < n; i++) {
        const slice = bytes.subarray(i * CT, Math.min(bytes.length, (i + 1) * CT));
        const plain = await key.decryptChunk(e.enc_index, i, i === n - 1, slice);
        const ct = await S.encryptChunk(index, i, i === n - 1, plain);
        const put = await api(`/api/shares/${id}/files/${fileRes.id}?offset=${offset}`, {
          method: "PUT",
          body: new Blob([ct]),
          raw: true,
        });
        if (!put.ok) throw new Error(`Envoi du partage interrompu (erreur ${put.status}).`);
        offset += ct.length;
      }
      $("share-progress").textContent = `Préparation : ${index + 1} / ${entries.length}`;
    }
    await api(`/api/shares/${id}/complete`, { method: "POST" });
    if (restricted) {
      // La clé du partage est enveloppée pour chaque destinataire (ECDH) : le serveur ne la voit jamais.
      if (options.people.length) {
        const wrapped = await Promise.all(
          options.people.map(async (r) => ({
            username: r.username,
            wrapped_key: await C.sealForPeer(myPriv, r.pub, S.raw),
          })),
        );
        await api(`/api/drive/shares/${id}/recipients`, { method: "POST", body: { recipients: wrapped } });
      }
      // Pour une adresse sans compte, la clé est gardée chiffrée pour l'expéditeur seul,
      // jusqu'à ce que la personne ait un cloud (voir finalizePending).
      const self = await C.importPublic(myPubKey);
      for (const inv of options.invites) {
        await api(`/api/drive/shares/${id}/pending`, {
          method: "POST",
          body: { invite_id: inv.id, self_wrapped: await C.sealForPeer(myPriv, self, S.raw) },
        });
      }
      return null;
    }
    return `${location.origin}/s/${id}#k=${S.linkSecret()}`;
  }

  /**
   * Résout les destinataires saisis. Un identifiant de compte donne sa clé publique
   * (le compte doit avoir ouvert son cloud). Une adresse e-mail est soit celle d'un
   * compte existant, soit une invitation à créer le sien.
   */
  async function resolveRecipients(text) {
    const entries = [...new Set(text.split(",").map((n) => n.trim()).filter(Boolean))];
    if (!entries.length) throw new Error("Indiquez au moins un destinataire.");
    if (entries.length > 50) throw new Error("Maximum 50 destinataires par partage.");
    const people = [];
    const invites = [];
    for (const entry of entries) {
      let username = entry;
      if (entry.includes("@")) {
        const res = await api("/api/drive/invitations", { method: "POST", body: { email: entry } });
        if (res.url) {
          invites.push(res);
          continue;
        }
        username = res.username;
      }
      let info;
      try {
        info = await api(`/api/drive/users/${encodeURIComponent(username)}/pubkey`);
      } catch {
        throw new Error(`« ${entry} » est introuvable ou n'a pas encore ouvert son cloud.`);
      }
      people.push({ username: info.username, pub: await C.importPublic(info.pub_key) });
    }
    return { people, invites };
  }

  /** Affiche les liens d'invitation à copier et envoyer soi-même. */
  function showInvites(invites) {
    const box = $("share-invites");
    box.replaceChildren();
    for (const inv of invites) {
      const row = document.createElement("div");
      row.className = "share-invite";
      const label = document.createElement("p");
      label.className = "muted small";
      label.textContent = `Lien pour ${inv.email} (valable 14 jours, une seule utilisation) :`;
      const input = document.createElement("input");
      input.type = "text";
      input.readOnly = true;
      input.value = inv.url;
      input.addEventListener("focus", () => input.select());
      row.append(label, input);
      box.append(row);
    }
    box.hidden = invites.length === 0;
  }

  function shareMode() {
    return document.querySelector('input[name="share-mode"]:checked').value;
  }

  function setShareMode(mode) {
    document.querySelector(`input[name="share-mode"][value="${mode}"]`).checked = true;
    const people = mode === "people";
    $("share-people").hidden = !people;
    $("share-link-note").hidden = people;
    $("share-go").textContent = people ? "Partager avec ces personnes" : "Créer le lien";
  }

  document.querySelectorAll('input[name="share-mode"]').forEach((r) => {
    r.addEventListener("change", () => setShareMode(shareMode()));
  });

  function openShare(item) {
    shareTarget = item;
    $("share-title").textContent = `Partager « ${item.name} »`;
    // Un dossier se partage sans limite de temps par défaut ; un fichier expire au bout de 7 jours.
    $("share-expires").value = item.kind === "folder" ? "0" : "7";
    $("share-form").hidden = false;
    $("share-result").hidden = true;
    $("share-people-done").hidden = true;
    showInvites([]);
    $("share-people-input").value = "";
    setShareMode("link");
    $("share-progress").textContent = "";
    $("share-go").disabled = false;
    $("share").hidden = false;
    $("share").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function renderQr(text) {
    const qr = qrcode(0, "M");
    qr.addData(text);
    qr.make();
    // Sortie de la bibliothèque (SVG), sans donnée utilisateur.
    $("share-qr").innerHTML = qr.createSvgTag({ cellSize: 5, margin: 2, scalable: true });
  }

  async function onShareCreate() {
    showError("");
    $("share-go").disabled = true;
    $("share-progress").textContent = "Préparation du partage…";
    try {
      const { people, invites } =
        shareMode() === "people" ? await resolveRecipients($("share-people-input").value) : { people: [], invites: [] };
      const entries = await collectFiles(shareTarget, "");
      if (!entries.length) throw new Error("Rien à partager : cet élément ne contient aucun fichier.");
      const days = Number($("share-expires").value);
      const max = Number($("share-max").value);
      const link = await copyToShare(entries, {
        expires_in: days ? days * 86400 : null,
        max_downloads: max > 0 ? max : null,
        people,
        invites,
      });
      $("share-form").hidden = true;
      if (link === null) {
        const parts = [];
        if (people.length) {
          parts.push(`Partagé avec ${people.map((r) => r.username).join(", ")}. Ils le trouvent dans « Partagé avec moi ».`);
        }
        if (invites.length) {
          parts.push("Les autres reçoivent un lien pour créer leur compte. Le partage leur arrive quand ils se sont inscrits et que vous avez ouvert votre cloud.");
        }
        $("share-people-done").textContent = parts.join(" ");
        $("share-people-done").hidden = false;
        showInvites(invites);
      } else {
        $("share-link").value = link;
        renderQr(link);
        $("share-result").hidden = false;
      }
      $("share-progress").textContent = "";
    } catch (err) {
      showError(err.message);
      $("share-progress").textContent = "";
      $("share-go").disabled = false;
    }
  }

  async function copyLink() {
    try {
      await navigator.clipboard.writeText($("share-link").value);
      $("share-copied").hidden = false;
    } catch {
      $("share-link").select();
    }
  }

  // ---- Aperçus : les images sont déchiffrées dans le navigateur ----

  const IMAGE_NAME = /\.(jpe?g|png|gif|webp)$/i;
  const THUMB_MAX_BYTES = 25 * 1024 * 1024; // au-delà, pas de miniature
  const thumbs = new Map(); // id de version -> URL de la miniature
  let previewUrl = null;

  function isImage(item) {
    return item.kind === "file" && IMAGE_NAME.test(item.name) && !!(item.raw && item.raw.version);
  }

  /** Contenu clair d'une version, déchiffré morceau par morceau. */
  async function plainBlob(version, size, index) {
    const res = await api(`/api/drive/versions/${version}`, { raw: true });
    if (!res.ok) throw new Error(`Lecture impossible (erreur ${res.status}).`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    const n = C.chunkCount(C.plainSize(size));
    const parts = [];
    for (let i = 0; i < n; i++) {
      const slice = bytes.subarray(i * CT, Math.min(bytes.length, (i + 1) * CT));
      parts.push(await key.decryptChunk(index, i, i === n - 1, slice));
    }
    return new Blob(parts);
  }

  /** Miniature de 320 px maximum, créée une seule fois par version. */
  async function thumbFor(item) {
    const r = item.raw;
    if (thumbs.has(r.version)) return thumbs.get(r.version);
    if (r.size > THUMB_MAX_BYTES) return null;
    const bitmap = await createImageBitmap(await plainBlob(r.version, r.size, r.enc_index));
    const scale = Math.min(1, 320 / Math.max(bitmap.width, bitmap.height));
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(bitmap.width * scale));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    canvas.getContext("2d").drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    bitmap.close();
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/webp", 0.8));
    const url = URL.createObjectURL(blob);
    thumbs.set(r.version, url);
    return url;
  }

  /** Remplit les miniatures une à une, sans bloquer l'affichage de la liste. */
  async function fillThumbs(pairs) {
    for (const [item, el] of pairs) {
      if (!el.isConnected) continue;
      try {
        const url = await thumbFor(item);
        if (!url || !el.isConnected) continue;
        const img = document.createElement("img");
        img.className = "drive-thumb";
        img.alt = "";
        img.draggable = false;
        img.src = url;
        el.querySelector(".drive-icon").replaceChildren(img);
      } catch {
        // Pas de miniature : l'icône reste.
      }
    }
  }

  // Types ouvrables directement dans le cloud (le reste : historique et téléchargement).
  const PDF_NAME = /\.pdf$/i;
  const DOCX_NAME = /\.docx$/i;
  const SHEET_NAME = /\.(xlsx|xls|ods)$/i;
  const TEXT_NAME = /\.(txt|md|log|csv|json|xml|ya?ml|toml|ini|conf|js|ts|css|html?|py|rs|sh|rb|go|java|c|h|cpp|sql)$/i;
  const AUDIO_NAME = /\.(mp3|m4a|wav|ogg|oga|flac|aac)$/i;
  const VIDEO_NAME = /\.(mp4|m4v|webm|mov|ogv)$/i;
  const TEXT_MAX_BYTES = 5 * 1024 * 1024;

  function viewerKind(item) {
    if (item.kind !== "file" || !(item.raw && item.raw.version)) return null;
    if (IMAGE_NAME.test(item.name)) return "image";
    if (PDF_NAME.test(item.name)) return "pdf";
    if (DOCX_NAME.test(item.name)) return "docx";
    if (SHEET_NAME.test(item.name)) return "sheet";
    if (AUDIO_NAME.test(item.name)) return "audio";
    if (VIDEO_NAME.test(item.name)) return "video";
    if (TEXT_NAME.test(item.name) && item.raw.size <= TEXT_MAX_BYTES) return "text";
    return null;
  }

  // Bibliothèques de lecture Word et Excel : chargées seulement à la première ouverture de ce type.
  const libs = new Map();
  function loadLib(src, global) {
    if (!libs.has(src)) {
      libs.set(src, new Promise((resolve, reject) => {
        const s = document.createElement("script");
        s.src = src;
        s.onload = () => resolve(window[global]);
        s.onerror = () => { libs.delete(src); reject(new Error("Bibliothèque de lecture introuvable.")); };
        document.head.append(s);
      }));
    }
    return libs.get(src);
  }

  const escHtml = (t) => String(t).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  /** Document Word converti en HTML, affiché dans un cadre sans script. */
  async function docxHtml(blob) {
    const mammoth = await loadLib("/static/vendor/mammoth.js", "mammoth");
    const result = await mammoth.convertToHtml({ arrayBuffer: await blob.arrayBuffer() });
    return result.value;
  }

  /** Classeur Excel : une section par feuille, en tableau. */
  async function sheetHtml(blob) {
    const XLSX = await loadLib("/static/vendor/xlsx.js", "XLSX");
    const wb = XLSX.read(new Uint8Array(await blob.arrayBuffer()), { type: "array" });
    return wb.SheetNames.map((name) => `<h2>${escHtml(name)}</h2>` + XLSX.utils.sheet_to_html(wb.Sheets[name])).join("");
  }

  async function openPreview(item, kind = viewerKind(item)) {
    const r = item.raw;
    const blob = await plainBlob(r.version, r.size, r.enc_index);
    closePreview();
    $("preview-name").textContent = item.name;
    if (kind === "text") {
      $("preview-text").textContent = await blob.text();
      $("preview-text").hidden = false;
    } else if (kind === "docx" || kind === "sheet") {
      const body = kind === "docx" ? await docxHtml(blob) : await sheetHtml(blob);
      const page = `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><style>
        body{font:15px/1.6 system-ui,sans-serif;color:#1d1b16;margin:24px;max-width:860px}
        table{border-collapse:collapse;margin:0 0 24px}td,th{border:1px solid #d9d3c4;padding:4px 8px;font-size:14px}
        img{max-width:100%}h2{font-size:17px;margin:24px 0 8px}</style></head><body>${body}</body></html>`;
      previewUrl = URL.createObjectURL(new Blob([page], { type: "text/html" }));
      // Sans script et sans accès à l'origine : le contenu du document ne peut rien exécuter.
      $("preview-frame").setAttribute("sandbox", "");
      $("preview-frame").title = item.name;
      $("preview-frame").src = previewUrl;
      $("preview-frame").hidden = false;
    } else {
      // Sans ce type, le navigateur affiche un PDF comme du texte brut.
      previewUrl = URL.createObjectURL(kind === "pdf" ? new Blob([blob], { type: "application/pdf" }) : blob);
      const el = { image: "preview-img", pdf: "preview-frame", audio: "preview-audio", video: "preview-video" }[kind];
      if (kind === "pdf") {
        $("preview-frame").removeAttribute("sandbox");
        $("preview-frame").title = item.name;
      }
      $(el).src = previewUrl;
      $(el).hidden = false;
    }
    $("preview").hidden = false;
    $("preview-close").focus();
  }

  function closePreview() {
    if ($("preview").hidden) return;
    $("preview").hidden = true;
    for (const id of ["preview-img", "preview-frame", "preview-audio", "preview-video"]) {
      $(id).removeAttribute("src");
      $(id).hidden = true;
    }
    $("preview-text").textContent = "";
    $("preview-text").hidden = true;
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    previewUrl = null;
  }

  // ---- Partagé avec moi : déchiffrement avec la clé reçue ----

  async function sharedKey(sh) {
    const raw = await C.openFromPeer(myPriv, await C.importPublic(sh.sender_pub), sh.wrapped_key);
    const S = new C.ShareKey(sh.algo, raw);
    if (!(await S.verify(sh.check))) throw new Error("Clé de partage invalide.");
    return S;
  }

  async function downloadShared(sh, S, f, name) {
    const res = await api(`/s/${sh.share_id}/f/${f.id}`, { raw: true });
    if (!res.ok) throw new Error(`Téléchargement impossible (erreur ${res.status}).`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    const n = C.chunkCount(C.plainSize(f.size));
    const parts = [];
    for (let i = 0; i < n; i++) {
      const slice = bytes.subarray(i * CT, Math.min(bytes.length, (i + 1) * CT));
      parts.push(await S.decryptChunk(f.index, i, i === n - 1, slice));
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

  async function loadShared() {
    const list = $("shared-list");
    list.replaceChildren();
    let shares;
    try {
      shares = await api("/api/drive/shared");
    } catch (err) {
      showError(err.message);
      return;
    }
    $("shared-empty").hidden = shares.length > 0;
    for (const sh of shares) {
      const block = document.createElement("div");
      block.className = "shared-item";
      const title = document.createElement("p");
      title.className = "muted small";
      title.textContent = `Partagé par ${sh.sender} le ${date(sh.created_at)}`;
      block.append(title);
      try {
        const S = await sharedKey(sh);
        for (const f of sh.files) {
          const name = await S.decryptName(f.name, f.index);
          const row = document.createElement("div");
          row.className = "shared-file";
          const label = document.createElement("span");
          label.textContent = name;
          const size = document.createElement("span");
          size.className = "muted small";
          size.textContent = fmt(C.plainSize(f.size));
          const btn = button("Télécharger", () => downloadShared(sh, S, f, name.split("/").pop()).catch((err) => showError(err.message)));
          row.append(label, size, btn);
          block.append(row);
        }
      } catch (err) {
        const p = document.createElement("p");
        p.className = "muted small";
        p.textContent = err.message;
        block.append(p);
      }
      list.append(block);
    }
  }

  // ---- Envoi (nouveau fichier ou nouvelle version) ----

  async function sendFile(file, fileId, target) {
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
        body: { folder: target ? target.id : null, ...named, enc_index, size: encSize },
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

  // Envoie une liste de fichiers dans `target` (null = racine), ou comme
  // nouvelle version de `fileId`.
  async function uploadFiles(files, target, fileId) {
    let failure = null;
    for (const f of files) {
      try {
        await sendFile(f, fileId, target);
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

  // Ligne de tableau de l'historique.
  function row(...cells) {
    const tr = document.createElement("tr");
    for (const text of cells.slice(0, 3)) {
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
    saveBlob(await plainBlob(v.id, v.size, v.enc_index), name);
  }

  // Enregistre un Blob sur le disque sous le nom donné.
  function saveBlob(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  // Télécharge la dernière version d'un fichier, déchiffrée.
  async function downloadFile(item) {
    const r = item.raw;
    if (!r || !r.version) throw new Error("Ce fichier n'a encore aucune version complète.");
    saveBlob(await plainBlob(r.version, r.size, r.enc_index), item.name);
  }

  // Télécharge un dossier entier (sous-dossiers compris) dans une archive ZIP.
  async function downloadFolder(item) {
    const files = await collectFiles(item, "");
    if (files.length === 0) throw new Error("Ce dossier ne contient aucun fichier.");
    const entries = [];
    for (const f of files) {
      entries.push({ path: f.path, blob: await plainBlob(f.vid, f.size, f.enc_index) });
    }
    saveBlob(await ShareZip.build(entries), `${item.name}.zip`);
  }

  // ---- Démarrage ----

  async function start() {
    if (!C.available()) {
      show("gate-loading");
      $("gate-loading").querySelector("p").textContent =
        "Le cloud doit être ouvert en HTTPS (ou sur localhost) pour pouvoir chiffrer vos fichiers.";
      return;
    }
    ensureIconDefs();
    keyState = await api("/api/drive/keys");
    if (!keyState.configured) {
      show("gate-setup");
    } else {
      const master = await restoreFromDevice();
      if (master) {
        key = master;
        await enter().catch((err) => showError(err.message));
      } else {
        show("gate-unlock");
      }
    }
  }

  $("btn-lock").addEventListener("click", async () => {
    await forgetDevice();
    key = null;
    location.reload();
  });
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
  $("file-input").addEventListener("change", async (e) => {
    const files = [...e.target.files];
    e.target.value = "";
    await uploadFiles(files, folder, null);
  });
  $("version-input").addEventListener("change", async (e) => {
    const files = [...e.target.files];
    e.target.value = "";
    if (current) await uploadFiles(files, null, current.id);
  });
  $("share-go").addEventListener("click", () => onShareCreate());
  $("share-copy").addEventListener("click", () => copyLink());
  $("share-close").addEventListener("click", () => ($("share").hidden = true));
  $("preview-close").addEventListener("click", () => closePreview());
  $("share-again").addEventListener("click", () => openShare(shareTarget));
  $("view-grid").addEventListener("click", () => setView("grid"));
  $("view-list").addEventListener("click", () => setView("list"));
  bindDropZone();

  start().catch((err) => showError(err.message || "Impossible de charger le cloud."));
})();
