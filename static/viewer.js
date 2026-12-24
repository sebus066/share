// Cloud partagé : icônes des types de fichiers et aperçu dans la page.
const PlainViewer = (() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  let previewUrl = null;
  const IMAGE_NAME = /\.(jpe?g|png|gif|webp|avif|heic|heif)$/i;
  // Lu en mémoire par le navigateur : au-delà, on propose le téléchargement.
  const MAX_BYTES = 500 * 1024 * 1024;
  const PDF_NAME = /\.pdf$/i;
  const DOCX_NAME = /\.docx$/i;
  const SHEET_NAME = /\.(xlsx|xls|ods)$/i;
  const TEXT_NAME = /\.(txt|md|log|csv|json|xml|ya?ml|toml|ini|conf|js|ts|css|html?|py|rs|sh|rb|go|java|c|h|cpp|sql)$/i;
  const AUDIO_NAME = /\.(mp3|m4a|wav|ogg|oga|flac|aac)$/i;
  const VIDEO_NAME = /\.(mp4|m4v|webm|mov|ogv)$/i;
  const TEXT_MAX_BYTES = 5 * 1024 * 1024;


  /** Type d'aperçu possible pour { name, size }, ou null. */
  function kindOf(file) {
    if (file.size > MAX_BYTES) return null;
    if (IMAGE_NAME.test(file.name)) return "image";
    if (PDF_NAME.test(file.name)) return "pdf";
    if (DOCX_NAME.test(file.name)) return "docx";
    if (SHEET_NAME.test(file.name)) return "sheet";
    if (AUDIO_NAME.test(file.name)) return "audio";
    if (VIDEO_NAME.test(file.name)) return "video";
    if (TEXT_NAME.test(file.name) && file.size <= TEXT_MAX_BYTES) return "text";
    return null;
  }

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

  async function open(file, blob) {
    const kind = kindOf(file);
    close();
    $("preview-name").textContent = file.name;
    if (kind === "text") {
      $("preview-text").textContent = await blob.text();
      $("preview-text").hidden = false;
    } else if (kind === "docx" || kind === "sheet") {
      const body = kind === "docx" ? await docxHtml(blob) : await sheetHtml(blob);
      // Style autorisé par son empreinte dans la CSP (main.rs) : la recalculer si on le modifie.
      const page = `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><style>
        body{font:15px/1.6 system-ui,sans-serif;color:#1d1b16;margin:24px;max-width:860px}
        table{border-collapse:collapse;margin:0 0 24px}td,th{border:1px solid #d9d3c4;padding:4px 8px;font-size:14px}
        img{max-width:100%}h2{font-size:17px;margin:24px 0 8px}</style></head><body>${body}</body></html>`;
      previewUrl = URL.createObjectURL(new Blob([page], { type: "text/html" }));
      // Sans script et sans accès à l'origine : le contenu du document ne peut rien exécuter.
      $("preview-frame").setAttribute("sandbox", "");
      $("preview-frame").title = file.name;
      $("preview-frame").src = previewUrl;
      $("preview-frame").hidden = false;
    } else {
      previewUrl = URL.createObjectURL(kind === "pdf" ? new Blob([blob], { type: "application/pdf" }) : blob);
      const el = $({ image: "preview-img", pdf: "preview-frame", audio: "preview-audio", video: "preview-video" }[kind]);
      if (kind === "pdf") {
        el.removeAttribute("sandbox");
        el.title = file.name;
      } else {
        // Exemple : une photo HEIC de l'iPhone, que seul Safari sait afficher.
        el.onerror = () => {
          el.hidden = true;
          $("preview-text").textContent = "Ce navigateur ne sait pas afficher ce format. Téléchargez le fichier pour l'ouvrir.";
          $("preview-text").hidden = false;
        };
      }
      el.src = previewUrl;
      el.hidden = false;
    }
    $("preview").hidden = false;
    $("preview-close").focus();
  }

  function close() {
    $("preview").hidden = true;
    for (const id of ["preview-img", "preview-frame", "preview-audio", "preview-video"]) {
      $(id).onerror = null;
      $(id).removeAttribute("src");
      $(id).hidden = true;
    }
    $("preview-text").textContent = "";
    $("preview-text").hidden = true;
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    previewUrl = null;
  }

  ensureIconDefs();
  return { kindOf, open, close, icon: makeIcon, isImage: (name) => IMAGE_NAME.test(name) };
})();
