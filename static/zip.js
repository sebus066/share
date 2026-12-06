// Archive ZIP minimale, sans compression (méthode « stored »), créée dans le
// navigateur pour télécharger un dossier du cloud. Les fichiers sont déjà
// déchiffrés ici ; l'archive n'est jamais envoyée au serveur.
// Limite : pas de ZIP64, donc archive de moins de 4 Go et moins de 65 535 fichiers.

(() => {
  const CRC_TABLE = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c >>> 0;
    }
    return t;
  })();

  function crc32(bytes) {
    let c = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }

  // Date et heure au format MS-DOS, demandées par ZIP.
  function dosDateTime(date) {
    const time = (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1);
    const day = ((date.getFullYear() - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
    return { time, day };
  }

  /**
   * entries : [{ path, blob }]. Renvoie un Blob au format ZIP.
   * `path` utilise « / » comme séparateur et reste en UTF-8.
   */
  async function build(entries) {
    const enc = new TextEncoder();
    const { time, day } = dosDateTime(new Date());
    const parts = [];
    const central = [];
    let offset = 0;

    for (const { path, blob } of entries) {
      const name = enc.encode(path);
      const data = new Uint8Array(await blob.arrayBuffer());
      const crc = crc32(data);

      const local = new DataView(new ArrayBuffer(30));
      local.setUint32(0, 0x04034b50, true); // signature d'en-tête locale
      local.setUint16(4, 20, true); // version nécessaire
      local.setUint16(6, 0x0800, true); // noms en UTF-8
      local.setUint16(8, 0, true); // méthode : stored
      local.setUint16(10, time, true);
      local.setUint16(12, day, true);
      local.setUint32(14, crc, true);
      local.setUint32(18, data.length, true);
      local.setUint32(22, data.length, true);
      local.setUint16(26, name.length, true);
      local.setUint16(28, 0, true);
      parts.push(local, name, data);

      const entry = new DataView(new ArrayBuffer(46));
      entry.setUint32(0, 0x02014b50, true); // signature de l'entrée centrale
      entry.setUint16(4, 20, true); // version qui a créé l'entrée
      entry.setUint16(6, 20, true); // version nécessaire
      entry.setUint16(8, 0x0800, true);
      entry.setUint16(10, 0, true);
      entry.setUint16(12, time, true);
      entry.setUint16(14, day, true);
      entry.setUint32(16, crc, true);
      entry.setUint32(20, data.length, true);
      entry.setUint32(24, data.length, true);
      entry.setUint16(28, name.length, true);
      entry.setUint32(42, offset, true); // position de l'en-tête locale
      central.push(entry, name);

      offset += 30 + name.length + data.length;
    }

    const centralStart = offset;
    let centralSize = 0;
    for (const p of central) {
      parts.push(p);
      centralSize += p.byteLength;
    }

    const end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true); // fin de répertoire central
    end.setUint16(8, entries.length, true);
    end.setUint16(10, entries.length, true);
    end.setUint32(12, centralSize, true);
    end.setUint32(16, centralStart, true);
    parts.push(end);

    return new Blob(parts, { type: "application/zip" });
  }

  window.ShareZip = { build, crc32 };
})();
