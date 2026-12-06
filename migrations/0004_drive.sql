-- Cloud personnel : fichiers persistants, dossiers et historique des versions.
-- Tout nom et tout contenu est chiffré dans le navigateur ; le serveur ne voit
-- que du texte chiffré (base64url).

-- Clé de chiffrement du cloud d'un utilisateur, enveloppée par sa phrase secrète
-- et par une phrase de récupération affichée une seule fois à la création.
CREATE TABLE drive_keys (
    user_id          TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    algo             TEXT NOT NULL,
    salt             TEXT NOT NULL,        -- PBKDF2, phrase secrète (base64url)
    check_value      TEXT NOT NULL,        -- vérifie la phrase secrète
    wrapped_key      TEXT NOT NULL,        -- clé maîtresse chiffrée par la phrase
    recovery_salt    TEXT NOT NULL,        -- PBKDF2, phrase de récupération
    recovery_wrapped TEXT NOT NULL,        -- clé maîtresse chiffrée par la récupération
    next_index       INTEGER NOT NULL DEFAULT 1,  -- compteur : chaque chiffrement reçoit un index unique
    created_at       INTEGER NOT NULL
);

CREATE TABLE drive_folders (
    id         TEXT PRIMARY KEY,
    owner_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    parent_id  TEXT REFERENCES drive_folders(id) ON DELETE CASCADE,  -- NULL = racine
    name       TEXT NOT NULL,              -- chiffré
    name_index INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX drive_folders_owner ON drive_folders(owner_id, parent_id);

CREATE TABLE drive_files (
    id         TEXT PRIMARY KEY,
    owner_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    folder_id  TEXT REFERENCES drive_folders(id) ON DELETE CASCADE,  -- NULL = racine
    name       TEXT NOT NULL,              -- chiffré
    name_index INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX drive_files_owner ON drive_files(owner_id, folder_id);

-- Une ligne par version d'un fichier. La version courante est la plus récente
-- terminée (complete = 1). Les versions anciennes restent jusqu'à suppression.
CREATE TABLE drive_versions (
    id         TEXT PRIMARY KEY,
    file_id    TEXT NOT NULL REFERENCES drive_files(id) ON DELETE CASCADE,
    size       INTEGER NOT NULL,           -- taille chiffrée sur le disque
    enc_index  INTEGER NOT NULL DEFAULT 0, -- index du chiffrement des morceaux
    uploaded   INTEGER NOT NULL DEFAULT 0,
    complete   INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX drive_versions_file ON drive_versions(file_id, created_at);

-- Quota par utilisateur, en octets ; NULL = pas de limite.
ALTER TABLE users ADD COLUMN quota_bytes INTEGER;
