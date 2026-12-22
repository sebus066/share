-- Cloud partagé : fichiers en clair, séparés du cloud chiffré. Le serveur lit
-- et écrit ces fichiers ; les droits sont tenus ici, pas par une clé.

CREATE TABLE plain_folders (
    id         TEXT PRIMARY KEY,
    owner_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,  -- propriétaire de l'arbre
    parent_id  TEXT REFERENCES plain_folders(id) ON DELETE CASCADE,   -- NULL = racine
    name       TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX plain_folders_owner ON plain_folders(owner_id, parent_id);

CREATE TABLE plain_files (
    id         TEXT PRIMARY KEY,
    owner_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    folder_id  TEXT REFERENCES plain_folders(id) ON DELETE CASCADE,  -- NULL = racine
    name       TEXT NOT NULL,
    size       INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX plain_files_folder ON plain_files(folder_id);

-- Un membre est soit un compte (user_id), soit une invitation en attente (invite_id),
-- liée à une adresse sans compte. Le droit est choisi au moment du partage.
CREATE TABLE plain_members (
    id         TEXT PRIMARY KEY,
    folder_id  TEXT NOT NULL REFERENCES plain_folders(id) ON DELETE CASCADE,
    user_id    TEXT REFERENCES users(id) ON DELETE CASCADE,
    invite_id  TEXT REFERENCES invitations(id) ON DELETE CASCADE,
    role       TEXT NOT NULL CHECK (role IN ('read', 'write')),
    created_at INTEGER NOT NULL,
    CHECK ((user_id IS NULL) <> (invite_id IS NULL))
);
CREATE INDEX plain_members_folder ON plain_members(folder_id);
CREATE UNIQUE INDEX plain_members_user ON plain_members(folder_id, user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX plain_members_invite ON plain_members(folder_id, invite_id) WHERE invite_id IS NOT NULL;
