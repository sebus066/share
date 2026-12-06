-- Invitation par e-mail : un lien à usage unique, lié à une adresse, valable
-- 14 jours. Seul son condensé SHA-256 est stocké. Quand la personne crée son
-- compte, user_id est renseigné pour toutes les invitations de cette adresse.
CREATE TABLE invitations (
    id          TEXT PRIMARY KEY,
    token_hash  TEXT NOT NULL UNIQUE,
    email       TEXT NOT NULL,
    created_by  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    user_id     TEXT REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX invitations_email ON invitations(email);
CREATE INDEX invitations_creator ON invitations(created_by, created_at);

-- Partage destiné à une adresse qui n'a pas encore de compte. La clé du partage
-- est gardée chiffrée pour l'expéditeur seul (ECDH avec sa propre clé) : le
-- serveur ne la voit pas. Quand le destinataire a un cloud, l'expéditeur
-- l'enveloppe pour lui et la ligne disparaît (voir api_recipients_set).
CREATE TABLE pending_shares (
    share_id     TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    invite_id    TEXT NOT NULL REFERENCES invitations(id) ON DELETE CASCADE,
    sender_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    self_wrapped TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    PRIMARY KEY (share_id, invite_id)
);
CREATE INDEX pending_shares_sender ON pending_shares(sender_id);
