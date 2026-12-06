-- Partage à une personne précise.
-- Chaque compte qui a configuré son cloud a une paire de clés ECDH P-256 : la
-- clé publique est visible, la clé privée n'existe en clair que dans le
-- navigateur (enveloppée par la clé du cloud).
ALTER TABLE drive_keys ADD COLUMN pub_key TEXT;
ALTER TABLE drive_keys ADD COLUMN priv_wrapped TEXT;

-- Un partage réservé n'a pas de lien public : seuls les destinataires (et le
-- propriétaire) y accèdent, une fois connectés.
ALTER TABLE shares ADD COLUMN restricted INTEGER NOT NULL DEFAULT 0;

-- La clé du partage, chiffrée pour chaque destinataire (ECDH entre l'expéditeur
-- et le destinataire).
CREATE TABLE share_recipients (
    share_id    TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sender_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    wrapped_key TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (share_id, user_id)
);
CREATE INDEX share_recipients_user ON share_recipients(user_id);
