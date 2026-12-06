-- Partage créé depuis le cloud : la copie n'est pas soumise aux limites de taille
-- (SHARE_MAX_SIZE_MB) ni au nombre maximal de fichiers. L'espace disque reste vérifié.
ALTER TABLE shares ADD COLUMN from_drive INTEGER NOT NULL DEFAULT 0;
