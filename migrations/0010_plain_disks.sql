-- Disques externes du Cloud partagé. NULL = disque interne ; sinon le nom du
-- disque (sous-dossier de SHARE_DISKS_DIR). Un disque est un dossier racine
-- (disk non NULL, parent_id NULL) ; son contenu hérite de la même valeur.
ALTER TABLE plain_folders ADD COLUMN disk TEXT;
ALTER TABLE plain_files ADD COLUMN disk TEXT;
CREATE UNIQUE INDEX plain_folders_disk ON plain_folders(owner_id, disk) WHERE disk IS NOT NULL AND parent_id IS NULL;
