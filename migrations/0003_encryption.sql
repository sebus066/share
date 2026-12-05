-- End-to-end encryption (done in the browser; the server only stores ciphertext).
-- enc_algo: NULL (not encrypted), 'aes-256-gcm', 'aes-128-gcm' or 'chacha20-poly1305'.
-- enc_key_mode: 'link' (key in the link's #fragment) or 'passphrase' (PBKDF2 with enc_salt).
-- enc_check: a known value encrypted with the key, to tell a wrong key or passphrase.
ALTER TABLE shares ADD COLUMN enc_algo TEXT;
ALTER TABLE shares ADD COLUMN enc_key_mode TEXT;
ALTER TABLE shares ADD COLUMN enc_salt TEXT;
ALTER TABLE shares ADD COLUMN enc_check TEXT;
-- Position of the file in the share, part of every nonce of that file.
ALTER TABLE files ADD COLUMN enc_index INTEGER;
