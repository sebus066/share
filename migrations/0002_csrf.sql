-- Each session gets an anti-CSRF token. Existing sessions have none, so they
-- are dropped: everyone signs in again once.
DELETE FROM sessions;
ALTER TABLE sessions ADD COLUMN csrf_token TEXT NOT NULL DEFAULT '';
