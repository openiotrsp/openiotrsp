DROP INDEX IF EXISTS notifications_forward_idx;

ALTER TABLE notifications
	DROP COLUMN IF EXISTS next_forward_at,
	DROP COLUMN IF EXISTS forward_attempts,
	DROP COLUMN IF EXISTS forward_error,
	DROP COLUMN IF EXISTS forwarded_at,
	DROP COLUMN IF EXISTS forward_checked,
	DROP COLUMN IF EXISTS forward_required;
