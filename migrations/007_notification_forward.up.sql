ALTER TABLE notifications
	ADD COLUMN forward_required boolean NOT NULL DEFAULT false,
	ADD COLUMN forward_checked boolean NOT NULL DEFAULT false,
	ADD COLUMN forwarded_at timestamptz,
	ADD COLUMN forward_error text NOT NULL DEFAULT '',
	ADD COLUMN forward_attempts integer NOT NULL DEFAULT 0,
	ADD COLUMN next_forward_at timestamptz;

-- Rows already stored are not forwarded. An operator asks for one sequence
-- explicitly. A startup sweep would replay deletes older than a later install.
UPDATE notifications
SET forward_checked = true,
	forward_required = false
WHERE forwarded_at IS NULL;

CREATE INDEX notifications_forward_idx
	ON notifications (tenant_id, created_at, eid, sequence_number)
	WHERE forwarded_at IS NULL AND (forward_required OR NOT forward_checked);
