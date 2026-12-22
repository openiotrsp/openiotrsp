ALTER TABLE associated_eim
	ADD COLUMN candidate_association_token bigint,
	ADD COLUMN candidate_operation_id bigint,
	ADD COLUMN candidate_attempt_day text NOT NULL DEFAULT '',
	ADD COLUMN candidate_attempts integer NOT NULL DEFAULT 0;

ALTER TABLE operation_results
	ADD COLUMN reason text NOT NULL DEFAULT '';
