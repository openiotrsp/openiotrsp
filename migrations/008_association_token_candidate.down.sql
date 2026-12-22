ALTER TABLE operation_results
	DROP COLUMN IF EXISTS reason;

ALTER TABLE associated_eim
	DROP COLUMN IF EXISTS candidate_attempts,
	DROP COLUMN IF EXISTS candidate_attempt_day,
	DROP COLUMN IF EXISTS candidate_operation_id,
	DROP COLUMN IF EXISTS candidate_association_token;
