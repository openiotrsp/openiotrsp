// Package postgres provides a pgx-backed storage.Store implementation.
package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openiotrsp/openiotrsp/storage"
)

// Store is a Postgres-backed storage.Store.
type Store struct {
	pool *pgxpool.Pool
}

// Open creates a Store backed by a new pgx pool.
func Open(ctx context.Context, databaseURL string) (*Store, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("postgres storage: open pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres storage: ping: %w", err)
	}
	return New(pool), nil
}

// New wraps an existing pgx pool.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Close closes the underlying pgx pool.
func (s *Store) Close() {
	s.pool.Close()
}

// RegisterDevice registers or refreshes a device by EID.
func (s *Store) RegisterDevice(ctx context.Context, tenantID storage.TenantID, device storage.Device) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO devices (tenant_id, eid)
		VALUES ($1, $2)
		ON CONFLICT (tenant_id, eid)
		DO UPDATE SET updated_at = now()
	`, tenantString(tenantID), device.EID)
	return err
}

// GetProfileState reads one profile state.
func (s *Store) GetProfileState(ctx context.Context, tenantID storage.TenantID, eid string, iccid string) (storage.ProfileState, error) {
	var state storage.ProfileState
	err := s.pool.QueryRow(ctx, `
		SELECT eid, iccid, is_enabled, is_fallback, smdp_address, profile_class
		FROM profile_state
		WHERE tenant_id = $1 AND eid = $2 AND iccid = $3
	`, tenantString(tenantID), eid, iccid).Scan(&state.EID, &state.ICCID, &state.IsEnabled, &state.IsFallback, &state.SMDPAddress, &state.ProfileClass)
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.ProfileState{}, storage.ErrNotFound
	}
	return cloneProfileState(state), err
}

// ListProfileStates reads all known profile states for one eUICC.
func (s *Store) ListProfileStates(ctx context.Context, tenantID storage.TenantID, eid string) ([]storage.ProfileState, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT eid, iccid, is_enabled, is_fallback, smdp_address, profile_class
		FROM profile_state
		WHERE tenant_id = $1 AND eid = $2
		ORDER BY iccid
	`, tenantString(tenantID), eid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	states := make([]storage.ProfileState, 0)
	for rows.Next() {
		var state storage.ProfileState
		if err := rows.Scan(&state.EID, &state.ICCID, &state.IsEnabled, &state.IsFallback, &state.SMDPAddress, &state.ProfileClass); err != nil {
			return nil, err
		}
		states = append(states, cloneProfileState(state))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(states) == 0 {
		var exists bool
		err = s.pool.QueryRow(ctx, `
			SELECT true
			FROM devices
			WHERE tenant_id = $1 AND eid = $2
		`, tenantString(tenantID), eid).Scan(&exists)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		if err != nil {
			return nil, err
		}
	}
	return states, nil
}

// SetProfileState stores one profile state.
func (s *Store) SetProfileState(ctx context.Context, tenantID storage.TenantID, state storage.ProfileState) error {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO profile_state (tenant_id, eid, iccid, is_enabled, is_fallback, smdp_address, profile_class)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (tenant_id, eid, iccid)
		DO UPDATE SET is_enabled = EXCLUDED.is_enabled,
			is_fallback = EXCLUDED.is_fallback,
			smdp_address = EXCLUDED.smdp_address,
			profile_class = EXCLUDED.profile_class,
			updated_at = now()
	`, tenantString(tenantID), state.EID, state.ICCID, state.IsEnabled, state.IsFallback, state.SMDPAddress, state.ProfileClass)
	if err != nil {
		if isForeignKeyViolation(err) {
			return storage.ErrNotFound
		}
		return err
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// DeleteProfileState removes one profile state.
func (s *Store) DeleteProfileState(ctx context.Context, tenantID storage.TenantID, eid string, iccid string) error {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM profile_state
		WHERE tenant_id = $1 AND eid = $2 AND iccid = $3
	`, tenantString(tenantID), eid, iccid)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// GetEUICCState reads the current IPA-reported eUICC state.
func (s *Store) GetEUICCState(ctx context.Context, tenantID storage.TenantID, eid string) (storage.EUICCState, error) {
	var state storage.EUICCState
	var identifiers []byte
	err := s.pool.QueryRow(ctx, `
		SELECT eid, eid_value, default_smdp_address, root_smds_address,
			euicc_info1, euicc_info2, ipa_capabilities, device_info,
			eum_certificate, euicc_certificate, certificate_identifiers,
			raw_payload, rules_authorisation_table, updated_at
		FROM euicc_state
		WHERE tenant_id = $1 AND eid = $2
	`, tenantString(tenantID), eid).Scan(
		&state.EID,
		&state.EIDValue,
		&state.DefaultSMDPAddress,
		&state.RootSMDSAddress,
		&state.EUICCInfo1,
		&state.EUICCInfo2,
		&state.IPACapabilities,
		&state.DeviceInfo,
		&state.EUMCertificate,
		&state.EUICCCertificate,
		&identifiers,
		&state.RawPayload,
		&state.RulesAuthorisationTable,
		&state.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.EUICCState{}, storage.ErrNotFound
	}
	if err != nil {
		return storage.EUICCState{}, err
	}
	if len(identifiers) > 0 {
		if err := json.Unmarshal(identifiers, &state.CertificateIdentifiers); err != nil {
			return storage.EUICCState{}, err
		}
	}
	return cloneEUICCState(state), nil
}

// SetEUICCState stores the current IPA-reported eUICC state.
func (s *Store) SetEUICCState(ctx context.Context, tenantID storage.TenantID, state storage.EUICCState) error {
	identifiers, err := json.Marshal(state.CertificateIdentifiers)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO euicc_state (
			tenant_id, eid, eid_value, default_smdp_address, root_smds_address,
			euicc_info1, euicc_info2, ipa_capabilities, device_info,
			eum_certificate, euicc_certificate, certificate_identifiers, raw_payload,
			rules_authorisation_table
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (tenant_id, eid)
		DO UPDATE SET eid_value = EXCLUDED.eid_value,
			default_smdp_address = EXCLUDED.default_smdp_address,
			root_smds_address = EXCLUDED.root_smds_address,
			euicc_info1 = EXCLUDED.euicc_info1,
			euicc_info2 = EXCLUDED.euicc_info2,
			ipa_capabilities = EXCLUDED.ipa_capabilities,
			device_info = EXCLUDED.device_info,
			eum_certificate = EXCLUDED.eum_certificate,
			euicc_certificate = EXCLUDED.euicc_certificate,
			certificate_identifiers = EXCLUDED.certificate_identifiers,
			raw_payload = EXCLUDED.raw_payload,
			rules_authorisation_table = COALESCE(EXCLUDED.rules_authorisation_table, euicc_state.rules_authorisation_table),
			updated_at = now()
	`, tenantString(tenantID), state.EID, state.EIDValue, state.DefaultSMDPAddress, state.RootSMDSAddress,
		state.EUICCInfo1, state.EUICCInfo2, state.IPACapabilities, state.DeviceInfo,
		state.EUMCertificate, state.EUICCCertificate, identifiers, state.RawPayload, state.RulesAuthorisationTable)
	if err != nil {
		if isForeignKeyViolation(err) {
			return storage.ErrNotFound
		}
		return err
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// NextEUICCPackageCounter returns the next eUICC package counter and persists
// the increment atomically for this tenant and EID.
func (s *Store) NextEUICCPackageCounter(ctx context.Context, tenantID storage.TenantID, eid string) (int64, error) {
	var counter int64
	err := s.pool.QueryRow(ctx, `
		UPDATE devices
		SET next_euicc_package_counter = next_euicc_package_counter + 1, updated_at = now()
		WHERE tenant_id = $1 AND eid = $2
		RETURNING next_euicc_package_counter - 1
	`, tenantString(tenantID), eid).Scan(&counter)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, storage.ErrNotFound
	}
	return counter, err
}

// EnqueueOperation appends pending work for a device.
func (s *Store) EnqueueOperation(ctx context.Context, tenantID storage.TenantID, request storage.OperationRequest) (storage.Operation, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return storage.Operation{}, err
	}
	defer rollback(ctx, tx)

	tenant := tenantString(tenantID)
	var sequenceNumber int64
	err = tx.QueryRow(ctx, `
		UPDATE devices
		SET next_sequence_number = next_sequence_number + 1, updated_at = now()
		WHERE tenant_id = $1 AND eid = $2
		RETURNING next_sequence_number - 1
	`, tenant, request.EID).Scan(&sequenceNumber)
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.Operation{}, storage.ErrNotFound
	}
	if err != nil {
		return storage.Operation{}, err
	}

	var operation storage.Operation
	err = tx.QueryRow(ctx, `
		INSERT INTO operations (tenant_id, eid, sequence_number, kind, payload, status)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, eid, sequence_number, kind, payload, status, created_at, updated_at
	`, tenant, request.EID, sequenceNumber, string(request.Kind), request.Payload, string(storage.OperationPending)).Scan(
		&operation.ID,
		&operation.EID,
		&operation.SequenceNumber,
		&operation.Kind,
		&operation.Payload,
		&operation.Status,
		&operation.CreatedAt,
		&operation.UpdatedAt,
	)
	if err != nil {
		return storage.Operation{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return storage.Operation{}, err
	}
	return cloneOperation(operation), nil
}

// EnqueueSignedPackage locks the device row, allocates the next package counter,
// calls sign, and queues the payload before releasing the lock. A sign error
// rolls the transaction back, so the counter is not consumed.
func (s *Store) EnqueueSignedPackage(ctx context.Context, tenantID storage.TenantID, eid string, sign func(counter int64) ([]byte, error)) (storage.Operation, error) {
	if sign == nil {
		return storage.Operation{}, errors.New("storage: nil sign function")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return storage.Operation{}, err
	}
	defer rollback(ctx, tx)

	tenant := tenantString(tenantID)
	var counter int64
	var sequenceNumber int64
	err = tx.QueryRow(ctx, `
		SELECT next_euicc_package_counter, next_sequence_number
		FROM devices
		WHERE tenant_id = $1 AND eid = $2
		FOR UPDATE
	`, tenant, eid).Scan(&counter, &sequenceNumber)
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.Operation{}, storage.ErrNotFound
	}
	if err != nil {
		return storage.Operation{}, err
	}

	payload, err := sign(counter)
	if err != nil {
		return storage.Operation{}, err
	}

	tag, err := tx.Exec(ctx, `
		UPDATE devices
		SET next_euicc_package_counter = next_euicc_package_counter + 1,
			next_sequence_number = next_sequence_number + 1,
			updated_at = now()
		WHERE tenant_id = $1 AND eid = $2
	`, tenant, eid)
	if err != nil {
		return storage.Operation{}, err
	}
	if tag.RowsAffected() == 0 {
		return storage.Operation{}, storage.ErrNotFound
	}

	var operation storage.Operation
	err = tx.QueryRow(ctx, `
		INSERT INTO operations (tenant_id, eid, sequence_number, kind, payload, status)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, eid, sequence_number, kind, payload, status, created_at, updated_at
	`, tenant, eid, sequenceNumber, string(storage.OperationEuiccPackage), payload, string(storage.OperationPending)).Scan(
		&operation.ID,
		&operation.EID,
		&operation.SequenceNumber,
		&operation.Kind,
		&operation.Payload,
		&operation.Status,
		&operation.CreatedAt,
		&operation.UpdatedAt,
	)
	if err != nil {
		return storage.Operation{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return storage.Operation{}, err
	}
	return cloneOperation(operation), nil
}

// GetOperation reads one queued operation by id.
func (s *Store) GetOperation(ctx context.Context, tenantID storage.TenantID, operationID int64) (storage.Operation, error) {
	var operation storage.Operation
	err := s.pool.QueryRow(ctx, `
		SELECT id, eid, sequence_number, kind, payload, status, created_at, updated_at
		FROM operations
		WHERE tenant_id = $1 AND id = $2
	`, tenantString(tenantID), operationID).Scan(
		&operation.ID,
		&operation.EID,
		&operation.SequenceNumber,
		&operation.Kind,
		&operation.Payload,
		&operation.Status,
		&operation.CreatedAt,
		&operation.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.Operation{}, storage.ErrNotFound
	}
	return cloneOperation(operation), err
}

// GetOperationBySequence reads one queued operation by tenant, EID, and sequence.
func (s *Store) GetOperationBySequence(ctx context.Context, tenantID storage.TenantID, eid string, sequenceNumber int64) (storage.Operation, error) {
	var operation storage.Operation
	err := s.pool.QueryRow(ctx, `
		SELECT id, eid, sequence_number, kind, payload, status, created_at, updated_at
		FROM operations
		WHERE tenant_id = $1 AND eid = $2 AND sequence_number = $3
	`, tenantString(tenantID), eid, sequenceNumber).Scan(
		&operation.ID,
		&operation.EID,
		&operation.SequenceNumber,
		&operation.Kind,
		&operation.Payload,
		&operation.Status,
		&operation.CreatedAt,
		&operation.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.Operation{}, storage.ErrNotFound
	}
	return cloneOperation(operation), err
}

// FetchPendingOperations returns pending operations in sequence order. Operations
// remain pending until their result is recorded so a dropped IPA exchange can
// safely fetch the same package again.
func (s *Store) FetchPendingOperations(ctx context.Context, tenantID storage.TenantID, eid string, limit int) ([]storage.Operation, error) {
	if limit <= 0 {
		return nil, nil
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, eid, sequence_number, kind, payload, status, created_at, updated_at
		FROM operations
		WHERE tenant_id = $1 AND eid = $2 AND status = $3
		ORDER BY sequence_number
		LIMIT $4
	`, tenantString(tenantID), eid, string(storage.OperationPending), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	operations := make([]storage.Operation, 0)
	for rows.Next() {
		var operation storage.Operation
		if err := rows.Scan(
			&operation.ID,
			&operation.EID,
			&operation.SequenceNumber,
			&operation.Kind,
			&operation.Payload,
			&operation.Status,
			&operation.CreatedAt,
			&operation.UpdatedAt,
		); err != nil {
			return nil, err
		}
		operations = append(operations, cloneOperation(operation))
	}
	return operations, rows.Err()
}

// ListOperations returns operations for one tenant and EID across statuses.
func (s *Store) ListOperations(ctx context.Context, tenantID storage.TenantID, eid string, limit int) ([]storage.Operation, error) {
	if limit <= 0 {
		return nil, nil
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, eid, sequence_number, kind, payload, status, created_at, updated_at
		FROM operations
		WHERE tenant_id = $1 AND eid = $2
		ORDER BY sequence_number
		LIMIT $3
	`, tenantString(tenantID), eid, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	operations := make([]storage.Operation, 0)
	for rows.Next() {
		var operation storage.Operation
		if err := rows.Scan(
			&operation.ID,
			&operation.EID,
			&operation.SequenceNumber,
			&operation.Kind,
			&operation.Payload,
			&operation.Status,
			&operation.CreatedAt,
			&operation.UpdatedAt,
		); err != nil {
			return nil, err
		}
		operations = append(operations, cloneOperation(operation))
	}
	return operations, rows.Err()
}

// ListPendingOperations returns pending operations for a tenant across EIDs.
func (s *Store) ListPendingOperations(ctx context.Context, tenantID storage.TenantID, limit int) ([]storage.Operation, error) {
	if limit <= 0 {
		return nil, nil
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, eid, sequence_number, kind, payload, status, created_at, updated_at
		FROM operations
		WHERE tenant_id = $1 AND status = $2
		ORDER BY sequence_number
		LIMIT $3
	`, tenantString(tenantID), string(storage.OperationPending), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	operations := make([]storage.Operation, 0)
	for rows.Next() {
		var operation storage.Operation
		if err := rows.Scan(
			&operation.ID,
			&operation.EID,
			&operation.SequenceNumber,
			&operation.Kind,
			&operation.Payload,
			&operation.Status,
			&operation.CreatedAt,
			&operation.UpdatedAt,
		); err != nil {
			return nil, err
		}
		operations = append(operations, cloneOperation(operation))
	}
	return operations, rows.Err()
}

// RecordEUICCPackageResult stores a result and marks the matching operation done
// or failed. An operation that is already done stays done.
func (s *Store) RecordEUICCPackageResult(ctx context.Context, tenantID storage.TenantID, result storage.EUICCPackageResult) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(ctx, tx)

	tenant := tenantString(tenantID)
	status := normalizeResultStatus(result.Status)
	var currentStatus string
	if result.OperationID != 0 {
		err = tx.QueryRow(ctx, `
			SELECT eid, sequence_number, status
			FROM operations
			WHERE tenant_id = $1 AND id = $2
			FOR UPDATE
		`, tenant, result.OperationID).Scan(&result.EID, &result.SequenceNumber, &currentStatus)
		if errors.Is(err, pgx.ErrNoRows) {
			return storage.ErrNotFound
		}
		if err != nil {
			return err
		}
	} else {
		err = tx.QueryRow(ctx, `
			SELECT status
			FROM operations
			WHERE tenant_id = $1 AND eid = $2 AND sequence_number = $3
			FOR UPDATE
		`, tenant, result.EID, result.SequenceNumber).Scan(&currentStatus)
		if errors.Is(err, pgx.ErrNoRows) {
			currentStatus = ""
			err = nil
		}
		if err != nil {
			return err
		}
	}
	if currentStatus == string(storage.OperationDone) && status != storage.OperationDone {
		return nil
	}

	tag, err := tx.Exec(ctx, `
		INSERT INTO operation_results (tenant_id, eid, operation_id, sequence_number, status, payload, reason)
		VALUES ($1, $2, NULLIF($3, 0), $4, $5, $6, $7)
		ON CONFLICT (tenant_id, eid, sequence_number)
		DO UPDATE SET operation_id = EXCLUDED.operation_id, status = EXCLUDED.status,
			payload = EXCLUDED.payload, reason = EXCLUDED.reason, created_at = now()
	`, tenant, result.EID, result.OperationID, result.SequenceNumber, string(status), result.Payload, result.Reason)
	if err != nil {
		if isForeignKeyViolation(err) {
			return storage.ErrNotFound
		}
		return err
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}

	if result.OperationID != 0 {
		_, err = tx.Exec(ctx, `
			UPDATE operations
			SET status = $3, updated_at = now()
			WHERE tenant_id = $1 AND id = $2
		`, tenant, result.OperationID, string(status))
	} else {
		_, err = tx.Exec(ctx, `
			UPDATE operations
			SET status = $4, updated_at = now()
			WHERE tenant_id = $1 AND eid = $2 AND sequence_number = $3
		`, tenant, result.EID, result.SequenceNumber, string(status))
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// GetOperationResult reads the completion result for an operation by operation id.
func (s *Store) GetOperationResult(ctx context.Context, tenantID storage.TenantID, operationID int64) (storage.OperationResult, error) {
	var result storage.OperationResult
	err := s.pool.QueryRow(ctx, `
		SELECT o.id, r.eid, r.sequence_number, r.status, r.payload, r.reason, r.created_at
		FROM operations o
		JOIN operation_results r
			ON r.tenant_id = o.tenant_id
			AND r.eid = o.eid
			AND r.sequence_number = o.sequence_number
		WHERE o.tenant_id = $1 AND o.id = $2
	`, tenantString(tenantID), operationID).Scan(
		&result.OperationID,
		&result.EID,
		&result.SequenceNumber,
		&result.Status,
		&result.Payload,
		&result.Reason,
		&result.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.OperationResult{}, storage.ErrNotFound
	}
	result.Payload = cloneBytes(result.Payload)
	return result, err
}

// StoreEIMConfig stores an encoded eIM configuration.
func (s *Store) StoreEIMConfig(ctx context.Context, tenantID storage.TenantID, config storage.EIMConfig) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO eim_config (tenant_id, eim_id, config_payload)
		VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id, eim_id)
		DO UPDATE SET config_payload = EXCLUDED.config_payload, updated_at = now()
	`, tenantString(tenantID), config.EIMID, config.Data)
	return err
}

// ReadEIMConfig reads an encoded eIM configuration.
func (s *Store) ReadEIMConfig(ctx context.Context, tenantID storage.TenantID, eimID string) (storage.EIMConfig, error) {
	var config storage.EIMConfig
	err := s.pool.QueryRow(ctx, `
		SELECT eim_id, config_payload
		FROM eim_config
		WHERE tenant_id = $1 AND eim_id = $2
	`, tenantString(tenantID), eimID).Scan(&config.EIMID, &config.Data)
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.EIMConfig{}, storage.ErrNotFound
	}
	return cloneEIMConfig(config), err
}

// SetAssociatedEIM stores one Associated eIM state for one eUICC.
func (s *Store) SetAssociatedEIM(ctx context.Context, tenantID storage.TenantID, associated storage.AssociatedEIM) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO associated_eim (
			tenant_id, eid, eim_id, eim_id_type, config_payload,
			candidate_association_token, candidate_operation_id,
			candidate_attempt_day, candidate_attempts
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (tenant_id, eid, eim_id)
		DO UPDATE SET eim_id_type = EXCLUDED.eim_id_type,
			config_payload = EXCLUDED.config_payload,
			candidate_association_token = EXCLUDED.candidate_association_token,
			candidate_operation_id = EXCLUDED.candidate_operation_id,
			candidate_attempt_day = EXCLUDED.candidate_attempt_day,
			candidate_attempts = EXCLUDED.candidate_attempts,
			updated_at = now()
	`, tenantString(tenantID), associated.EID, associated.EIMID, associated.EIMIDType, associated.ConfigPayload,
		associated.CandidateAssociationToken, nullIfZero(associated.CandidateOperationID),
		associated.CandidateAttemptDay, associated.CandidateAttempts)
	if isForeignKeyViolation(err) {
		return storage.ErrNotFound
	}
	return err
}

// DeleteAssociatedEIM removes one Associated eIM state for one eUICC.
func (s *Store) DeleteAssociatedEIM(ctx context.Context, tenantID storage.TenantID, eid string, eimID string) error {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM associated_eim
		WHERE tenant_id = $1 AND eid = $2 AND eim_id = $3
	`, tenantString(tenantID), eid, eimID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

// GetAssociatedEIM reads one Associated eIM state for one eUICC.
func (s *Store) GetAssociatedEIM(ctx context.Context, tenantID storage.TenantID, eid string, eimID string) (storage.AssociatedEIM, error) {
	var associated storage.AssociatedEIM
	err := s.pool.QueryRow(ctx, `
		SELECT eid, eim_id, eim_id_type, config_payload,
			candidate_association_token, COALESCE(candidate_operation_id, 0),
			candidate_attempt_day, candidate_attempts
		FROM associated_eim
		WHERE tenant_id = $1 AND eid = $2 AND eim_id = $3
	`, tenantString(tenantID), eid, eimID).Scan(
		&associated.EID,
		&associated.EIMID,
		&associated.EIMIDType,
		&associated.ConfigPayload,
		&associated.CandidateAssociationToken,
		&associated.CandidateOperationID,
		&associated.CandidateAttemptDay,
		&associated.CandidateAttempts,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.AssociatedEIM{}, storage.ErrNotFound
	}
	return cloneAssociatedEIM(associated), err
}

// ListAssociatedEIMs reads all Associated eIM states for one eUICC.
func (s *Store) ListAssociatedEIMs(ctx context.Context, tenantID storage.TenantID, eid string) ([]storage.AssociatedEIM, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT eid, eim_id, eim_id_type, config_payload,
			candidate_association_token, COALESCE(candidate_operation_id, 0),
			candidate_attempt_day, candidate_attempts
		FROM associated_eim
		WHERE tenant_id = $1 AND eid = $2
		ORDER BY eim_id
	`, tenantString(tenantID), eid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]storage.AssociatedEIM, 0)
	for rows.Next() {
		var associated storage.AssociatedEIM
		if err := rows.Scan(
			&associated.EID,
			&associated.EIMID,
			&associated.EIMIDType,
			&associated.ConfigPayload,
			&associated.CandidateAssociationToken,
			&associated.CandidateOperationID,
			&associated.CandidateAttemptDay,
			&associated.CandidateAttempts,
		); err != nil {
			return nil, err
		}
		items = append(items, cloneAssociatedEIM(associated))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		var exists bool
		err = s.pool.QueryRow(ctx, `
			SELECT true
			FROM devices
			WHERE tenant_id = $1 AND eid = $2
		`, tenantString(tenantID), eid).Scan(&exists)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		if err != nil {
			return nil, err
		}
	}
	return items, nil
}

// StoreNotification stores an encoded device notification. A repeat of the same
// EID and sequence number updates the payload and keeps a recorded acceptance.
// It does not mark an existing row for delivery when that row was stored as
// not forwarded.
func (s *Store) StoreNotification(ctx context.Context, tenantID storage.TenantID, notification storage.Notification) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO notifications (
			tenant_id, eid, sequence_number, kind, payload,
			forward_required, forward_checked, forwarded_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, eid, sequence_number)
		DO UPDATE SET
			kind = EXCLUDED.kind,
			payload = EXCLUDED.payload,
			forward_checked = notifications.forward_checked OR EXCLUDED.forward_checked,
			forward_required = CASE
				WHEN notifications.forwarded_at IS NOT NULL THEN notifications.forward_required
				WHEN EXCLUDED.forwarded_at IS NOT NULL THEN EXCLUDED.forward_required
				ELSE notifications.forward_required
			END,
			forwarded_at = COALESCE(notifications.forwarded_at, EXCLUDED.forwarded_at),
			forward_error = CASE
				WHEN notifications.forwarded_at IS NOT NULL THEN notifications.forward_error
				WHEN EXCLUDED.forwarded_at IS NOT NULL THEN ''
				ELSE notifications.forward_error
			END,
			next_forward_at = CASE
				WHEN notifications.forwarded_at IS NOT NULL THEN notifications.next_forward_at
				WHEN EXCLUDED.forwarded_at IS NOT NULL THEN NULL
				ELSE notifications.next_forward_at
			END
	`, tenantString(tenantID), notification.EID, notification.SequenceNumber, notification.Kind, notification.Payload, notification.ForwardRequired, notification.ForwardChecked, notification.ForwardedAt)
	if isForeignKeyViolation(err) {
		return storage.ErrNotFound
	}
	return err
}

// ListNotifications reads stored notifications for one eUICC in sequence order.
func (s *Store) ListNotifications(ctx context.Context, tenantID storage.TenantID, eid string) ([]storage.Notification, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT eid, sequence_number, kind, payload, created_at,
			forward_required, forward_checked, forwarded_at, forward_error,
			forward_attempts, next_forward_at
		FROM notifications
		WHERE tenant_id = $1 AND eid = $2
		ORDER BY sequence_number
	`, tenantString(tenantID), eid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]storage.Notification, 0)
	for rows.Next() {
		notification, err := scanNotification(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, notification)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		var exists bool
		err = s.pool.QueryRow(ctx, `
			SELECT true
			FROM devices
			WHERE tenant_id = $1 AND eid = $2
		`, tenantString(tenantID), eid).Scan(&exists)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		if err != nil {
			return nil, err
		}
	}
	return items, nil
}

// ListForwardNotifications returns notifications that still need classification
// or an external delivery attempt.
func (s *Store) ListForwardNotifications(ctx context.Context, tenantID storage.TenantID, limit, offset int) ([]storage.Notification, error) {
	if limit <= 0 {
		limit = 64
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.pool.Query(ctx, `
		SELECT eid, sequence_number, kind, payload, created_at,
			forward_required, forward_checked, forwarded_at, forward_error,
			forward_attempts, next_forward_at
		FROM notifications
		WHERE tenant_id = $1
			AND forwarded_at IS NULL
			AND (forward_required OR NOT forward_checked)
		ORDER BY created_at, eid, sequence_number
		LIMIT $2 OFFSET $3
	`, tenantString(tenantID), limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]storage.Notification, 0)
	for rows.Next() {
		notification, err := scanNotification(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, notification)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// FinishNotificationForward records classification or one delivery attempt.
func (s *Store) FinishNotificationForward(ctx context.Context, tenantID storage.TenantID, update storage.NotificationForwardUpdate) error {
	var next *time.Time
	if !update.NextAttempt.IsZero() {
		value := update.NextAttempt.UTC()
		next = &value
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE notifications SET
			forward_checked = true,
			forward_required = $4,
			forwarded_at = CASE WHEN $5 THEN now() ELSE forwarded_at END,
			forward_error = CASE WHEN $5 THEN '' ELSE $6 END,
			forward_attempts = CASE
				WHEN $6 <> '' AND NOT $5 THEN forward_attempts + 1
				ELSE forward_attempts
			END,
			next_forward_at = CASE WHEN $5 THEN NULL::timestamptz ELSE $7::timestamptz END
		WHERE tenant_id = $1 AND eid = $2 AND sequence_number = $3
			AND forwarded_at IS NULL
	`, tenantString(tenantID), update.EID, update.SequenceNumber, update.Required, update.Accepted, update.Error, next)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return storage.ErrNotFound
	}
	return nil
}

func scanNotification(scanner interface{ Scan(dest ...any) error }) (storage.Notification, error) {
	var notification storage.Notification
	if err := scanner.Scan(
		&notification.EID,
		&notification.SequenceNumber,
		&notification.Kind,
		&notification.Payload,
		&notification.CreatedAt,
		&notification.ForwardRequired,
		&notification.ForwardChecked,
		&notification.ForwardedAt,
		&notification.ForwardError,
		&notification.ForwardAttempts,
		&notification.NextForwardAt,
	); err != nil {
		return storage.Notification{}, err
	}
	return cloneNotification(notification), nil
}

func rollback(ctx context.Context, tx pgx.Tx) {
	_ = tx.Rollback(ctx)
}

func tenantString(tenantID storage.TenantID) string {
	return string(storage.NormalizeTenantID(tenantID))
}

func normalizeResultStatus(status storage.OperationStatus) storage.OperationStatus {
	if status == storage.OperationFailed {
		return storage.OperationFailed
	}
	return storage.OperationDone
}

func isForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgerrcode.ForeignKeyViolation
}

func cloneProfileState(state storage.ProfileState) storage.ProfileState {
	if state.ProfileClass != nil {
		value := *state.ProfileClass
		state.ProfileClass = &value
	}
	return state
}

func cloneOperation(operation storage.Operation) storage.Operation {
	operation.Payload = cloneBytes(operation.Payload)
	return operation
}

func cloneEIMConfig(config storage.EIMConfig) storage.EIMConfig {
	return storage.EIMConfig{EIMID: config.EIMID, Data: cloneBytes(config.Data)}
}

func cloneAssociatedEIM(associated storage.AssociatedEIM) storage.AssociatedEIM {
	associated.ConfigPayload = cloneBytes(associated.ConfigPayload)
	if associated.EIMIDType != nil {
		value := *associated.EIMIDType
		associated.EIMIDType = &value
	}
	if associated.CandidateAssociationToken != nil {
		value := *associated.CandidateAssociationToken
		associated.CandidateAssociationToken = &value
	}
	return associated
}

func cloneEUICCState(state storage.EUICCState) storage.EUICCState {
	state.EIDValue = cloneBytes(state.EIDValue)
	state.EUICCInfo1 = cloneBytes(state.EUICCInfo1)
	state.EUICCInfo2 = cloneBytes(state.EUICCInfo2)
	state.IPACapabilities = cloneBytes(state.IPACapabilities)
	state.DeviceInfo = cloneBytes(state.DeviceInfo)
	state.EUMCertificate = cloneBytes(state.EUMCertificate)
	state.EUICCCertificate = cloneBytes(state.EUICCCertificate)
	state.RawPayload = cloneBytes(state.RawPayload)
	state.RulesAuthorisationTable = cloneBytes(state.RulesAuthorisationTable)
	if state.CertificateIdentifiers != nil {
		state.CertificateIdentifiers = append([]string(nil), state.CertificateIdentifiers...)
	}
	return state
}

func cloneNotification(notification storage.Notification) storage.Notification {
	notification.Payload = cloneBytes(notification.Payload)
	notification.ForwardedAt = cloneTime(notification.ForwardedAt)
	notification.NextForwardAt = cloneTime(notification.NextForwardAt)
	return notification
}

func cloneTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copied := value.UTC()
	return &copied
}

func cloneBytes(value []byte) []byte {
	if value == nil {
		return nil
	}
	copied := make([]byte, len(value))
	copy(copied, value)
	return copied
}

func nullIfZero(value int64) any {
	if value == 0 {
		return nil
	}
	return value
}

var _ storage.Store = (*Store)(nil)
