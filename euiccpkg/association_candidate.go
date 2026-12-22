package euiccpkg

import (
	"context"
	"errors"
	"fmt"
	"time"

	protocolasn1 "github.com/openiotrsp/openiotrsp/asn1"
	"github.com/openiotrsp/openiotrsp/storage"
)

const (
	// MaxAssociationTokenCandidateAttemptsPerDay bounds how often an unsigned
	// EuiccPackageError may start a new candidate for one EID.
	MaxAssociationTokenCandidateAttemptsPerDay = 3
)

// AssociationTokenCandidate is the unconfirmed token stored for one
// (EID, eimID) while the eIM waits for a signed eUICC result.
type AssociationTokenCandidate struct {
	Token       int64
	OperationID int64
}

// AssociationTokenCandidateForEIM returns the outstanding candidate, if any.
func AssociationTokenCandidateForEIM(ctx context.Context, store storage.Store, tenantID storage.TenantID, eid, eimID string) (*AssociationTokenCandidate, error) {
	associated, err := loadAssociatedEIM(ctx, store, tenantID, eid, eimID)
	if err != nil || associated == nil || associated.CandidateAssociationToken == nil {
		return nil, err
	}
	return &AssociationTokenCandidate{
		Token:       *associated.CandidateAssociationToken,
		OperationID: associated.CandidateOperationID,
	}, nil
}

// StoreAssociationTokenCandidate records token as an unconfirmed candidate.
// When no associated_eim row exists, config is stored first without a committed
// token. now is the clock used for the daily attempt window.
func StoreAssociationTokenCandidate(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	eimID string,
	token int64,
	config *protocolasn1.EimConfigurationData,
	now time.Time,
) error {
	if store == nil {
		return errors.New("euiccpkg: nil Store")
	}
	if eimID == "" {
		return errors.New("euiccpkg: missing eIM ID")
	}
	day := now.UTC().Format("2006-01-02")
	attempts, err := associationTokenCandidateAttempts(ctx, store, tenantID, eid, day)
	if err != nil {
		return err
	}
	if attempts >= MaxAssociationTokenCandidateAttemptsPerDay {
		return ErrAssociationTokenCandidateLimit
	}

	associated, err := store.GetAssociatedEIM(ctx, tenantID, eid, eimID)
	if errors.Is(err, storage.ErrNotFound) {
		if config == nil {
			return errors.New("euiccpkg: missing eIM configuration for association token candidate")
		}
		if err := ValidateInitialEIMConfigurationData(config); err != nil {
			return err
		}
		copied := *config
		copied.AssociationToken = nil
		associated, err = associatedEIMFromConfig(eid, &copied)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	committed, err := committedAssociationToken(&associated)
	if err != nil {
		return err
	}
	if committed != nil {
		return fmt.Errorf("euiccpkg: association token already committed")
	}
	if associated.CandidateAssociationToken != nil {
		return ErrAssociationTokenCandidateOutstanding
	}

	value := token
	associated.CandidateAssociationToken = &value
	associated.CandidateOperationID = 0
	if associated.CandidateAttemptDay != day {
		associated.CandidateAttemptDay = day
		associated.CandidateAttempts = 0
	}
	associated.CandidateAttempts++
	return store.SetAssociatedEIM(ctx, tenantID, associated)
}

// SetAssociationTokenCandidateOperation records the re-signed package queued to
// confirm the outstanding candidate.
func SetAssociationTokenCandidateOperation(ctx context.Context, store storage.Store, tenantID storage.TenantID, eid, eimID string, operationID int64) error {
	associated, err := store.GetAssociatedEIM(ctx, tenantID, eid, eimID)
	if err != nil {
		return err
	}
	if associated.CandidateAssociationToken == nil {
		return errors.New("euiccpkg: no association token candidate to confirm")
	}
	associated.CandidateOperationID = operationID
	return store.SetAssociatedEIM(ctx, tenantID, associated)
}

// CommitAssociationTokenCandidate writes the candidate into ConfigPayload and
// clears the candidate. The committed token is never replaced by this path.
func CommitAssociationTokenCandidate(ctx context.Context, store storage.Store, tenantID storage.TenantID, eid, eimID string) error {
	associated, err := store.GetAssociatedEIM(ctx, tenantID, eid, eimID)
	if err != nil {
		return err
	}
	if associated.CandidateAssociationToken == nil {
		return nil
	}
	committed, err := committedAssociationToken(&associated)
	if err != nil {
		return err
	}
	if committed != nil {
		associated.CandidateAssociationToken = nil
		associated.CandidateOperationID = 0
		return store.SetAssociatedEIM(ctx, tenantID, associated)
	}
	var config protocolasn1.EimConfigurationData
	if err := protocolasn1.Decode(associated.ConfigPayload, &config); err != nil {
		return fmt.Errorf("decode stored Associated eIM config: %w", err)
	}
	token := *associated.CandidateAssociationToken
	config.AssociationToken = &token
	payload, err := protocolasn1.Encode(&config)
	if err != nil {
		return err
	}
	associated.ConfigPayload = payload
	associated.CandidateAssociationToken = nil
	associated.CandidateOperationID = 0
	return store.SetAssociatedEIM(ctx, tenantID, associated)
}

// DiscardAssociationTokenCandidate clears an unconfirmed candidate and leaves
// any committed token unchanged.
func DiscardAssociationTokenCandidate(ctx context.Context, store storage.Store, tenantID storage.TenantID, eid, eimID string) error {
	associated, err := store.GetAssociatedEIM(ctx, tenantID, eid, eimID)
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if associated.CandidateAssociationToken == nil && associated.CandidateOperationID == 0 {
		return nil
	}
	associated.CandidateAssociationToken = nil
	associated.CandidateOperationID = 0
	return store.SetAssociatedEIM(ctx, tenantID, associated)
}

func associationTokenCandidateAttempts(ctx context.Context, store storage.Store, tenantID storage.TenantID, eid, day string) (int, error) {
	items, err := store.ListAssociatedEIMs(ctx, tenantID, eid)
	if errors.Is(err, storage.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	total := 0
	for _, item := range items {
		if item.CandidateAttemptDay == day {
			total += item.CandidateAttempts
		}
	}
	return total, nil
}

// ErrAssociationTokenCandidateLimit is returned when the EID has already used
// its daily candidate attempts.
var ErrAssociationTokenCandidateLimit = errors.New("euiccpkg: association token candidate attempt limit reached")

// ErrAssociationTokenCandidateOutstanding is returned when a candidate is
// already stored for the association.
var ErrAssociationTokenCandidateOutstanding = errors.New("euiccpkg: association token candidate already outstanding")
