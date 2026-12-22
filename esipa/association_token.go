package esipa

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"time"

	protocolasn1 "github.com/openiotrsp/openiotrsp/asn1"
	"github.com/openiotrsp/openiotrsp/euiccpkg"
	"github.com/openiotrsp/openiotrsp/storage"
)

type packageResultEnv struct {
	packages *euiccpkg.Service
	eimFQDN  string
	now      func() time.Time
}

func (env packageResultEnv) clock() time.Time {
	if env.now != nil {
		return env.now().UTC()
	}
	return time.Now().UTC()
}

func handleUnsignedAssociationToken(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	result *protocolasn1.EuiccPackageResult,
	payload []byte,
	logger *slog.Logger,
	env packageResultEnv,
) (*protocolasn1.EimAcknowledgements, bool, error) {
	if env.packages == nil || result == nil || result.ErrorUnsigned == nil || result.ErrorUnsigned.AssociationToken == nil {
		return nil, false, nil
	}
	data := result.ErrorUnsigned
	if data.EimID != env.packages.EimID || len(data.EimTransactionID) == 0 {
		return nil, false, nil
	}
	token := *data.AssociationToken

	operation, pending, err := correlateUnsignedPackageOperation(ctx, store, tenantID, eid, data.EimID, data.EimTransactionID)
	if err != nil {
		return nil, false, err
	}
	if operation.ID == 0 {
		return nil, false, nil
	}
	if !pending {
		return &protocolasn1.EimAcknowledgements{}, true, nil
	}

	committed, err := euiccpkg.AssociationTokenForEIM(ctx, store, tenantID, eid, data.EimID)
	if err != nil {
		return nil, false, err
	}
	if committed != nil {
		reason := fmt.Sprintf("association token mismatch: card reports %d, eIM has %d", token, *committed)
		if *committed == token {
			reason = fmt.Sprintf("unsigned EuiccPackageError while association token %d is committed", token)
		}
		if err := failOperationWithReason(ctx, store, tenantID, eid, operation, payload, reason); err != nil {
			return nil, false, err
		}
		logAssociationTokenEvent(logger, "association token mismatch", eid, data.EimID, operation.ID, 0, token)
		return &protocolasn1.EimAcknowledgements{}, true, nil
	}

	candidate, err := euiccpkg.AssociationTokenCandidateForEIM(ctx, store, tenantID, eid, data.EimID)
	if err != nil {
		return nil, false, err
	}
	if candidate != nil {
		if candidate.Token != token || candidate.OperationID == operation.ID {
			reason := fmt.Sprintf("association token candidate %d discarded", candidate.Token)
			if err := euiccpkg.DiscardAssociationTokenCandidate(ctx, store, tenantID, eid, data.EimID); err != nil {
				return nil, false, err
			}
			if err := failOperationWithReason(ctx, store, tenantID, eid, operation, payload, reason); err != nil {
				return nil, false, err
			}
			logAssociationTokenEvent(logger, "association token discarded", eid, data.EimID, operation.ID, 0, candidate.Token)
			return &protocolasn1.EimAcknowledgements{}, true, nil
		}
		return resignPendingPackage(ctx, store, tenantID, eid, operation, payload, candidate.Token, logger, env)
	}

	config, err := associationConfigForCandidate(ctx, store, tenantID, env)
	if err != nil {
		return nil, false, err
	}
	if err := euiccpkg.StoreAssociationTokenCandidate(ctx, store, tenantID, eid, data.EimID, token, config, env.clock()); err != nil {
		if errors.Is(err, euiccpkg.ErrAssociationTokenCandidateLimit) {
			reason := "association token candidate attempt limit reached"
			if failErr := failOperationWithReason(ctx, store, tenantID, eid, operation, payload, reason); failErr != nil {
				return nil, false, failErr
			}
			logAssociationTokenEvent(logger, "association token discarded", eid, data.EimID, operation.ID, 0, token)
			return &protocolasn1.EimAcknowledgements{}, true, nil
		}
		return nil, false, err
	}
	return resignPendingPackage(ctx, store, tenantID, eid, operation, payload, token, logger, env)
}

func resignPendingPackage(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	operation storage.Operation,
	payload []byte,
	token int64,
	logger *slog.Logger,
	env packageResultEnv,
) (*protocolasn1.EimAcknowledgements, bool, error) {
	request, err := signedRequestFromOperation(tenantID, eid, operation)
	if err != nil {
		return nil, false, err
	}
	transactionID := make([]byte, 16)
	if _, err := rand.Read(transactionID); err != nil {
		return nil, false, err
	}
	_, resigned, err := env.packages.SignAndEnqueue(ctx, euiccpkg.SignInput{
		TenantID:         tenantID,
		EID:              eid,
		EIDValue:         request.EIDValue,
		EimTransactionID: transactionID,
		AssociationToken: &token,
		Package:          request.Package,
	})
	if err != nil {
		_ = euiccpkg.DiscardAssociationTokenCandidate(ctx, store, tenantID, eid, env.packages.EimID)
		return nil, false, err
	}
	if err := euiccpkg.SetAssociationTokenCandidateOperation(ctx, store, tenantID, eid, env.packages.EimID, resigned.ID); err != nil {
		return nil, false, err
	}
	reason := fmt.Sprintf("association token candidate %d learned; re-signed as op %d", token, resigned.ID)
	if err := failOperationWithReason(ctx, store, tenantID, eid, operation, payload, reason); err != nil {
		return nil, false, err
	}
	logAssociationTokenEvent(logger, "association token candidate", eid, env.packages.EimID, operation.ID, resigned.ID, token)
	return &protocolasn1.EimAcknowledgements{}, true, nil
}

func confirmAssociationTokenCandidate(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	operation storage.Operation,
	logger *slog.Logger,
) error {
	if operation.Status != storage.OperationPending && operation.Status != storage.OperationInFlight {
		return nil
	}
	request, err := signedRequestFromOperation(tenantID, eid, operation)
	if err != nil {
		return err
	}
	candidate, err := euiccpkg.AssociationTokenCandidateForEIM(ctx, store, tenantID, eid, request.EimID)
	if err != nil || candidate == nil {
		return err
	}
	if err := euiccpkg.CommitAssociationTokenCandidate(ctx, store, tenantID, eid, request.EimID); err != nil {
		return err
	}
	logAssociationTokenEvent(logger, "association token confirmed", eid, request.EimID, operation.ID, 0, candidate.Token)
	return nil
}

func failCandidateVerification(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	operation storage.Operation,
	payload []byte,
	logger *slog.Logger,
	verifyErr error,
) (bool, error) {
	if operation.Status != storage.OperationPending && operation.Status != storage.OperationInFlight {
		return false, nil
	}
	request, err := signedRequestFromOperation(tenantID, eid, operation)
	if err != nil {
		return false, err
	}
	candidate, err := euiccpkg.AssociationTokenCandidateForEIM(ctx, store, tenantID, eid, request.EimID)
	if err != nil {
		return false, err
	}
	if candidate == nil {
		return false, nil
	}
	reason := fmt.Sprintf("association token candidate %d discarded", candidate.Token)
	if err := euiccpkg.DiscardAssociationTokenCandidate(ctx, store, tenantID, eid, request.EimID); err != nil {
		return false, err
	}
	if err := failOperationWithReason(ctx, store, tenantID, eid, operation, payload, reason); err != nil {
		return false, err
	}
	logAssociationTokenEvent(logger, "association token discarded", eid, request.EimID, operation.ID, 0, candidate.Token)
	if logger != nil && verifyErr != nil {
		logger.Info("association token candidate verification failed", "eid", eid, "error", verifyErr)
	}
	return true, nil
}

func correlateUnsignedPackageOperation(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid, eimID string,
	transactionID []byte,
) (storage.Operation, bool, error) {
	pending, err := store.FetchPendingOperations(ctx, tenantID, eid, 10000)
	if err != nil {
		return storage.Operation{}, false, err
	}
	if operation, ok, err := firstMatchingEuiccPackage(pending, eimID, 0, transactionID); err != nil {
		return storage.Operation{}, false, err
	} else if ok {
		return operation, true, nil
	}
	all, err := store.ListOperations(ctx, tenantID, eid, 10000)
	if err != nil {
		return storage.Operation{}, false, err
	}
	if operation, ok, err := firstMatchingEuiccPackage(all, eimID, 0, transactionID); err != nil {
		return storage.Operation{}, false, err
	} else if ok {
		return operation, false, nil
	}
	return storage.Operation{}, false, nil
}

func associationConfigForCandidate(ctx context.Context, store storage.Store, tenantID storage.TenantID, env packageResultEnv) (*protocolasn1.EimConfigurationData, error) {
	if env.packages == nil {
		return nil, errors.New("esipa: package service is required to learn an association token")
	}
	stored, err := store.ReadEIMConfig(ctx, tenantID, env.packages.EimID)
	if err == nil {
		var config protocolasn1.EimConfigurationData
		if err := protocolasn1.Decode(stored.Data, &config); err != nil {
			return nil, err
		}
		config.AssociationToken = nil
		return &config, nil
	}
	if !errors.Is(err, storage.ErrNotFound) {
		return nil, err
	}
	fqdn := env.eimFQDN
	if fqdn == "" {
		fqdn = env.packages.EimID
	}
	if cert := env.packages.Signer.CertificateDER(); len(cert) > 0 {
		return euiccpkg.NewInitialEIMConfigurationDataFromCertificate(env.packages.EimID, fqdn, 1, cert, nil)
	}
	return euiccpkg.NewInitialEIMConfigurationDataFromPublicKey(env.packages.EimID, fqdn, 1, env.packages.Signer.PublicKey(), nil)
}

func failOperationWithReason(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	operation storage.Operation,
	payload []byte,
	reason string,
) error {
	return store.RecordEUICCPackageResult(ctx, tenantID, storage.EUICCPackageResult{
		EID:            eid,
		OperationID:    operation.ID,
		SequenceNumber: operation.SequenceNumber,
		Status:         storage.OperationFailed,
		Payload:        cloneBytes(payload),
		Reason:         reason,
	})
}

func logAssociationTokenEvent(logger *slog.Logger, message, eid, eimID string, operationID, resignedID, token int64) {
	if logger == nil {
		return
	}
	attrs := []any{
		"eid", eid,
		"eim_id", eimID,
		"operation_id", operationID,
		"association_token_value", token,
	}
	if resignedID != 0 {
		attrs = append(attrs, "re_signed_operation_id", resignedID)
	}
	logger.Info(message, attrs...)
}
