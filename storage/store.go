// Package storage defines the persistence boundary used by protocol and API
// packages.
package storage

import (
	"context"
	"errors"
	"time"
)

// TenantID scopes all fleet and device data. The open source build uses
// DefaultTenantID, while enterprise builds can route calls to tenant-specific
// stores.
type TenantID string

// DefaultTenantID is the single tenant used by the open source build.
const DefaultTenantID TenantID = "openiotrsp"

// ErrNotFound is returned when a tenant-scoped record does not exist.
var ErrNotFound = errors.New("storage: not found")

// Device is the tenant-scoped eUICC device record.
type Device struct {
	EID string
}

// ProfileState is the eIM's persisted observability view of one profile on one
// eUICC. It may be refreshed from BF52 IPA eUICC data responses, which are not
// signed eUICC Package Results, so callers must not treat it as authorization
// evidence for trust decisions without independent verification.
type ProfileState struct {
	EID         string
	ICCID       string
	IsEnabled   bool
	IsFallback  bool
	SMDPAddress string
	// ProfileClass is SGP.22 ProfileClass when the eUICC sent tag 95.
	// Nil means the inventory did not include a class. Operational is 2.
	ProfileClass *int64
}

// EUICCState is the eIM's current IPA-reported observability view of one eUICC.
// BF52 IpaEuiccDataResponse messages do not carry EuiccSignEPR signatures, so
// this state is suitable for reporting/reconciliation but not for authorization
// or security decisions unless a host adds a separate trust mechanism (for
// example validating presented EUM/eUICC certificates against an explicit CI
// root store, then using those certs for later EPR signature verification).
type EUICCState struct {
	EID                    string
	EIDValue               []byte
	DefaultSMDPAddress     string
	RootSMDSAddress        string
	EUICCInfo1             []byte
	EUICCInfo2             []byte
	IPACapabilities        []byte
	DeviceInfo             []byte
	EUMCertificate         []byte
	EUICCCertificate       []byte
	CertificateIdentifiers []string
	RawPayload             []byte
	// RulesAuthorisationTable is the verified getRATResult TLV (tag A6).
	// An IpaEuiccData refresh does not clear it: that response has no RAT.
	RulesAuthorisationTable []byte
	UpdatedAt               time.Time
}

// OperationStatus is the lifecycle state of an operation queued for an IPA poll.
type OperationStatus string

const (
	// OperationPending is ready to be returned to the IPA. ESipa package delivery
	// does not clear this state; the result upload does.
	OperationPending OperationStatus = "pending"
	// OperationInFlight is reserved for transports that use explicit leases. ESipa
	// keeps operations pending until a result is recorded.
	OperationInFlight OperationStatus = "in-flight"
	// OperationDone completed successfully.
	OperationDone OperationStatus = "done"
	// OperationFailed completed with an error.
	OperationFailed OperationStatus = "failed"
)

// OperationKind identifies the encoded operation payload.
type OperationKind string

const (
	// OperationEuiccPackage carries an encoded eUICC Package request.
	OperationEuiccPackage OperationKind = "euicc-package"
	// OperationProfileDownloadTrigger carries an encoded ProfileDownloadTriggerRequest.
	OperationProfileDownloadTrigger OperationKind = "profile-download-trigger"
	// OperationIpaEuiccData carries an encoded IPA eUICC data request.
	OperationIpaEuiccData OperationKind = "ipa-euicc-data"
)

// OperationRequest is the input for enqueueing work for a device.
type OperationRequest struct {
	EID     string
	Kind    OperationKind
	Payload []byte
}

// Operation is queued work for one device. SequenceNumber is the eIM-local
// per-device operation counter used for store lookup and API visibility. It is
// not the eUICC EuiccPackageResultDataSigned.seqNumber; that card-side value is
// correlated via eimTransactionId and returned in EimAcknowledgements for IPA
// notification/result deletion.
type Operation struct {
	ID             int64
	EID            string
	SequenceNumber int64
	Kind           OperationKind
	Payload        []byte
	Status         OperationStatus
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// OperationResult is the persisted completion payload for a queued operation.
type OperationResult struct {
	OperationID    int64
	EID            string
	SequenceNumber int64
	Status         OperationStatus
	Payload        []byte
	// Reason is a local failure explanation, such as an association-token
	// candidate being learned or discarded. It is empty for ordinary card results.
	Reason    string
	CreatedAt time.Time
}

// EUICCPackageResult records the IPA-provided eUICC Package Result for a queued
// operation.
type EUICCPackageResult struct {
	EID            string
	OperationID    int64
	SequenceNumber int64
	Status         OperationStatus
	Payload        []byte
	// Reason is a local failure explanation stored with the result.
	Reason string
}

// EIMConfig is an encoded eIM configuration record.
type EIMConfig struct {
	EIMID string
	Data  []byte
}

// AssociatedEIM is the eIM's persisted view of one Associated eIM configured on
// one eUICC.
type AssociatedEIM struct {
	EID           string
	EIMID         string
	EIMIDType     *int64
	ConfigPayload []byte
	// CandidateAssociationToken is an unconfirmed token learned from an unsigned
	// EuiccPackageError. It is not written into ConfigPayload until a signed
	// eUICC result verifies with it.
	CandidateAssociationToken *int64
	// CandidateOperationID is the re-signed package queued to confirm the
	// candidate. Zero means no confirmation package is outstanding.
	CandidateOperationID int64
	// CandidateAttemptDay is the UTC date (YYYY-MM-DD) of CandidateAttempts.
	CandidateAttemptDay string
	// CandidateAttempts counts candidate learns for this association on
	// CandidateAttemptDay.
	CandidateAttempts int
}

// Notification is an encoded notification emitted by an IPA/eUICC.
//
// EID and SequenceNumber are the idempotency key for one eUICC notification.
// A second store of the same pair updates the payload and does not clear a
// receiver acceptance already recorded in ForwardedAt.
type Notification struct {
	EID            string
	SequenceNumber int64
	Kind           string
	Payload        []byte
	CreatedAt      time.Time
	// ForwardChecked is true once the eIM has decided whether this
	// notification is sent to an external notification receiver.
	ForwardChecked bool
	// ForwardRequired is true when notificationAddress names a receiver other
	// than this eIM. It stays true after the receiver accepts the notification.
	ForwardRequired bool
	// ForwardedAt is set when that receiver has accepted the notification.
	ForwardedAt *time.Time
	// ForwardError is the latest delivery failure. It is empty after acceptance.
	ForwardError string
	// ForwardAttempts counts failed delivery attempts.
	ForwardAttempts int
	// NextForwardAt is the earliest time a failed delivery may be tried again.
	NextForwardAt *time.Time
}

// NotificationForwardUpdate records classification or one ES9+' delivery attempt
// for the notification identified by EID and SequenceNumber. An update for a
// notification the receiver has already accepted leaves that acceptance in place.
type NotificationForwardUpdate struct {
	EID            string
	SequenceNumber int64
	// Required reports that the notification address is an external receiver.
	Required bool
	// Accepted reports that the receiver returned a success response.
	Accepted bool
	// Error is the latest delivery failure. Empty when Accepted is true or the
	// notification is not sent to an external receiver.
	Error string
	// NextAttempt is when a failed delivery may run again.
	NextAttempt time.Time
}

// Store is the tenant-scoped persistence contract used by protocol logic. Every
// I/O method takes context.Context first.
type Store interface {
	RegisterDevice(ctx context.Context, tenantID TenantID, device Device) error
	GetProfileState(ctx context.Context, tenantID TenantID, eid string, iccid string) (ProfileState, error)
	ListProfileStates(ctx context.Context, tenantID TenantID, eid string) ([]ProfileState, error)
	SetProfileState(ctx context.Context, tenantID TenantID, state ProfileState) error
	DeleteProfileState(ctx context.Context, tenantID TenantID, eid string, iccid string) error
	GetEUICCState(ctx context.Context, tenantID TenantID, eid string) (EUICCState, error)
	SetEUICCState(ctx context.Context, tenantID TenantID, state EUICCState) error
	NextEUICCPackageCounter(ctx context.Context, tenantID TenantID, eid string) (int64, error)
	EnqueueOperation(ctx context.Context, tenantID TenantID, operation OperationRequest) (Operation, error)
	// EnqueueSignedPackage allocates the next EuiccPackageSigned counter and the
	// next operation sequence for one device, calls sign with that counter, and
	// stores the returned payload as a pending euicc-package before any later
	// counter for that device can be allocated. SGP.32 rejects a counter less
	// than or equal to the last one the eUICC accepted, and the IPA is served
	// in sequence-number order, so the counter must not be handed out until the
	// package that holds the previous counter is queued.
	//
	// sign runs while the device is locked: Postgres holds the devices row with
	// SELECT FOR UPDATE, and the memory store holds its mutex. sign must not
	// call back into this Store. A slow sign delays other commands for that
	// eUICC only. If sign returns an error, the counter and sequence are left
	// unchanged and no operation is stored.
	EnqueueSignedPackage(ctx context.Context, tenantID TenantID, eid string, sign func(counter int64) ([]byte, error)) (Operation, error)
	GetOperation(ctx context.Context, tenantID TenantID, operationID int64) (Operation, error)
	GetOperationBySequence(ctx context.Context, tenantID TenantID, eid string, sequenceNumber int64) (Operation, error)
	FetchPendingOperations(ctx context.Context, tenantID TenantID, eid string, limit int) ([]Operation, error)
	// ListOperations returns operations for one tenant and EID, oldest sequence
	// first, including completed ones. Used for idempotent EPR redelivery after
	// the pending queue entry is already cleared.
	ListOperations(ctx context.Context, tenantID TenantID, eid string, limit int) ([]Operation, error)
	// ListPendingOperations returns pending operations for a tenant across EIDs,
	// oldest sequence first. Used when Provide/JSON ESipa omits EID and the
	// handler must recover the device from eimTransactionId.
	ListPendingOperations(ctx context.Context, tenantID TenantID, limit int) ([]Operation, error)
	// RecordEUICCPackageResult stores a result and marks the matching operation
	// done or failed. An operation that is already done stays done: a later
	// failure must not reopen it.
	RecordEUICCPackageResult(ctx context.Context, tenantID TenantID, result EUICCPackageResult) error
	GetOperationResult(ctx context.Context, tenantID TenantID, operationID int64) (OperationResult, error)
	StoreEIMConfig(ctx context.Context, tenantID TenantID, config EIMConfig) error
	ReadEIMConfig(ctx context.Context, tenantID TenantID, eimID string) (EIMConfig, error)
	SetAssociatedEIM(ctx context.Context, tenantID TenantID, associated AssociatedEIM) error
	DeleteAssociatedEIM(ctx context.Context, tenantID TenantID, eid string, eimID string) error
	GetAssociatedEIM(ctx context.Context, tenantID TenantID, eid string, eimID string) (AssociatedEIM, error)
	ListAssociatedEIMs(ctx context.Context, tenantID TenantID, eid string) ([]AssociatedEIM, error)
	StoreNotification(ctx context.Context, tenantID TenantID, notification Notification) error
	ListNotifications(ctx context.Context, tenantID TenantID, eid string) ([]Notification, error)
	// ListForwardNotifications returns notifications that are not yet accepted
	// and are either unclassified or marked for an external receiver. Rows are
	// oldest first. limit and offset bound the page; a non-positive limit
	// selects a small default page. The eIM server does not read this list
	// when it starts.
	ListForwardNotifications(ctx context.Context, tenantID TenantID, limit, offset int) ([]Notification, error)
	// FinishNotificationForward records classification or one delivery attempt.
	// A notification the receiver has already accepted is left unchanged, and
	// ErrNotFound is returned when no pending row matches.
	FinishNotificationForward(ctx context.Context, tenantID TenantID, update NotificationForwardUpdate) error
}

// NormalizeTenantID maps the open source empty tenant path to DefaultTenantID.
func NormalizeTenantID(tenantID TenantID) TenantID {
	if tenantID == "" {
		return DefaultTenantID
	}
	return tenantID
}
