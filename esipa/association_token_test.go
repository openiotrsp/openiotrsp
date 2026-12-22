package esipa

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	protocolasn1 "github.com/openiotrsp/openiotrsp/asn1"
	"github.com/openiotrsp/openiotrsp/euiccpkg"
	"github.com/openiotrsp/openiotrsp/pki"
	signingfile "github.com/openiotrsp/openiotrsp/signing/file"
	"github.com/openiotrsp/openiotrsp/storage"
	"github.com/openiotrsp/openiotrsp/storage/memory"
)

func TestAssociationTokenLearnedFromUnsignedErrorAndConfirmed(t *testing.T) {
	t.Parallel()

	env := newAssociationTokenTestEnv(t)
	first := env.enqueueEnable(t)

	if _, err := env.handler.handle(env.ctx, env.unsignedProvide(t, first, 16)); err != nil {
		t.Fatalf("unsigned error with token 16: %v", err)
	}
	failed, err := env.store.GetOperation(env.ctx, storage.DefaultTenantID, first.ID)
	if err != nil {
		t.Fatalf("GetOperation(first) error = %v", err)
	}
	if failed.Status != storage.OperationFailed {
		t.Fatalf("first operation status = %s, want failed", failed.Status)
	}
	result, err := env.store.GetOperationResult(env.ctx, storage.DefaultTenantID, first.ID)
	if err != nil {
		t.Fatalf("GetOperationResult(first) error = %v", err)
	}
	if !strings.Contains(result.Reason, "association token candidate 16 learned") {
		t.Fatalf("first operation reason = %q, want candidate learned", result.Reason)
	}

	pending := env.pendingPackages(t)
	if len(pending) != 1 {
		t.Fatalf("pending after candidate = %#v, want one re-signed package", pending)
	}
	resigned := pending[0]
	if !strings.Contains(result.Reason, "re-signed as op") {
		t.Fatalf("first operation reason = %q, want re-signed operation id", result.Reason)
	}

	candidate, err := euiccpkg.AssociationTokenCandidateForEIM(env.ctx, env.store, storage.DefaultTenantID, env.eid, env.eimID)
	if err != nil {
		t.Fatalf("AssociationTokenCandidateForEIM() error = %v", err)
	}
	if candidate == nil || candidate.Token != 16 || candidate.OperationID != resigned.ID {
		t.Fatalf("candidate = %#v, want token 16 operation %d", candidate, resigned.ID)
	}
	committed, err := euiccpkg.AssociationTokenForEIM(env.ctx, env.store, storage.DefaultTenantID, env.eid, env.eimID)
	if err != nil {
		t.Fatalf("AssociationTokenForEIM() error = %v", err)
	}
	if committed != nil {
		t.Fatalf("committed token = %d, want unconfirmed candidate only", *committed)
	}

	resignedRequest := env.decodePackage(t, resigned)
	if _, err := env.handler.handle(env.ctx, env.signedProvide(t, resignedRequest, 16, 51)); err != nil {
		t.Fatalf("signed result with token 16: %v", err)
	}
	done, err := env.store.GetOperation(env.ctx, storage.DefaultTenantID, resigned.ID)
	if err != nil {
		t.Fatalf("GetOperation(re-signed) error = %v", err)
	}
	if done.Status != storage.OperationDone {
		t.Fatalf("re-signed operation status = %s, want done", done.Status)
	}
	committed, err = euiccpkg.AssociationTokenForEIM(env.ctx, env.store, storage.DefaultTenantID, env.eid, env.eimID)
	if err != nil {
		t.Fatalf("AssociationTokenForEIM(after confirm) error = %v", err)
	}
	if committed == nil || *committed != 16 {
		t.Fatalf("committed token = %#v, want 16", committed)
	}
	candidate, err = euiccpkg.AssociationTokenCandidateForEIM(env.ctx, env.store, storage.DefaultTenantID, env.eid, env.eimID)
	if err != nil {
		t.Fatalf("AssociationTokenCandidateForEIM(after confirm) error = %v", err)
	}
	if candidate != nil {
		t.Fatalf("candidate after confirm = %#v, want none", candidate)
	}

	next := env.enqueueEnable(t)
	nextRequest := env.decodePackage(t, next)
	env.assertPackageSignedWithToken(t, nextRequest, 16)
}

func TestAssociationTokenInjectedCandidateDiscarded(t *testing.T) {
	t.Parallel()

	env := newAssociationTokenTestEnv(t)
	first := env.enqueueEnable(t)
	if _, err := env.handler.handle(env.ctx, env.unsignedProvide(t, first, 99)); err != nil {
		t.Fatalf("injected unsigned error with token 99: %v", err)
	}
	pending := env.pendingPackages(t)
	if len(pending) != 1 {
		t.Fatalf("pending after injected candidate = %#v, want one re-signed package", pending)
	}
	resigned := pending[0]
	resignedRequest := env.decodePackage(t, resigned)
	if _, err := env.handler.handle(env.ctx, env.signedProvide(t, resignedRequest, 16, 9)); err != nil {
		t.Fatalf("signed result that does not verify with candidate 99: %v", err)
	}
	failed, err := env.store.GetOperation(env.ctx, storage.DefaultTenantID, resigned.ID)
	if err != nil {
		t.Fatalf("GetOperation(re-signed) error = %v", err)
	}
	if failed.Status != storage.OperationFailed {
		t.Fatalf("re-signed operation status = %s, want failed", failed.Status)
	}
	result, err := env.store.GetOperationResult(env.ctx, storage.DefaultTenantID, resigned.ID)
	if err != nil {
		t.Fatalf("GetOperationResult(re-signed) error = %v", err)
	}
	if !strings.Contains(result.Reason, "association token candidate 99 discarded") {
		t.Fatalf("re-signed operation reason = %q, want candidate discarded", result.Reason)
	}
	if pending := env.pendingPackages(t); len(pending) != 0 {
		t.Fatalf("pending after discard = %#v, want none", pending)
	}
	committed, err := euiccpkg.AssociationTokenForEIM(env.ctx, env.store, storage.DefaultTenantID, env.eid, env.eimID)
	if err != nil {
		t.Fatalf("AssociationTokenForEIM() error = %v", err)
	}
	if committed != nil {
		t.Fatalf("committed token = %d, want none", *committed)
	}
	candidate, err := euiccpkg.AssociationTokenCandidateForEIM(env.ctx, env.store, storage.DefaultTenantID, env.eid, env.eimID)
	if err != nil {
		t.Fatalf("AssociationTokenCandidateForEIM() error = %v", err)
	}
	if candidate != nil {
		t.Fatalf("candidate after discard = %#v, want none", candidate)
	}
}

func TestAssociationTokenCommittedMismatchFailsOperation(t *testing.T) {
	t.Parallel()

	env := newAssociationTokenTestEnv(t)
	token := int64(16)
	config, err := euiccpkg.NewInitialEIMConfigurationDataFromCertificate(env.eimID, env.eimID, 1, env.fixture.EIMCertificate, &token)
	if err != nil {
		t.Fatalf("NewInitialEIMConfigurationDataFromCertificate() error = %v", err)
	}
	if err := euiccpkg.RecordInitialEIMAssociation(env.ctx, env.store, storage.DefaultTenantID, env.eid, config); err != nil {
		t.Fatalf("RecordInitialEIMAssociation() error = %v", err)
	}

	first := env.enqueueEnable(t)
	env.assertPackageSignedWithToken(t, env.decodePackage(t, first), 16)
	if _, err := env.handler.handle(env.ctx, env.unsignedProvide(t, first, 17)); err != nil {
		t.Fatalf("unsigned error with token 17: %v", err)
	}
	failed, err := env.store.GetOperation(env.ctx, storage.DefaultTenantID, first.ID)
	if err != nil {
		t.Fatalf("GetOperation() error = %v", err)
	}
	if failed.Status != storage.OperationFailed {
		t.Fatalf("operation status = %s, want failed", failed.Status)
	}
	result, err := env.store.GetOperationResult(env.ctx, storage.DefaultTenantID, first.ID)
	if err != nil {
		t.Fatalf("GetOperationResult() error = %v", err)
	}
	if result.Reason != "association token mismatch: card reports 17, eIM has 16" {
		t.Fatalf("operation reason = %q, want mismatch", result.Reason)
	}
	committed, err := euiccpkg.AssociationTokenForEIM(env.ctx, env.store, storage.DefaultTenantID, env.eid, env.eimID)
	if err != nil {
		t.Fatalf("AssociationTokenForEIM() error = %v", err)
	}
	if committed == nil || *committed != 16 {
		t.Fatalf("committed token = %#v, want 16", committed)
	}
	if pending := env.pendingPackages(t); len(pending) != 0 {
		t.Fatalf("pending after mismatch = %#v, want none", pending)
	}
}

func TestAssociationTokenAbsentKeepsZeroSignatureInput(t *testing.T) {
	t.Parallel()

	env := newAssociationTokenTestEnv(t)
	first := env.enqueueEnable(t)
	env.assertPackageSignedWithToken(t, env.decodePackage(t, first), 0)
	request := env.decodePackage(t, first)
	if _, err := env.handler.handle(env.ctx, env.signedProvide(t, request, 0, 7)); err != nil {
		t.Fatalf("signed result without association token: %v", err)
	}
	done, err := env.store.GetOperation(env.ctx, storage.DefaultTenantID, first.ID)
	if err != nil {
		t.Fatalf("GetOperation() error = %v", err)
	}
	if done.Status != storage.OperationDone {
		t.Fatalf("operation status = %s, want done", done.Status)
	}
	if _, err := env.store.GetAssociatedEIM(env.ctx, storage.DefaultTenantID, env.eid, env.eimID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetAssociatedEIM() error = %v, want %v", err, storage.ErrNotFound)
	}
}

func TestUnsignedEuiccPackageErrorWithoutTokenStillRejected(t *testing.T) {
	t.Parallel()

	env := newAssociationTokenTestEnv(t)
	first := env.enqueueEnable(t)
	request := env.decodePackage(t, first)
	code := protocolasn1.EuiccPackageUnsignedErrorCode(127)
	unsigned := &protocolasn1.EuiccPackageResult{
		Kind: protocolasn1.EuiccPackageResultErrorUnsigned,
		ErrorUnsigned: &protocolasn1.EuiccPackageErrorUnsigned{
			EimID:            env.eimID,
			EimTransactionID: request.EuiccPackageSigned.EimTransactionID,
			ErrorCode:        &code,
		},
	}
	_, err := env.handler.handle(env.ctx, env.provide(t, unsigned))
	if !errors.Is(err, errUnsignedEuiccPackageErrorRejected) {
		t.Fatalf("handle(unsigned error without token) error = %v, want %v", err, errUnsignedEuiccPackageErrorRejected)
	}
	pending := env.pendingPackages(t)
	if len(pending) != 1 || pending[0].ID != first.ID {
		t.Fatalf("pending after rejection = %#v, want original operation", pending)
	}
}

type associationTokenTestEnv struct {
	ctx     context.Context
	store   *memory.Store
	handler *Handler
	service *euiccpkg.Service
	fixture *pki.SGP26VariantONISTMaterial
	eid     string
	eidRaw  []byte
	eimID   string
	iccid   []byte
}

func newAssociationTokenTestEnv(t *testing.T) associationTokenTestEnv {
	t.Helper()
	fixture, err := pki.LoadSGP26VariantONISTMaterial("")
	if err != nil {
		t.Fatalf("LoadSGP26VariantONISTMaterial() error = %v", err)
	}
	eidRaw, err := hex.DecodeString(fixture.EID)
	if err != nil {
		t.Fatalf("DecodeString(EID) error = %v", err)
	}
	store := memory.New()
	ctx := context.Background()
	if err := store.RegisterDevice(ctx, storage.DefaultTenantID, storage.Device{EID: fixture.EID}); err != nil {
		t.Fatalf("RegisterDevice() error = %v", err)
	}
	signer, err := signingfile.NewFromECDSA(fixture.EIMKey, fixture.EIMCertificate)
	if err != nil {
		t.Fatalf("NewFromECDSA() error = %v", err)
	}
	service := &euiccpkg.Service{Store: store, Signer: signer, EimID: "eim.example"}
	resolver, err := NewStaticEUICCCertificateResolver(
		fixture.CICertificate,
		fixture.EUMCertificate,
		fixture.EUICCCertificate,
		pki.WithCurrentTime(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)),
	)
	if err != nil {
		t.Fatalf("NewStaticEUICCCertificateResolver() error = %v", err)
	}
	handler := NewHandler(store, storage.DefaultTenantID)
	handler.EUICCPublicKey = resolver
	handler.PackageService = service
	handler.EimFQDN = "eim.example"
	return associationTokenTestEnv{
		ctx:     ctx,
		store:   store,
		handler: handler,
		service: service,
		fixture: fixture,
		eid:     fixture.EID,
		eidRaw:  eidRaw,
		eimID:   service.EimID,
		iccid:   []byte{0x89, 0x10, 0x10, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0xf1},
	}
}

func (env associationTokenTestEnv) enqueueEnable(t *testing.T) storage.Operation {
	t.Helper()
	txn := make([]byte, 16)
	if _, err := rand.Read(txn); err != nil {
		t.Fatalf("rand.Read() error = %v", err)
	}
	_, operation, err := env.service.SignAndEnqueue(env.ctx, euiccpkg.SignInput{
		TenantID:         storage.DefaultTenantID,
		EID:              env.eid,
		EIDValue:         env.eidRaw,
		EimTransactionID: txn,
		Package:          euiccpkg.Enable(env.iccid, false),
	})
	if err != nil {
		t.Fatalf("SignAndEnqueue() error = %v", err)
	}
	return operation
}

func (env associationTokenTestEnv) pendingPackages(t *testing.T) []storage.Operation {
	t.Helper()
	pending, err := env.store.FetchPendingOperations(env.ctx, storage.DefaultTenantID, env.eid, 10)
	if err != nil {
		t.Fatalf("FetchPendingOperations() error = %v", err)
	}
	out := make([]storage.Operation, 0, len(pending))
	for _, operation := range pending {
		if operation.Kind == storage.OperationEuiccPackage {
			out = append(out, operation)
		}
	}
	return out
}

func (env associationTokenTestEnv) decodePackage(t *testing.T, operation storage.Operation) *protocolasn1.EuiccPackageRequest {
	t.Helper()
	var request protocolasn1.EuiccPackageRequest
	if err := protocolasn1.Decode(operation.Payload, &request); err != nil {
		t.Fatalf("Decode(package) error = %v", err)
	}
	return &request
}

func (env associationTokenTestEnv) unsignedProvide(t *testing.T, operation storage.Operation, token int64) Request {
	t.Helper()
	return env.unsignedProvideRequest(t, env.decodePackage(t, operation), token)
}

func (env associationTokenTestEnv) unsignedProvideRequest(t *testing.T, request *protocolasn1.EuiccPackageRequest, token int64) Request {
	t.Helper()
	value := token
	return env.provide(t, &protocolasn1.EuiccPackageResult{
		Kind: protocolasn1.EuiccPackageResultErrorUnsigned,
		ErrorUnsigned: &protocolasn1.EuiccPackageErrorUnsigned{
			EimID:            request.EuiccPackageSigned.EimID,
			EimTransactionID: cloneBytes(request.EuiccPackageSigned.EimTransactionID),
			AssociationToken: &value,
		},
	})
}

func (env associationTokenTestEnv) signedProvide(t *testing.T, request *protocolasn1.EuiccPackageRequest, token int64, sequence int64) Request {
	t.Helper()
	result, err := protocolasn1.IntegerEuiccResult(3, 0)
	if err != nil {
		t.Fatalf("IntegerEuiccResult() error = %v", err)
	}
	data := protocolasn1.EuiccPackageResultDataSigned{
		EimID:            request.EuiccPackageSigned.EimID,
		CounterValue:     request.EuiccPackageSigned.CounterValue,
		EimTransactionID: cloneBytes(request.EuiccPackageSigned.EimTransactionID),
		SeqNumber:        sequence,
		Results:          []protocolasn1.EuiccResultData{result},
	}
	dataDER := encode(t, &data)
	var tokenPtr *int64
	if token != 0 {
		tokenPtr = &token
	}
	signatureInput, err := euiccpkg.SignatureInput(dataDER, tokenPtr)
	if err != nil {
		t.Fatalf("SignatureInput() error = %v", err)
	}
	digest := sha256.Sum256(signatureInput)
	signature, err := ecdsa.SignASN1(rand.Reader, env.fixture.EUICCKey, digest[:])
	if err != nil {
		t.Fatalf("SignASN1() error = %v", err)
	}
	return env.provide(t, &protocolasn1.EuiccPackageResult{
		Kind: protocolasn1.EuiccPackageResultOK,
		Signed: &protocolasn1.EuiccPackageResultSigned{
			Data:         data,
			EuiccSignEPR: signature,
		},
	})
}

func (env associationTokenTestEnv) provide(t *testing.T, result *protocolasn1.EuiccPackageResult) Request {
	t.Helper()
	tlv, err := result.MarshalBERTLV()
	if err != nil {
		t.Fatalf("EuiccPackageResult MarshalBERTLV() error = %v", err)
	}
	return envelopeRequest(t, &protocolasn1.ProvideEimPackageResult{
		EID: env.eidRaw,
		EimPackageResult: protocolasn1.EimPackageResult{
			Raw: tlv,
		},
	})
}

func (env associationTokenTestEnv) assertPackageSignedWithToken(t *testing.T, request *protocolasn1.EuiccPackageRequest, token int64) {
	t.Helper()
	signedDER := encode(t, &request.EuiccPackageSigned)
	var tokenPtr *int64
	if token != 0 {
		tokenPtr = &token
	}
	signatureInput, err := euiccpkg.SignatureInput(signedDER, tokenPtr)
	if err != nil {
		t.Fatalf("SignatureInput() error = %v", err)
	}
	digest := sha256.Sum256(signatureInput)
	publicKey, ok := env.fixture.EIMKey.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("eIM public key type %T", env.fixture.EIMKey.Public())
	}
	if !ecdsa.VerifyASN1(publicKey, digest[:], request.EimSignature) {
		t.Fatalf("package signature does not verify with association token %d", token)
	}
}
