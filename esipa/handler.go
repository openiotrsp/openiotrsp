// Package esipa implements the SGP.32 ESipa polling endpoint shared by the
// HTTPS and CoAP/DTLS transports.
//
// Wire bindings:
//   - SGP.32 v1.3 section 6.1.1 ASN.1 on GSMAPathASN1 (/gsma/rsp2/asn1) with
//     ASN1MediaType, the binding every conformant IPAe uses
//   - GSMA HTTP JSON on DefaultGSMAPaths (/gsma/rsp2/esipa/...) for IPA
//     implementations that speak HTTP JSON ESipa
//   - the same BER-TLV messages on the legacy DefaultPath (/esipa), retained
//     for consumers pinned to it and reused as the CoAP/DTLS Uri-Path
package esipa

import (
	"bytes"
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/damonto/euicc-go/bertlv"
	"github.com/damonto/euicc-go/bertlv/primitive"
	protocolasn1 "github.com/openiotrsp/openiotrsp/asn1"
	"github.com/openiotrsp/openiotrsp/euiccpkg"
	"github.com/openiotrsp/openiotrsp/ipadata"
	"github.com/openiotrsp/openiotrsp/relay"
	"github.com/openiotrsp/openiotrsp/storage"
)

const (
	// DefaultPath is the legacy BER-TLV transport path. It stays mounted for
	// consumers pinned to it and supplies the CoAP/DTLS Uri-Path, which SGP.32
	// v1.3 section 6.2 leaves to the deployment.
	DefaultPath = "/esipa"

	// GSMAPathASN1 is the generic HTTP path that SGP.32 v1.3 section 6.1.1
	// mandates for every ASN.1-binding function execution request.
	GSMAPathASN1 = "/gsma/rsp2/asn1"

	// ASN1MediaType is the Content-Type that SGP.32 v1.3 section 6.1.1 mandates
	// on both request and response of the ASN.1 binding.
	ASN1MediaType = "application/x-gsma-rsp-asn1"

	// MediaType is the vendor content type this library emitted on the ASN.1
	// binding before v0.2.15.
	//
	// Deprecated: it is not the SGP.32 media type and IPAe implementations
	// discard responses carrying it. Use ASN1MediaType.
	MediaType = "application/vnd.gsma.esipa.ber-tlv"

	// DefaultMaxMessageSize keeps handlers bounded while allowing block-wise eUICC
	// package transfers.
	DefaultMaxMessageSize = 1 << 20
)

const (
	getEimPackageErrorNoPackage   protocolasn1.EimPackageResultErrorCode = 1
	getEimPackageErrorEIDNotFound protocolasn1.EimPackageResultErrorCode = 2
	getEimPackageErrorInvalidEID  protocolasn1.EimPackageResultErrorCode = 3
	getEimPackageErrorMissingEID  protocolasn1.EimPackageResultErrorCode = 4

	provideResultErrorEIDNotFound protocolasn1.EimPackageResultErrorCode = 2
)

var (
	errUnsupportedMessage    = errors.New("esipa: unsupported IPA-to-eIM message")
	errMissingEUICCPublicKey = errors.New("esipa: eUICC public key resolver is required")

	// errUnsignedEuiccPackageErrorRejected is returned when an IPA provides a
	// EuiccPackageResultErrorUnsigned while the handler is configured to verify
	// eUICC package results. Unsigned errors carry no eUICC signature; accepting
	// them as terminal failures would let any caller who knows correlation IDs
	// from GetEimPackage clear the pending queue without proof from the card.
	// An unsigned error that carries associationToken may start a candidate
	// learn; the token is committed only after a later signed result verifies.
	errUnsignedEuiccPackageErrorRejected = errors.New("esipa: unsigned EuiccPackageResult rejected when eUICC result verification is enabled")

	tagSequence         = bertlv.Universal.Constructed(16)
	tagEID              = bertlv.Application.Primitive(26)
	tagEuiccPackage     = bertlv.ContextSpecific.Constructed(81)
	tagIpaEuiccData     = bertlv.ContextSpecific.Constructed(82)
	tagDownloadTrig     = bertlv.ContextSpecific.Constructed(84)
	tagInitiateAuth     = bertlv.ContextSpecific.Constructed(57)
	tagAuthenticate     = bertlv.ContextSpecific.Constructed(59)
	tagGetBoundPackage  = bertlv.ContextSpecific.Constructed(58)
	tagCancelSession    = bertlv.ContextSpecific.Constructed(65)
	tagTransferPackage  = bertlv.ContextSpecific.Constructed(78)
	tagGetEimPackage    = bertlv.ContextSpecific.Constructed(79)
	tagProvideResult    = bertlv.ContextSpecific.Constructed(80)
	tagHandleNotify     = bertlv.ContextSpecific.Constructed(61)
	tagNotificationList = bertlv.ContextSpecific.Constructed(0)
	tagNotificationMeta = bertlv.ContextSpecific.Constructed(47)
)

// Request is the exact SGP.32 ESipa IPA-to-eIM top-level envelope.
type Request struct {
	Message protocolasn1.ESipaMessageFromIpaToEim
	Raw     []byte
}

// Response is the exact SGP.32 ESipa eIM-to-IPA top-level envelope.
type Response struct {
	Message protocolasn1.ESipaMessageFromEimToIpa
	Raw     []byte
}

// EUICCPublicKeyResolver returns the trusted public key for verifying signed
// eUICC Package Results for one tenant-scoped eUICC.
type EUICCPublicKeyResolver func(ctx context.Context, tenantID storage.TenantID, eid string) (crypto.PublicKey, error)

// Handler owns the shared ESipa request handling configuration.
type Handler struct {
	Store          storage.Store
	TenantID       storage.TenantID
	Path           string
	MaxMessageSize int64
	EUICCPublicKey EUICCPublicKeyResolver
	// AllowUnverifiedEUICCPackageResults is a test/demo escape hatch for mock
	// eUICCs that cannot produce verifiable result signatures. Production
	// handlers must leave this false so state is not updated from unverified EPRs.
	AllowUnverifiedEUICCPackageResults bool
	Relay                              *relay.Relay
	// LocalNotificationAddresses are this eIM's FQDN and eimId. A pending
	// notification whose notificationAddress matches one of them is stored and
	// not forwarded. Comparison is case-insensitive. Set this before Start or
	// the first notification.
	LocalNotificationAddresses []string
	// NotificationBinding, when set, is called before each ES9+'
	// HandleNotification delivery of a stored notification and selects the
	// SGP.22 binding for that attempt. Nil, or a value other than
	// relay.NotificationBindingJSON, uses the ASN.1 binding. A panic is
	// recovered and that attempt uses ASN.1. Installation results relayed
	// during an indirect download always use ASN.1. Set this before Start or
	// the first notification.
	NotificationBinding func(ctx context.Context, notification NotificationForwardInfo) relay.NotificationBinding
	// PackageService signs a replacement eUICC package after an association
	// token candidate is learned. Production handlers set this; a nil service
	// leaves unsigned errors with a token on the existing reject path.
	PackageService *euiccpkg.Service
	// EimFQDN is stored on an associated_eim row created while learning a
	// candidate. Empty uses PackageService.EimID.
	EimFQDN string
	// notificationRetryBase is the first delay after a failed ES9+' delivery.
	// Zero uses the default of one second. Later attempts double until a cap.
	notificationRetryBase time.Duration
	Logger                *slog.Logger

	forwardMu    sync.Mutex
	forwardCtx   context.Context
	forwardState *notificationForward

	blockwiseMu        sync.Mutex
	blockwiseResponses map[string]coapBlockwiseResponse
	// now is the clock for Block2 idle expiry. Tests set it. Nil uses time.Now.
	now func() time.Time
}

// NewHandler creates a Store-backed ESipa handler.
func NewHandler(store storage.Store, tenantID storage.TenantID) *Handler {
	return &Handler{
		Store:          store,
		TenantID:       storage.NormalizeTenantID(tenantID),
		Path:           DefaultPath,
		MaxMessageSize: DefaultMaxMessageSize,
	}
}

// DecodeRequest decodes a BER-TLV ESipa IPA-to-eIM envelope.
func DecodeRequest(data []byte) (Request, error) {
	var message protocolasn1.ESipaMessageFromIpaToEim
	if err := protocolasn1.Decode(data, &message); err != nil {
		return Request{}, err
	}
	return Request{Message: message, Raw: cloneBytes(data)}, nil
}

// EncodeResponse encodes a BER-TLV ESipa eIM-to-IPA envelope.
func EncodeResponse(response Response) ([]byte, error) {
	if response.Raw != nil {
		return cloneBytes(response.Raw), nil
	}
	return protocolasn1.Encode(&response.Message)
}

// Handle applies one decoded ESipa request to the Store and returns the decoded
// response. HTTP and CoAP/DTLS transports call this same function.
func Handle(ctx context.Context, store storage.Store, tenantID storage.TenantID, request Request) (Response, error) {
	return handle(ctx, store, tenantID, request, nil, false, nil, nil, nil, packageResultEnv{})
}

func (h *Handler) handle(ctx context.Context, request Request) (Response, error) {
	if h == nil {
		return Response{}, errors.New("esipa: nil Handler")
	}
	return handle(ctx, h.Store, h.TenantID, request, h.EUICCPublicKey, h.AllowUnverifiedEUICCPackageResults, h.Relay, h.notificationForwarder(), h.Logger, h.packageResultEnv())
}

func (h *Handler) packageResultEnv() packageResultEnv {
	if h == nil {
		return packageResultEnv{}
	}
	return packageResultEnv{
		packages: h.packageService(),
		eimFQDN:  h.EimFQDN,
		now:      h.now,
	}
}

func (h *Handler) packageService() *euiccpkg.Service {
	if h == nil || h.PackageService == nil || h.PackageService.Signer == nil || h.PackageService.EimID == "" {
		return nil
	}
	service := *h.PackageService
	if service.Store == nil {
		service.Store = h.Store
	}
	if service.Logger == nil {
		service.Logger = h.Logger
	}
	return &service
}

func handle(ctx context.Context, store storage.Store, tenantID storage.TenantID, request Request, euiccPublicKey EUICCPublicKeyResolver, allowUnverifiedEUICCPackageResults bool, relayService *relay.Relay, forward *notificationForward, logger *slog.Logger, env packageResultEnv) (Response, error) {
	if request.Message.Raw == nil {
		return Response{}, errors.New("esipa: missing request message")
	}
	tenantID = storage.NormalizeTenantID(tenantID)

	switch {
	case shouldRelay(request.Message.Raw, relayService):
		return handleRelay(ctx, store, tenantID, request, relayService, forward, logger)
	case request.Message.Raw.Tag.Equal(tagGetEimPackage):
		if store == nil {
			return Response{}, errors.New("esipa: nil Store")
		}
		return handleGetEimPackage(ctx, store, tenantID, request.Message.Raw)
	case request.Message.Raw.Tag.Equal(tagProvideResult):
		if store == nil {
			return Response{}, errors.New("esipa: nil Store")
		}
		return handleProvideEimPackageResult(ctx, store, tenantID, request.Message.Raw, euiccPublicKey, allowUnverifiedEUICCPackageResults, logger, request.Raw, forward, env)
	case request.Message.Raw.Tag.Equal(tagTransferPackage):
		if store == nil {
			return Response{}, errors.New("esipa: nil Store")
		}
		return handleTransferEimPackageResponse(ctx, store, tenantID, request.Message.Raw, euiccPublicKey, allowUnverifiedEUICCPackageResults, logger, forward, env)
	case request.Message.Raw.Tag.Equal(tagHandleNotify):
		if store == nil {
			return Response{}, errors.New("esipa: nil Store")
		}
		return handleNotification(ctx, store, tenantID, request.Message.Raw, euiccPublicKey, allowUnverifiedEUICCPackageResults, forward, env)
	default:
		return Response{}, fmt.Errorf("%w: %s", errUnsupportedMessage, request.Message.Raw.Tag.String())
	}
}

func isRelayMessage(tlv *bertlv.TLV) bool {
	if tlv == nil {
		return false
	}
	return tlv.Tag.Equal(tagInitiateAuth) ||
		tlv.Tag.Equal(tagAuthenticate) ||
		tlv.Tag.Equal(tagGetBoundPackage) ||
		tlv.Tag.Equal(tagCancelSession) ||
		tlv.Tag.Equal(tagHandleNotify)
}

func shouldRelay(tlv *bertlv.TLV, relayService *relay.Relay) bool {
	if relayService == nil || !isRelayMessage(tlv) {
		return false
	}
	if !tlv.Tag.Equal(tagHandleNotify) {
		return true
	}
	// Provide results and other pending notifications are stored first. An
	// external notificationAddress is forwarded after the IPA is acknowledged.
	// Profile installation results stay on this synchronous path: compact
	// results are rebuilt here, then ES9+ runs before BF54 is recorded.
	if provideResultTLV(tlv) != nil {
		return false
	}
	if isProfileInstallationRelay(tlv) {
		payload, err := tlv.MarshalBinary()
		if err != nil {
			return false
		}
		// A compact installation result is rebuilt before the SM-DP+ hop. Route
		// it here even when the transaction is unknown, so a missing download
		// session fails expansion and does not fall through to local storage.
		if findCompactProfileInstallation(tlv) != nil {
			return true
		}
		return relayService.CanHandleNotification(payload)
	}
	if _, err := notificationsFromHandleNotification(tlv); err == nil {
		return false
	}
	payload, err := tlv.MarshalBinary()
	if err != nil {
		return false
	}
	return relayService.CanHandleNotification(payload)
}

// isProfileInstallationRelay reports a HandleNotification whose selected
// pending notification is a profile installation result. SGP.32 v1.3 §5.7.4
// sends that result to the SM-DP+ of the indirect download session.
func isProfileInstallationRelay(tlv *bertlv.TLV) bool {
	if findCompactProfileInstallation(tlv) != nil {
		return true
	}
	pending := selectedPendingNotification(tlv)
	return pending != nil && pending.Tag.Equal(tagProfileInstall)
}

func selectedPendingNotification(tlv *bertlv.TLV) *bertlv.TLV {
	if tlv == nil || !tlv.Tag.Equal(tagHandleNotify) || len(tlv.Children) != 1 {
		return nil
	}
	pending := tlv.Children[0]
	if pending.Tag.Equal(tagNotificationList) && len(pending.Children) == 1 {
		return pending.Children[0]
	}
	return pending
}

func handleRelay(ctx context.Context, store storage.Store, tenantID storage.TenantID, request Request, relayService *relay.Relay, forward *notificationForward, logger *slog.Logger) (Response, error) {
	payload, err := relayRequestPayload(request)
	if err != nil {
		return Response{}, err
	}
	if request.Message.Raw.Tag.Equal(tagInitiateAuth) {
		return handleInitiateAuthentication(ctx, store, tenantID, payload, relayService, logger)
	}
	var relayed relay.Response
	switch {
	case request.Message.Raw.Tag.Equal(tagAuthenticate):
		payload, err = expandCompactAuthenticateClient(ctx, store, tenantID, relayService, payload)
		if err == nil {
			relayed, err = relayService.AuthenticateClient(ctx, payload)
		}
		if err == nil {
			noteAuthenticateClientResponse(relayService, relayed.Payload)
		}
	case request.Message.Raw.Tag.Equal(tagGetBoundPackage):
		payload, err = expandCompactPrepareDownload(relayService, payload)
		if err == nil {
			relayed, err = relayService.GetBoundProfilePackage(ctx, payload)
		}
	case request.Message.Raw.Tag.Equal(tagCancelSession):
		relayed, err = relayService.CancelSession(ctx, payload)
	case request.Message.Raw.Tag.Equal(tagHandleNotify):
		payload, err = expandCompactNotification(relayService, payload)
		if err == nil {
			relayed, err = relayService.HandleNotification(ctx, payload)
			if err != nil {
				logNotificationReply(logger, relay.NotificationReplyFromError(err), false, "path", "indirect_installation")
			} else {
				logNotificationReply(logger, relayed.NonCompliantReply, true, "path", "indirect_installation")
			}
		}
	default:
		err = fmt.Errorf("%w: %s", errUnsupportedMessage, request.Message.Raw.Tag.String())
	}
	if errors.Is(err, errCompactUnavailable) {
		logCompactRejected(logger, request.Message.Raw, err)
		return functionErrorResponse(request.Message.Raw.Tag, initiateAuthErrorUndefined)
	}
	if err != nil {
		return Response{}, err
	}
	if request.Message.Raw.Tag.Equal(tagHandleNotify) {
		// SGP.32 v1.3 §3.2.3.2 step 23: the IPA sent the installation result
		// as a pending notification. The SM-DP+ has accepted it. Record the
		// trigger locally as BF54 and still answer with an empty 204. Do not
		// send that BF54 to the IPA. §2.11.2.3's direct BF54 stays on the
		// local HandleNotification path.
		if err := recordIndirectProfileInstallation(ctx, store, tenantID, relayService, payload, forward, logger); err != nil {
			return Response{}, err
		}
		return Response{}, nil
	}
	if relayed.NoContent {
		return Response{}, nil
	}
	if request.Message.Raw.Tag.Equal(tagAuthenticate) {
		return finishAuthenticateClient(ctx, store, tenantID, relayService, logger, payload, relayed.Payload)
	}
	if request.Message.Raw.Tag.Equal(tagGetBoundPackage) {
		return finishGetBoundProfilePackage(ctx, store, tenantID, relayService, logger, payload, relayed.Payload)
	}
	return relayResponse(relayed.Payload)
}

func relayRequestPayload(request Request) ([]byte, error) {
	if request.Raw != nil {
		return cloneBytes(request.Raw), nil
	}
	if request.Message.Raw == nil {
		return nil, errors.New("esipa: missing relay payload")
	}
	payload, err := request.Message.Raw.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return payload, nil
}

func relayResponse(payload []byte) (Response, error) {
	if len(payload) == 0 {
		return Response{}, nil
	}
	var message protocolasn1.ESipaMessageFromEimToIpa
	if err := protocolasn1.Decode(payload, &message); err != nil {
		return Response{}, err
	}
	return Response{
		Message: message,
		Raw:     cloneBytes(payload),
	}, nil
}

func handleGetEimPackage(ctx context.Context, store storage.Store, tenantID storage.TenantID, tlv *bertlv.TLV) (Response, error) {
	var request protocolasn1.GetEimPackageRequest
	if err := request.UnmarshalBERTLV(tlv); err != nil {
		return Response{}, err
	}
	eid, code := eidKey(request.EID)
	if code != nil {
		return getEimPackageErrorResponse(*code)
	}
	if err := ensureDeviceKnown(ctx, store, tenantID, eid); errors.Is(err, storage.ErrNotFound) {
		return getEimPackageErrorResponse(getEimPackageErrorEIDNotFound)
	} else if err != nil {
		return Response{}, err
	}
	operation, err := selectOperationForGetEimPackage(ctx, store, tenantID, eid)
	if errors.Is(err, storage.ErrNotFound) {
		return getEimPackageErrorResponse(getEimPackageErrorEIDNotFound)
	}
	if err != nil {
		return Response{}, err
	}
	if operation.ID == 0 {
		return getEimPackageErrorResponse(getEimPackageErrorNoPackage)
	}

	response, err := getEimPackageOperationResponse(operation)
	if err != nil {
		return Response{}, err
	}
	return responseFromMarshaler(response)
}

// handleProvideEimPackageResult records one provide result. tlv is either the
// BF50 itself or the BF3D envelope an IPAe wraps it in.
func handleProvideEimPackageResult(ctx context.Context, store storage.Store, tenantID storage.TenantID, tlv *bertlv.TLV, euiccPublicKey EUICCPublicKeyResolver, allowUnverifiedEUICCPackageResults bool, logger *slog.Logger, requestBytes []byte, forward *notificationForward, env packageResultEnv) (Response, error) {
	provideTLV := provideResultTLV(tlv)
	if provideTLV == nil {
		return Response{}, fmt.Errorf("%w: %s does not carry a provide result", errUnsupportedMessage, firstTLVTagHex(tlv))
	}
	var request protocolasn1.ProvideEimPackageResult
	if err := request.UnmarshalBERTLV(provideTLV); err != nil {
		logProvideResultDecodeFailed(logger, requestBytes, provideTLV, err)
		return Response{}, err
	}
	eid, code, err := ResolveProvideResultEID(ctx, store, tenantID, request.EID, request.EimPackageResult.Raw)
	if err != nil {
		return Response{}, err
	}
	if code != nil {
		return provideResultErrorResponse(*code)
	}
	ack, empty, err := recordEimPackageResult(ctx, store, tenantID, eid, request.EimPackageResult.Raw, euiccPublicKey, allowUnverifiedEUICCPackageResults, logger, forward, env)
	if errors.Is(err, storage.ErrNotFound) {
		return provideResultErrorResponse(provideResultErrorEIDNotFound)
	}
	if err != nil {
		return Response{}, err
	}
	if empty {
		return provideResultEmptyResponse()
	}
	return provideResultAckResponse(ack)
}

func handleTransferEimPackageResponse(ctx context.Context, store storage.Store, tenantID storage.TenantID, tlv *bertlv.TLV, euiccPublicKey EUICCPublicKeyResolver, allowUnverifiedEUICCPackageResults bool, logger *slog.Logger, forward *notificationForward, env packageResultEnv) (Response, error) {
	var request protocolasn1.TransferEimPackageResponse
	if err := request.UnmarshalBERTLV(tlv); err != nil {
		return Response{}, err
	}
	// TransferEimPackageResponse has no EID field. The Store key cannot be
	// selected safely without a surrounding ProvideEimPackageResult.
	if request.Raw == nil || request.Raw.First(tagEID) == nil {
		return Response{}, errors.New("esipa: transfer result response does not identify an EID")
	}
	eid, code := eidKey(request.Raw.First(tagEID).Value)
	if code != nil {
		return transferAckResponse(nil)
	}
	ack, _, err := recordEimPackageResult(ctx, store, tenantID, eid, request.Raw, euiccPublicKey, allowUnverifiedEUICCPackageResults, logger, forward, env)
	if err != nil {
		return Response{}, err
	}
	return transferAckResponse(ack)
}

func handleNotification(ctx context.Context, store storage.Store, tenantID storage.TenantID, tlv *bertlv.TLV, euiccPublicKey EUICCPublicKeyResolver, allowUnverifiedEUICCPackageResults bool, forward *notificationForward, env packageResultEnv) (Response, error) {
	if provideResultTLV(tlv) != nil {
		// A provide result delivered as a notification stays a notification:
		// the eIM records it and answers with an empty body.
		_, err := handleProvideEimPackageResult(ctx, store, tenantID, tlv, euiccPublicKey, allowUnverifiedEUICCPackageResults, nil, nil, forward, env)
		return Response{}, err
	}
	notifications, err := notificationsFromHandleNotification(tlv)
	if err != nil {
		return Response{}, err
	}
	stored := make([]storage.Notification, 0, len(notifications))
	for _, notification := range notifications {
		if forward != nil {
			notification = forward.prepare(notification)
		}
		if err := store.StoreNotification(ctx, tenantID, notification); err != nil {
			if forward != nil {
				forward.schedule(stored)
			}
			return Response{}, err
		}
		stored = append(stored, notification)
	}
	if forward != nil {
		forward.schedule(stored)
	}
	return Response{}, nil
}

func recordNotificationsFromList(ctx context.Context, store storage.Store, tenantID storage.TenantID, eid string, tlv *bertlv.TLV, forward *notificationForward) ([]protocolasn1.SequenceNumber, error) {
	if tlv == nil {
		return nil, nil
	}
	var notifications protocolasn1.PendingNotificationList
	if err := notifications.UnmarshalBERTLV(tlv); err != nil {
		return nil, err
	}
	sequenceNumbers := make([]protocolasn1.SequenceNumber, 0, len(notifications.Notifications))
	stored := make([]storage.Notification, 0, len(notifications.Notifications))
	for index := range notifications.Notifications {
		notification, err := notificationFromPending(eid, &notifications.Notifications[index])
		if err != nil {
			return nil, err
		}
		if forward != nil {
			notification = forward.prepare(notification)
		}
		if err := store.StoreNotification(ctx, tenantID, notification); err != nil {
			if forward != nil {
				forward.schedule(stored)
			}
			return nil, err
		}
		stored = append(stored, notification)
		sequenceNumbers = append(sequenceNumbers, protocolasn1.SequenceNumber(notification.SequenceNumber))
	}
	if forward != nil {
		forward.schedule(stored)
	}
	return sequenceNumbers, nil
}

func notificationsFromHandleNotification(tlv *bertlv.TLV) ([]storage.Notification, error) {
	if tlv == nil {
		return nil, errors.New("esipa: missing HandleNotificationEsipa")
	}
	if len(tlv.Children) != 1 {
		return nil, errors.New("esipa: HandleNotificationEsipa requires one selected child")
	}
	child := tlv.Children[0]
	var notifications protocolasn1.PendingNotificationList
	if err := notifications.UnmarshalBERTLV(child); err == nil {
		out := make([]storage.Notification, 0, len(notifications.Notifications))
		for index := range notifications.Notifications {
			notification, err := notificationFromPending("", &notifications.Notifications[index])
			if err != nil {
				return nil, err
			}
			out = append(out, notification)
		}
		return out, nil
	}
	notification, err := notificationFromTLV("", child)
	if err != nil {
		return nil, err
	}
	return []storage.Notification{notification}, nil
}

func notificationFromTLV(eid string, tlv *bertlv.TLV) (storage.Notification, error) {
	var pending protocolasn1.PendingNotification
	if err := pending.UnmarshalBERTLV(tlv); err != nil {
		return storage.Notification{}, err
	}
	return notificationFromPending(eid, &pending)
}

func notificationFromPending(eid string, pending *protocolasn1.PendingNotification) (storage.Notification, error) {
	if pending == nil {
		return storage.Notification{}, errors.New("esipa: missing pending notification")
	}
	if eid == "" {
		if eidValue := pending.EID(); len(eidValue) == 16 {
			eid = hex.EncodeToString(eidValue)
		}
	}
	if eid == "" {
		return storage.Notification{}, errors.New("esipa: pending notification does not identify an EID")
	}
	sequenceNumber, err := pending.SequenceNumber()
	if err != nil {
		return storage.Notification{}, err
	}
	payloadTLV, err := pending.MarshalBERTLV()
	if err != nil {
		return storage.Notification{}, err
	}
	payload, err := payloadTLV.MarshalBinary()
	if err != nil {
		return storage.Notification{}, err
	}
	return storage.Notification{
		EID:            eid,
		SequenceNumber: sequenceNumber,
		Kind:           pending.Kind(),
		Payload:        payload,
	}, nil
}

func appendAckSequences(existing []protocolasn1.SequenceNumber, additions ...protocolasn1.SequenceNumber) []protocolasn1.SequenceNumber {
	for _, addition := range additions {
		seen := false
		for _, value := range existing {
			if value == addition {
				seen = true
				break
			}
		}
		if !seen {
			existing = append(existing, addition)
		}
	}
	return existing
}

func getEimPackageOperationResponse(operation storage.Operation) (*protocolasn1.GetEimPackageResponse, error) {
	switch operation.Kind {
	case storage.OperationEuiccPackage:
		var request protocolasn1.EuiccPackageRequest
		if err := protocolasn1.Decode(operation.Payload, &request); err != nil {
			return nil, err
		}
		return &protocolasn1.GetEimPackageResponse{
			Kind:                protocolasn1.GetEimPackageEuiccPackageRequest,
			EuiccPackageRequest: &request,
		}, nil
	case storage.OperationProfileDownloadTrigger:
		var request protocolasn1.ProfileDownloadTriggerRequest
		if err := protocolasn1.Decode(operation.Payload, &request); err != nil {
			return nil, err
		}
		return &protocolasn1.GetEimPackageResponse{
			Kind:                          protocolasn1.GetEimPackageProfileDownloadTriggerRequest,
			ProfileDownloadTriggerRequest: &request,
		}, nil
	case storage.OperationIpaEuiccData:
		tlv, err := parseOneTLV(operation.Payload)
		if err != nil {
			return nil, err
		}
		if !tlv.Tag.Equal(tagIpaEuiccData) {
			return nil, fmt.Errorf("esipa: IPA eUICC data operation has tag %s", tlv.Tag.String())
		}
		return &protocolasn1.GetEimPackageResponse{
			Kind:                protocolasn1.GetEimPackageIpaEuiccDataRequest,
			IpaEuiccDataRequest: tlv,
		}, nil
	default:
		return nil, fmt.Errorf("esipa: unsupported operation kind %q", operation.Kind)
	}
}

func recordEimPackageResult(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	tlv *bertlv.TLV,
	euiccPublicKey EUICCPublicKeyResolver,
	allowUnverifiedEUICCPackageResults bool,
	logger *slog.Logger,
	forward *notificationForward,
	env packageResultEnv,
) (*protocolasn1.EimAcknowledgements, bool, error) {
	if tlv == nil {
		return nil, false, errors.New("esipa: missing EimPackageResult")
	}
	payload, err := tlv.MarshalBinary()
	if err != nil {
		return nil, false, err
	}
	if tlv.Tag.Equal(tagDownloadTrig) {
		ack, err := recordProfileDownloadTriggerResult(ctx, store, tenantID, eid, tlv, payload)
		return ack, false, err
	}
	if tlv.Tag.Equal(tagIpaEuiccData) {
		return recordIpaEuiccDataResponse(ctx, store, tenantID, eid, tlv, payload, logger, forward)
	}
	if tlv.Tag.Equal(bertlv.Universal.Primitive(2)) || tlv.Tag.Equal(bertlv.ContextSpecific.Constructed(0)) {
		var result protocolasn1.EimPackageResult
		if err := result.UnmarshalBERTLV(tlv); err != nil {
			return nil, false, err
		}
		if result.Kind != protocolasn1.EimPackageResultError {
			return nil, false, fmt.Errorf("esipa: unexpected EimPackageResult tag %s", tlv.Tag.String())
		}
		ack, empty, err := recordEimPackageResultResponseError(ctx, store, tenantID, eid, result.Error, payload, allowUnverifiedEUICCPackageResults)
		return ack, empty, err
	}
	resultTLV := tlv
	var notificationList *bertlv.TLV
	if tlv.Tag.Equal(tagSequence) {
		resultTLV = tlv.First(tagEuiccPackage)
		if resultTLV == nil {
			return nil, false, errors.New("esipa: EPRAndNotifications missing EuiccPackageResult")
		}
		notificationList = tlv.First(tagNotificationList)
	}

	var result protocolasn1.EuiccPackageResult
	if err := result.UnmarshalBERTLV(resultTLV); err != nil {
		return nil, false, err
	}
	logProvideResultOutcome(logger, eid, &result)
	if result.Kind == protocolasn1.EuiccPackageResultErrorUnsigned && !allowUnverifiedEUICCPackageResults {
		ack, handled, err := handleUnsignedAssociationToken(ctx, store, tenantID, eid, &result, payload, logger, env)
		if err != nil {
			return nil, false, err
		}
		if handled {
			return ack, false, nil
		}
		return nil, false, errUnsignedEuiccPackageErrorRejected
	}
	resultDER, err := resultTLV.MarshalBinary()
	if err != nil {
		return nil, false, err
	}
	var publicKey crypto.PublicKey
	if !allowUnverifiedEUICCPackageResults {
		if euiccPublicKey == nil {
			return nil, false, errMissingEUICCPublicKey
		}
		publicKey, err = euiccPublicKey(ctx, tenantID, eid)
		if err != nil {
			return nil, false, err
		}
		if publicKey == nil {
			return nil, false, errMissingEUICCPublicKey
		}
	}
	operations, err := matchingEUICCPackageOperations(ctx, store, tenantID, eid, &result)
	if err != nil {
		return nil, false, err
	}
	sequenceNumbers := make([]protocolasn1.SequenceNumber, 0, len(operations))
	for _, operation := range operations {
		// Idempotent redelivery may correlate a completed operation; do not
		// re-apply package side effects when that operation already finished.
		alreadyCompleted := operation.Status == storage.OperationDone
		var status storage.OperationStatus
		var domain *euiccpkg.Result
		if allowUnverifiedEUICCPackageResults {
			status, err = resultStatusForOperation(operation, &result)
			if err != nil {
				return nil, false, err
			}
		} else {
			domain, status, err = verifiedOperationResult(ctx, store, operation, tenantID, eid, resultDER, publicKey)
			if err != nil {
				failed, failErr := failCandidateVerification(ctx, store, tenantID, eid, operation, payload, logger, err)
				if failErr != nil {
					return nil, false, failErr
				}
				if failed {
					continue
				}
				return nil, false, err
			}
			if err := confirmAssociationTokenCandidate(ctx, store, tenantID, eid, operation, logger); err != nil {
				return nil, false, err
			}
		}
		if err := store.RecordEUICCPackageResult(ctx, tenantID, storage.EUICCPackageResult{
			EID:            eid,
			OperationID:    operation.ID,
			SequenceNumber: operation.SequenceNumber,
			Status:         status,
			Payload:        cloneBytes(payload),
		}); err != nil {
			return nil, false, err
		}
		if status == storage.OperationDone && !alreadyCompleted {
			if allowUnverifiedEUICCPackageResults {
				err = applyEUICCPackageOperationState(ctx, store, tenantID, operation, &result)
			} else {
				request, requestErr := signedRequestFromOperation(tenantID, eid, operation)
				if requestErr != nil {
					return nil, false, requestErr
				}
				err = euiccpkg.ApplyPackageResultState(ctx, store, tenantID, eid, request.Package, domain)
			}
			if err != nil {
				return nil, false, err
			}
		}
	}
	sequenceNumbers = appendAckSequences(sequenceNumbers, packageResultAckSequences(&result)...)
	notificationSequences, err := recordNotificationsFromList(ctx, store, tenantID, eid, notificationList, forward)
	if err != nil {
		return nil, false, err
	}
	sequenceNumbers = appendAckSequences(sequenceNumbers, notificationSequences...)
	return &protocolasn1.EimAcknowledgements{SequenceNumbers: sequenceNumbers}, false, nil
}

func recordIpaEuiccDataResponse(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	tlv *bertlv.TLV,
	payload []byte,
	logger *slog.Logger,
	forward *notificationForward,
) (*protocolasn1.EimAcknowledgements, bool, error) {
	var response protocolasn1.IpaEuiccDataResponse
	if err := response.UnmarshalBERTLV(tlv); err != nil {
		return nil, false, err
	}
	if response.Error != nil {
		logIpaEuiccDataError(logger, eid, &response)
	}
	transactionID := ipaEuiccDataTransactionID(&response)
	operation, ok, err := pendingIpaEuiccDataOperation(ctx, store, tenantID, eid, transactionID)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, false, storage.ErrNotFound
	}
	status := storage.OperationDone
	if response.Error != nil {
		status = storage.OperationFailed
	}
	if err := store.RecordEUICCPackageResult(ctx, tenantID, storage.EUICCPackageResult{
		EID:            eid,
		OperationID:    operation.ID,
		SequenceNumber: operation.SequenceNumber,
		Status:         status,
		Payload:        cloneBytes(payload),
	}); err != nil {
		return nil, false, err
	}
	if status == storage.OperationDone {
		if err := ipadata.ApplyResponse(ctx, store, tenantID, eid, &response, payload); err != nil {
			return nil, false, err
		}
	}
	if response.Error != nil {
		return nil, true, nil
	}
	var sequenceNumbers []protocolasn1.SequenceNumber
	if response.Data != nil {
		notificationSequences, err := recordNotificationsFromList(ctx, store, tenantID, eid, response.Data.NotificationsRaw, forward)
		if err != nil {
			return nil, false, err
		}
		sequenceNumbers = appendAckSequences(sequenceNumbers, notificationSequences...)
	}
	if len(sequenceNumbers) == 0 {
		return nil, true, nil
	}
	return &protocolasn1.EimAcknowledgements{SequenceNumbers: sequenceNumbers}, false, nil
}

func pendingIpaEuiccDataOperation(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	transactionID []byte,
) (storage.Operation, bool, error) {
	operations, err := store.FetchPendingOperations(ctx, tenantID, eid, 100)
	if err != nil {
		return storage.Operation{}, false, err
	}
	for _, operation := range operations {
		if operation.Kind != storage.OperationIpaEuiccData {
			continue
		}
		if len(transactionID) == 0 {
			return operation, true, nil
		}
		var request protocolasn1.IpaEuiccDataRequest
		if err := protocolasn1.Decode(operation.Payload, &request); err != nil {
			return storage.Operation{}, false, err
		}
		if bytes.Equal(request.EimTransactionID, transactionID) {
			return operation, true, nil
		}
	}
	return storage.Operation{}, false, nil
}

func ipaEuiccDataTransactionID(response *protocolasn1.IpaEuiccDataResponse) []byte {
	if response == nil {
		return nil
	}
	if response.Error != nil {
		return response.Error.EimTransactionID
	}
	if response.Data != nil {
		return response.Data.EimTransactionID
	}
	return nil
}

func verifiedOperationResult(
	ctx context.Context,
	store storage.Store,
	operation storage.Operation,
	tenantID storage.TenantID,
	eid string,
	resultDER []byte,
	publicKey crypto.PublicKey,
) (*euiccpkg.Result, storage.OperationStatus, error) {
	request, err := signedRequestFromOperation(tenantID, eid, operation)
	if err != nil {
		return nil, storage.OperationFailed, err
	}
	// Correlation is by eimId / counter / eimTransactionId (already matched when
	// selecting this operation). Do not pass operations.sequence_number as
	// ResultInput.SequenceNumber; that field is the expected eUICC
	// EuiccPackageResultDataSigned.seqNumber (0 skips the check).
	token, err := euiccpkg.SigningAssociationTokenForEIM(ctx, store, tenantID, eid, request.EimID)
	if err != nil {
		return nil, storage.OperationFailed, err
	}
	domain, err := euiccpkg.VerifyPackageResult(euiccpkg.ResultInput{
		Request:          request,
		ResultDER:        resultDER,
		EUICCPublicKey:   publicKey,
		AssociationToken: token,
	})
	if errors.Is(err, euiccpkg.ErrResultNotFound) {
		// Signature and transaction already matched. An arm we cannot name
		// fails the operation instead of wedging it: the eUICC has executed
		// and advanced its counter, and the raw result is recorded either way.
		return nil, storage.OperationFailed, nil
	}
	if err != nil {
		return nil, storage.OperationFailed, err
	}
	if !domain.OK {
		return domain, storage.OperationFailed, nil
	}
	return domain, storage.OperationDone, nil
}

func signedRequestFromOperation(tenantID storage.TenantID, eid string, operation storage.Operation) (*euiccpkg.SignedRequest, error) {
	if operation.Kind != storage.OperationEuiccPackage {
		return nil, fmt.Errorf("esipa: operation %d is %q, want eUICC package", operation.ID, operation.Kind)
	}
	var request protocolasn1.EuiccPackageRequest
	if err := protocolasn1.Decode(operation.Payload, &request); err != nil {
		return nil, err
	}
	signed := request.EuiccPackageSigned
	return &euiccpkg.SignedRequest{
		Request:          request,
		DER:              cloneBytes(operation.Payload),
		TenantID:         tenantID,
		EID:              eid,
		EIDValue:         cloneBytes(signed.EID),
		EimID:            signed.EimID,
		CounterValue:     signed.CounterValue,
		EimTransactionID: cloneBytes(signed.EimTransactionID),
		Package:          signed.EuiccPackage,
	}, nil
}

func matchingEUICCPackageOperations(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	result *protocolasn1.EuiccPackageResult,
) ([]storage.Operation, error) {
	if result == nil {
		return nil, storage.ErrNotFound
	}
	// Correlate by eimTransactionId (and eimId/counter) against pending
	// euicc-package payloads. EuiccPackageResultDataSigned.seqNumber is the
	// eUICC notification/package-result sequence, not operations.sequence_number.
	switch result.Kind {
	case protocolasn1.EuiccPackageResultOK:
		if result.Signed == nil {
			return nil, storage.ErrNotFound
		}
		data := result.Signed.Data
		return matchPendingEuiccPackageByCorrelation(ctx, store, tenantID, eid, data.EimID, data.CounterValue, data.EimTransactionID)
	case protocolasn1.EuiccPackageResultErrorSigned:
		if result.ErrorSigned == nil {
			return nil, storage.ErrNotFound
		}
		data := result.ErrorSigned.Data
		return matchPendingEuiccPackageByCorrelation(ctx, store, tenantID, eid, data.EimID, data.CounterValue, data.EimTransactionID)
	case protocolasn1.EuiccPackageResultErrorUnsigned:
		if result.ErrorUnsigned == nil {
			return nil, storage.ErrNotFound
		}
		data := result.ErrorUnsigned
		if data.EimID != "" || len(data.EimTransactionID) > 0 {
			operations, err := matchPendingEuiccPackageByCorrelation(ctx, store, tenantID, eid, data.EimID, 0, data.EimTransactionID)
			if err == nil || !errors.Is(err, storage.ErrNotFound) {
				return operations, err
			}
		}
		return firstPendingEuiccPackageOperation(ctx, store, tenantID, eid)
	default:
		return nil, storage.ErrNotFound
	}
}

func matchPendingEuiccPackageByCorrelation(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	eimID string,
	counter int64,
	transactionID []byte,
) ([]storage.Operation, error) {
	return matchEuiccPackageByCorrelation(ctx, store, tenantID, eid, eimID, counter, transactionID, true)
}

func matchEuiccPackageByCorrelation(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	eimID string,
	counter int64,
	transactionID []byte,
	includeCompleted bool,
) ([]storage.Operation, error) {
	pending, err := store.FetchPendingOperations(ctx, tenantID, eid, 10000)
	if err != nil {
		return nil, err
	}
	if operation, ok, err := firstMatchingEuiccPackage(pending, eimID, counter, transactionID); err != nil {
		return nil, err
	} else if ok {
		return []storage.Operation{operation}, nil
	}
	// Error results must not correlate to a completed operation. Doing so
	// rewrites done to failed, and a later replay of the old signed result
	// then applies again.
	if !includeCompleted {
		return nil, storage.ErrNotFound
	}
	// Idempotent redelivery: IPA may resend a Provide after the operation left
	// the pending queue. Correlate completed euicc-package rows by transaction.
	if len(transactionID) == 0 && eimID == "" && counter == 0 {
		return nil, storage.ErrNotFound
	}
	all, err := store.ListOperations(ctx, tenantID, eid, 10000)
	if err != nil {
		return nil, err
	}
	if operation, ok, err := firstMatchingEuiccPackage(all, eimID, counter, transactionID); err != nil {
		return nil, err
	} else if ok {
		return []storage.Operation{operation}, nil
	}
	return nil, storage.ErrNotFound
}

func firstMatchingEuiccPackage(
	operations []storage.Operation,
	eimID string,
	counter int64,
	transactionID []byte,
) (storage.Operation, bool, error) {
	for _, operation := range operations {
		if operation.Kind != storage.OperationEuiccPackage {
			continue
		}
		var request protocolasn1.EuiccPackageRequest
		if err := protocolasn1.Decode(operation.Payload, &request); err != nil {
			return storage.Operation{}, false, err
		}
		signed := request.EuiccPackageSigned
		if eimID != "" && signed.EimID != eimID {
			continue
		}
		if counter != 0 && signed.CounterValue != counter {
			continue
		}
		if len(transactionID) > 0 && !bytes.Equal(signed.EimTransactionID, transactionID) {
			continue
		}
		return operation, true, nil
	}
	return storage.Operation{}, false, nil
}

func firstPendingEuiccPackageOperation(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
) ([]storage.Operation, error) {
	pending, err := store.FetchPendingOperations(ctx, tenantID, eid, 10000)
	if err != nil {
		return nil, err
	}
	for _, operation := range pending {
		if operation.Kind == storage.OperationEuiccPackage {
			return []storage.Operation{operation}, nil
		}
	}
	return nil, storage.ErrNotFound
}

// selectOperationForGetEimPackage returns the next operation to deliver on
// getEimPackage. When both ipa-euicc-data and euicc-package operations are
// pending, the earliest euicc-package is preferred so profile-list and other
// signed PSMO work is not blocked behind a stuck BF52 fetch.
func selectOperationForGetEimPackage(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
) (storage.Operation, error) {
	pending, err := store.FetchPendingOperations(ctx, tenantID, eid, 100)
	if err != nil {
		return storage.Operation{}, err
	}
	if len(pending) == 0 {
		return storage.Operation{}, nil
	}
	for _, operation := range pending {
		if operation.Kind == storage.OperationEuiccPackage {
			return operation, nil
		}
	}
	return pending[0], nil
}

func recordEimPackageResultResponseError(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	errData *protocolasn1.EimPackageResultResponseError,
	payload []byte,
	allowUnverifiedEUICCPackageResults bool,
) (*protocolasn1.EimAcknowledgements, bool, error) {
	// eimPackageError is an IPA message and is unsigned by design. With eUICC
	// verification enabled it is not proof that the card executed the package,
	// so it must not terminally fail a euicc-package operation. Selecting the
	// first pending operation (no transaction ID) or a completed one (idempotent
	// fallback) is the same unsigned-failure class as EuiccPackageErrorUnsigned,
	// and reopening a done operation lets a later replay of the old signed
	// result apply again. Leave the queue unchanged; the next poll retries.
	if !allowUnverifiedEUICCPackageResults {
		return nil, true, nil
	}
	var operations []storage.Operation
	var err error
	if errData != nil && len(errData.EimTransactionID) > 0 {
		operations, err = matchEuiccPackageByCorrelation(ctx, store, tenantID, eid, "", 0, errData.EimTransactionID, false)
	} else {
		operations, err = firstPendingEuiccPackageOperation(ctx, store, tenantID, eid)
	}
	if err != nil {
		return nil, false, err
	}
	sequenceNumbers := make([]protocolasn1.SequenceNumber, 0, len(operations))
	for _, operation := range operations {
		if err := store.RecordEUICCPackageResult(ctx, tenantID, storage.EUICCPackageResult{
			EID:            eid,
			OperationID:    operation.ID,
			SequenceNumber: operation.SequenceNumber,
			Status:         storage.OperationFailed,
			Payload:        cloneBytes(payload),
		}); err != nil {
			return nil, false, err
		}
		sequenceNumbers = append(sequenceNumbers, protocolasn1.SequenceNumber(operation.SequenceNumber))
	}
	return &protocolasn1.EimAcknowledgements{SequenceNumbers: sequenceNumbers}, false, nil
}

func applyEUICCPackageOperationState(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	operation storage.Operation,
	result *protocolasn1.EuiccPackageResult,
) error {
	if operation.Kind != storage.OperationEuiccPackage {
		return nil
	}
	var request protocolasn1.EuiccPackageRequest
	if err := protocolasn1.Decode(operation.Payload, &request); err != nil {
		return err
	}
	var domain *euiccpkg.Result
	if result != nil && result.Kind == protocolasn1.EuiccPackageResultOK && result.Signed != nil {
		parsed, err := euiccpkg.ParseOperationResult(request.EuiccPackageSigned.EuiccPackage, result.Signed.Data.Results)
		if err != nil {
			return err
		}
		domain = parsed
	}
	return euiccpkg.ApplyPackageResultState(ctx, store, tenantID, operation.EID, request.EuiccPackageSigned.EuiccPackage, domain)
}

// recordIndirectProfileInstallation closes the profile-download-trigger that
// started this download after ES9+.HandleNotification has accepted a
// ProfileInstallationResult. payload is the notification that was forwarded,
// including a compact result after it was rebuilt into BF37.
//
// The trigger is the one whose eimTransactionId was stored on the download
// session at InitiateAuthentication. Another pending trigger for the same
// eUICC is left pending. A session with no remembered eimTransactionId, or a
// notification that is not a ProfileInstallationResult, writes no BF54.
// When the result carries NotificationMetadata, its sequence and ICCID are
// stored as an already-accepted notification so a later lower sequence for
// that profile is not forwarded. Profile inventory is unchanged:
// recordProfileDownloadTriggerResult does not invent an ICCID or profileState
// from the installation result.
func recordIndirectProfileInstallation(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	relayService *relay.Relay,
	payload []byte,
	forward *notificationForward,
	logger *slog.Logger,
) error {
	if store == nil || relayService == nil {
		return nil
	}
	root, err := parseRelayTLV(payload)
	if err != nil {
		return nil
	}
	installation := findProfileInstallation(root)
	if installation == nil {
		return nil
	}
	var parsed protocolasn1.ProfileInstallationResult
	if err := parsed.UnmarshalBERTLV(installation); err != nil || parsed.Data == nil || len(parsed.Data.TransactionID) == 0 {
		return nil
	}
	session, ok := relayService.DownloadContext(parsed.Data.TransactionID)
	if !ok || session.EID == "" {
		return nil
	}
	if raw, err := installation.MarshalBinary(); err == nil {
		if noteErr := noteRelayedInstallation(ctx, store, tenantID, session.EID, raw, logger); noteErr != nil && logger != nil {
			logger.Warn("record relayed installation sequence", "eid", session.EID, "error", noteErr)
		}
		if forward != nil {
			forward.kickNext(ctx, session.EID, notificationICCID(raw))
		}
	}
	if len(session.EimTransactionID) == 0 {
		return nil
	}
	result := &protocolasn1.ProfileDownloadTriggerResult{
		EimTransactionID:       cloneBytes(session.EimTransactionID),
		ProfileInstallationRaw: installation.Clone(),
	}
	tlv, err := result.MarshalBERTLV()
	if err != nil {
		return err
	}
	encoded, err := tlv.MarshalBinary()
	if err != nil {
		return err
	}
	_, err = recordProfileDownloadTriggerResult(ctx, store, tenantID, session.EID, tlv, encoded)
	return err
}

func findProfileInstallation(tlv *bertlv.TLV) *bertlv.TLV {
	if tlv == nil {
		return nil
	}
	if tlv.Tag.Equal(tagProfileInstall) {
		return tlv
	}
	for _, child := range tlv.Children {
		if found := findProfileInstallation(child); found != nil {
			return found
		}
	}
	return nil
}

func recordProfileDownloadTriggerResult(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	tlv *bertlv.TLV,
	payload []byte,
) (*protocolasn1.EimAcknowledgements, error) {
	var result protocolasn1.ProfileDownloadTriggerResult
	if err := result.UnmarshalBERTLV(tlv); err != nil {
		return nil, err
	}
	operation, ok, err := pendingProfileDownloadTrigger(ctx, store, tenantID, eid, result.EimTransactionID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, storage.ErrNotFound
	}
	status := storage.OperationDone
	if result.Error != nil || result.ProfileInstallationSucceeded != nil && !*result.ProfileInstallationSucceeded {
		status = storage.OperationFailed
	}
	if err := store.RecordEUICCPackageResult(ctx, tenantID, storage.EUICCPackageResult{
		EID:            eid,
		OperationID:    operation.ID,
		SequenceNumber: operation.SequenceNumber,
		Status:         status,
		Payload:        cloneBytes(payload),
	}); err != nil {
		return nil, err
	}
	// Profile state is not derived from the trigger. The activation code's
	// matching ID is only sometimes an ICCID, and SGP.22 section 3.1.3 installs
	// a downloaded profile disabled, so anything synthesised here would invent a
	// profile the eUICC does not hold. The first ProfileInfoListResponse (PSMO
	// listProfileInfo or an IpaEuiccDataResponse refresh) carries the real ICCID
	// and profileState and populates the inventory.
	return &protocolasn1.EimAcknowledgements{
		SequenceNumbers: []protocolasn1.SequenceNumber{protocolasn1.SequenceNumber(operation.SequenceNumber)},
	}, nil
}

func pendingProfileDownloadTrigger(
	ctx context.Context,
	store storage.Store,
	tenantID storage.TenantID,
	eid string,
	transactionID []byte,
) (storage.Operation, bool, error) {
	operations, err := store.FetchPendingOperations(ctx, tenantID, eid, 100)
	if err != nil {
		return storage.Operation{}, false, err
	}
	for _, operation := range operations {
		if operation.Kind != storage.OperationProfileDownloadTrigger {
			continue
		}
		var request protocolasn1.ProfileDownloadTriggerRequest
		if err := protocolasn1.Decode(operation.Payload, &request); err != nil {
			return storage.Operation{}, false, err
		}
		if bytes.Equal(request.EimTransactionID, transactionID) {
			return operation, true, nil
		}
	}
	return storage.Operation{}, false, nil
}

func packageResultAckSequences(result *protocolasn1.EuiccPackageResult) []protocolasn1.SequenceNumber {
	// EimAcknowledgements carry eUICC-side sequence numbers so the IPA can
	// delete processed package results / notifications. Do not ACK the eIM
	// operations.sequence_number here.
	if result == nil || result.Kind != protocolasn1.EuiccPackageResultOK || result.Signed == nil {
		return nil
	}
	if result.Signed.Data.SeqNumber == 0 {
		return nil
	}
	return []protocolasn1.SequenceNumber{protocolasn1.SequenceNumber(result.Signed.Data.SeqNumber)}
}

func resultStatus(result *protocolasn1.EuiccPackageResult) storage.OperationStatus {
	if result == nil || result.Kind != protocolasn1.EuiccPackageResultOK || result.Signed == nil {
		return storage.OperationFailed
	}
	for _, item := range result.Signed.Data.Results {
		if item.Raw == nil {
			continue
		}
		value, err := integerValue(item.Raw)
		if err == nil && value != 0 {
			return storage.OperationFailed
		}
	}
	return storage.OperationDone
}

func resultStatusForOperation(operation storage.Operation, result *protocolasn1.EuiccPackageResult) (storage.OperationStatus, error) {
	if operation.Kind != storage.OperationEuiccPackage || result == nil || result.Kind != protocolasn1.EuiccPackageResultOK || result.Signed == nil {
		return resultStatus(result), nil
	}
	var request protocolasn1.EuiccPackageRequest
	if err := protocolasn1.Decode(operation.Payload, &request); err != nil {
		return storage.OperationFailed, err
	}
	parsed, err := euiccpkg.ParseOperationResult(request.EuiccPackageSigned.EuiccPackage, result.Signed.Data.Results)
	if errors.Is(err, euiccpkg.ErrResultNotFound) {
		// The eUICC answered and moved its counter; an arm we cannot name is a
		// failed operation, not a message to reject.
		return storage.OperationFailed, nil
	}
	if err != nil {
		return storage.OperationFailed, err
	}
	if parsed.OK {
		return storage.OperationDone, nil
	}
	return storage.OperationFailed, nil
}

func getEimPackageErrorResponse(code protocolasn1.EimPackageResultErrorCode) (Response, error) {
	return responseFromMarshaler(&protocolasn1.GetEimPackageResponse{
		Kind:  protocolasn1.GetEimPackageError,
		Error: &code,
	})
}

func provideResultEmptyResponse() (Response, error) {
	return responseFromMarshaler(&protocolasn1.ProvideEimPackageResultResponse{
		Kind: protocolasn1.ProvideResultResponseEmpty,
	})
}

func provideResultAckResponse(ack *protocolasn1.EimAcknowledgements) (Response, error) {
	if ack == nil {
		ack = &protocolasn1.EimAcknowledgements{}
	}
	return responseFromMarshaler(&protocolasn1.ProvideEimPackageResultResponse{
		Kind:             protocolasn1.ProvideResultResponseAcknowledgements,
		Acknowledgements: ack,
	})
}

func provideResultErrorResponse(code protocolasn1.EimPackageResultErrorCode) (Response, error) {
	return responseFromMarshaler(&protocolasn1.ProvideEimPackageResultResponse{
		Kind:  protocolasn1.ProvideResultResponseError,
		Error: &code,
	})
}

func transferAckResponse(ack *protocolasn1.EimAcknowledgements) (Response, error) {
	if ack == nil {
		ack = &protocolasn1.EimAcknowledgements{}
	}
	return responseFromMarshaler(&protocolasn1.TransferEimPackageRequest{
		Kind:                protocolasn1.TransferEimAcknowledgements,
		EimAcknowledgements: ack,
	})
}

func responseFromMarshaler(value protocolasn1.Marshaler) (Response, error) {
	tlv, err := value.MarshalBERTLV()
	if err != nil {
		return Response{}, err
	}
	return Response{Message: protocolasn1.ESipaMessageFromEimToIpa{Raw: tlv}}, nil
}

func eidKey(eid []byte) (string, *protocolasn1.EimPackageResultErrorCode) {
	switch len(eid) {
	case 0:
		code := getEimPackageErrorMissingEID
		return "", &code
	case 16:
		return hex.EncodeToString(eid), nil
	default:
		code := getEimPackageErrorInvalidEID
		return "", &code
	}
}

func ensureDeviceKnown(ctx context.Context, store storage.Store, tenantID storage.TenantID, eid string) error {
	_, err := store.ListProfileStates(ctx, tenantID, eid)
	return err
}

func parseOneTLV(data []byte) (*bertlv.TLV, error) {
	if len(data) == 0 {
		return nil, errors.New("esipa: empty BER-TLV input")
	}
	reader := bytes.NewReader(data)
	tlv := new(bertlv.TLV)
	n, err := tlv.ReadFrom(reader)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("esipa: truncated BER-TLV input: %w", err)
		}
		return nil, err
	}
	if n != int64(len(data)) || reader.Len() != 0 {
		return nil, errors.New("esipa: trailing data after BER-TLV object")
	}
	return tlv, nil
}

func integerValue(tlv *bertlv.TLV) (int64, error) {
	var value int64
	if err := tlv.UnmarshalValue(primitive.UnmarshalInt(&value)); err != nil {
		return 0, err
	}
	return value, nil
}

func cloneBytes(value []byte) []byte {
	if value == nil {
		return nil
	}
	out := make([]byte, len(value))
	copy(out, value)
	return out
}
