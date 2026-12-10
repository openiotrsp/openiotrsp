package esipa

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/damonto/euicc-go/bertlv"
	protocolasn1 "github.com/openiotrsp/openiotrsp/asn1"
	"github.com/openiotrsp/openiotrsp/relay"
	"github.com/openiotrsp/openiotrsp/storage"
)

const (
	defaultNotificationRetry       = time.Second
	maxNotificationRetry           = 5 * time.Minute
	maxForwardErrorRunes           = 500
	maxNotificationForwardAttempts = 8
	iccidOctets                    = 10
)

// ErrNotificationForwardUnconfigured is returned when a stored notification
// cannot be forwarded because this handler has no relay.
var ErrNotificationForwardUnconfigured = errors.New("esipa: notification forward is not configured")

// ErrNotificationLocalAddress is returned when the notification address is
// this eIM. Forwarding it would loop.
var ErrNotificationLocalAddress = errors.New("esipa: notification address is this eIM")

// ErrNotificationStaleSequence is returned when the sequence number is lower
// than one already delivered for the same EID and ICCID.
var ErrNotificationStaleSequence = errors.New("esipa: notification sequence is older than one already forwarded for this profile")

// errMissingNotificationCertificates means a compact other-signed notification
// cannot be restored to SGP.22 OtherSignedNotification. It is not sent.
var errMissingNotificationCertificates = errors.New("esipa: compact other signed notification missing eUICC or EUM certificate")

// notificationForward delivers stored pending notifications to an external
// notification receiver. SGP.32 v1.3 §3.7 step 2b and §5.7.4 require that
// delivery. The IPA is acknowledged before this work runs. One profile is
// delivered in sequence-number order. A DNS failure or an HTTP 4xx stops;
// other failures are retried up to maxNotificationForwardAttempts.
type notificationForward struct {
	store     storage.Store
	tenantID  storage.TenantID
	relay     *relay.Relay
	local     []string
	retryBase time.Duration
	logger    *slog.Logger
	baseCtx   context.Context
	binding   func(context.Context, NotificationForwardInfo) relay.NotificationBinding

	mu       sync.Mutex
	inflight map[string]struct{}
}

// Start binds the shutdown context used by notification delivery. It does not
// read or send notifications that are already stored. Call it once the relay
// and LocalNotificationAddresses are set. A handler without a relay returns
// without doing work.
func (h *Handler) Start(ctx context.Context) {
	if h == nil || h.Relay == nil || h.Store == nil {
		return
	}
	if ctx != nil {
		h.forwardMu.Lock()
		if h.forwardState == nil {
			h.forwardCtx = ctx
		}
		h.forwardMu.Unlock()
	}
	h.notificationForwarder()
}

// ForwardStoredNotification arms delivery of one stored notification. A
// sequence the receiver has already accepted is left in place and queued is
// false. A lower sequence for the same EID and ICCID is sent first. Rows
// stored before forwarding existed stay untouched until this is called for
// that sequence.
func (h *Handler) ForwardStoredNotification(ctx context.Context, eid string, sequence int64) (queued bool, err error) {
	if h == nil || h.Relay == nil || h.Store == nil {
		return false, ErrNotificationForwardUnconfigured
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return h.notificationForwarder().forwardOne(ctx, eid, sequence)
}

func (h *Handler) notificationForwarder() *notificationForward {
	if h == nil || h.Relay == nil || h.Store == nil {
		return nil
	}
	h.forwardMu.Lock()
	defer h.forwardMu.Unlock()
	if h.forwardState != nil {
		return h.forwardState
	}
	ctx := h.forwardCtx
	if ctx == nil {
		ctx = context.Background()
	}
	h.forwardState = &notificationForward{
		store:     h.Store,
		tenantID:  h.TenantID,
		relay:     h.Relay,
		local:     append([]string(nil), h.LocalNotificationAddresses...),
		retryBase: h.notificationRetryBase,
		logger:    h.Logger,
		baseCtx:   ctx,
		binding:   h.NotificationBinding,
		inflight:  map[string]struct{}{},
	}
	return h.forwardState
}

// NotificationForwardInfo identifies one stored notification about to be
// sent to its SM-DP+. ICCID is lowercase hex and empty when the notification
// metadata carries none. Kind is the stored notification kind, for example
// "delete".
type NotificationForwardInfo struct {
	EID            string
	SequenceNumber int64
	Kind           string
	ICCID          string
	SMDPAddress    string
}

// selectBinding returns the binding for one delivery attempt of notification.
// A panic in the hook is recovered and the attempt uses ASN.1.
func (f *notificationForward) selectBinding(ctx context.Context, notification storage.Notification) (binding relay.NotificationBinding) {
	if f.binding == nil {
		return relay.NotificationBindingASN1
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			logger := f.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Error("notification binding hook panicked",
				"eid", notification.EID,
				"seq_number", notification.SequenceNumber,
				"panic", fmt.Sprint(recovered),
			)
			binding = relay.NotificationBindingASN1
		}
	}()
	binding = f.binding(ctx, NotificationForwardInfo{
		EID:            notification.EID,
		SequenceNumber: notification.SequenceNumber,
		Kind:           notification.Kind,
		ICCID:          notificationICCID(notification.Payload),
		SMDPAddress:    pendingNotificationAddress(notification.Payload),
	})
	if binding == relay.NotificationBindingJSON {
		return relay.NotificationBindingJSON
	}
	return relay.NotificationBindingASN1
}

func (f *notificationForward) prepare(notification storage.Notification) storage.Notification {
	if f == nil {
		return notification
	}
	notification.ForwardChecked = true
	notification.ForwardRequired = notificationNeedsForward(f.local, notification.Payload)
	return notification
}

func (f *notificationForward) schedule(notifications []storage.Notification) {
	if f == nil {
		return
	}
	ctx := f.baseCtx
	if ctx == nil {
		ctx = context.Background()
	}
	seen := map[string]struct{}{}
	for _, notification := range notifications {
		if !notification.ForwardRequired || notification.ForwardedAt != nil {
			continue
		}
		iccid := notificationICCID(notification.Payload)
		key := notification.EID + "\x00" + iccid
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		f.kickNext(ctx, notification.EID, iccid)
	}
}

func (f *notificationForward) forwardOne(ctx context.Context, eid string, sequence int64) (bool, error) {
	items, err := f.store.ListNotifications(ctx, f.tenantID, eid)
	if err != nil {
		return false, err
	}
	var found *storage.Notification
	for i := range items {
		if items[i].SequenceNumber == sequence {
			found = &items[i]
			break
		}
	}
	if found == nil {
		return false, storage.ErrNotFound
	}
	if found.ForwardedAt != nil {
		return false, nil
	}
	if !notificationNeedsForward(f.local, found.Payload) {
		return false, ErrNotificationLocalAddress
	}
	iccid := notificationICCID(found.Payload)
	if high := forwardedHighWater(items, iccid); sequence < high {
		err := f.store.FinishNotificationForward(ctx, f.tenantID, storage.NotificationForwardUpdate{
			EID:            eid,
			SequenceNumber: sequence,
			Error:          ErrNotificationStaleSequence.Error(),
		})
		if errors.Is(err, storage.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		f.logSkipped(*found, high)
		return false, ErrNotificationStaleSequence
	}
	if !found.ForwardRequired {
		err := f.store.FinishNotificationForward(ctx, f.tenantID, storage.NotificationForwardUpdate{
			EID:            eid,
			SequenceNumber: sequence,
			Required:       true,
		})
		if errors.Is(err, storage.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
	f.kickNext(ctx, eid, iccid)
	return true, nil
}

func (f *notificationForward) kick(notification storage.Notification) {
	if f == nil || !notification.ForwardRequired || notification.ForwardedAt != nil {
		return
	}
	key := forwardKey(notification)
	f.mu.Lock()
	if _, ok := f.inflight[key]; ok {
		f.mu.Unlock()
		return
	}
	f.inflight[key] = struct{}{}
	f.mu.Unlock()
	go f.deliver(key, notification)
}

func (f *notificationForward) kickNext(ctx context.Context, eid, iccid string) {
	if f == nil || eid == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	items, err := f.store.ListNotifications(ctx, f.tenantID, eid)
	if err != nil {
		return
	}
	if f.profileBusy(eid, iccid, items) {
		return
	}
	var next *storage.Notification
	for i := range items {
		item := items[i]
		if notificationICCID(item.Payload) != iccid || !item.ForwardRequired || item.ForwardedAt != nil {
			continue
		}
		if next == nil || item.SequenceNumber < next.SequenceNumber {
			chosen := item
			next = &chosen
		}
	}
	if next != nil {
		f.kick(*next)
	}
}

func (f *notificationForward) profileBusy(eid, iccid string, items []storage.Notification) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, item := range items {
		if item.EID != eid || notificationICCID(item.Payload) != iccid {
			continue
		}
		if _, ok := f.inflight[forwardKey(item)]; ok {
			return true
		}
	}
	return false
}

func (f *notificationForward) deliver(key string, notification storage.Notification) {
	ctx := f.baseCtx
	if ctx == nil {
		ctx = context.Background()
	}
	iccid := notificationICCID(notification.Payload)
	defer func() {
		f.clear(key)
		if ctx.Err() == nil {
			f.kickNext(ctx, notification.EID, iccid)
		}
	}()
	sent := false
	attempts := notification.ForwardAttempts
	binding := relay.NotificationBindingASN1
	for {
		if ctx.Err() != nil {
			return
		}
		current, err := f.reload(ctx, notification)
		if errors.Is(err, storage.ErrNotFound) {
			return
		}
		if err != nil {
			f.warn("reload notification", notification.EID, notification.SequenceNumber, err)
			if !f.sleep(ctx, f.delay(attempts+1)) {
				return
			}
			continue
		}
		if current.ForwardedAt != nil || !current.ForwardRequired {
			return
		}
		notification = current
		iccid = notificationICCID(notification.Payload)
		attempts = notification.ForwardAttempts
		items, err := f.store.ListNotifications(ctx, f.tenantID, notification.EID)
		if err != nil {
			f.warn("list notifications", notification.EID, notification.SequenceNumber, err)
			if !f.sleep(ctx, f.delay(attempts+1)) {
				return
			}
			continue
		}
		if high := forwardedHighWater(items, iccid); notification.SequenceNumber < high {
			err := f.store.FinishNotificationForward(context.WithoutCancel(ctx), f.tenantID, storage.NotificationForwardUpdate{
				EID:            notification.EID,
				SequenceNumber: notification.SequenceNumber,
				Error:          ErrNotificationStaleSequence.Error(),
			})
			if err != nil && !errors.Is(err, storage.ErrNotFound) {
				f.warn("record stale notification", notification.EID, notification.SequenceNumber, err)
				if !f.sleep(ctx, f.delay(attempts+1)) {
					return
				}
				continue
			}
			f.logSkipped(notification, high)
			return
		}
		if earlierPending(items, iccid, notification.SequenceNumber) {
			return
		}
		if !sent {
			body, err := f.es9HandleNotificationBody(ctx, notification)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				f.recordFailure(ctx, notification, err, true)
				return
			}
			binding = f.selectBinding(ctx, notification)
			response, err := f.relay.HandleNotification(relay.WithNotificationBinding(ctx, binding), body)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				f.logNonCompliantReply(notification, binding, relay.NotificationReplyFromError(err), false)
				permanent := permanentForwardError(err) || attempts+1 >= maxNotificationForwardAttempts
				f.recordFailure(ctx, notification, err, permanent)
				if permanent || !f.sleep(ctx, f.delay(attempts+1)) {
					return
				}
				continue
			}
			f.logNonCompliantReply(notification, binding, response.NonCompliantReply, true)
			sent = true
		}
		err = f.store.FinishNotificationForward(context.WithoutCancel(ctx), f.tenantID, storage.NotificationForwardUpdate{
			EID:            notification.EID,
			SequenceNumber: notification.SequenceNumber,
			Required:       true,
			Accepted:       true,
		})
		if err == nil {
			if f.logger != nil {
				f.logger.Info("forwarded notification",
					"eid", notification.EID,
					"seq_number", notification.SequenceNumber,
					"address", pendingNotificationAddress(notification.Payload),
					"binding", string(binding),
				)
			}
			return
		}
		if errors.Is(err, storage.ErrNotFound) {
			return
		}
		f.warn("record notification forward", notification.EID, notification.SequenceNumber, err)
		if !f.sleep(ctx, f.delay(attempts+1)) {
			return
		}
	}
}

func (f *notificationForward) recordFailure(ctx context.Context, notification storage.Notification, cause error, permanent bool) {
	attempts := notification.ForwardAttempts + 1
	update := storage.NotificationForwardUpdate{
		EID:            notification.EID,
		SequenceNumber: notification.SequenceNumber,
		Required:       !permanent,
		Error:          forwardErrorText(cause),
	}
	if !permanent {
		update.NextAttempt = time.Now().Add(f.delay(attempts))
	}
	err := f.store.FinishNotificationForward(context.WithoutCancel(ctx), f.tenantID, update)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		f.warn("record notification forward error", notification.EID, notification.SequenceNumber, err)
	}
	if permanent {
		f.logStopped(notification, cause, attempts)
		return
	}
	f.warn("notification forward failed", notification.EID, notification.SequenceNumber, cause)
}

func (f *notificationForward) reload(ctx context.Context, notification storage.Notification) (storage.Notification, error) {
	items, err := f.store.ListNotifications(ctx, f.tenantID, notification.EID)
	if err != nil {
		return storage.Notification{}, err
	}
	for _, item := range items {
		if item.SequenceNumber == notification.SequenceNumber {
			return item, nil
		}
	}
	return storage.Notification{}, storage.ErrNotFound
}

func (f *notificationForward) sleep(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (f *notificationForward) delay(attempt int) time.Duration {
	base := f.retryBase
	if base <= 0 {
		base = defaultNotificationRetry
	}
	if attempt < 1 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 8 {
		shift = 8
	}
	delay := base << shift
	limit := maxNotificationRetry
	if base < time.Second {
		scaled := base * 256
		if scaled < limit {
			limit = scaled
		}
	}
	if delay <= 0 || delay > limit {
		return limit
	}
	return delay
}

func (f *notificationForward) clear(key string) {
	f.mu.Lock()
	delete(f.inflight, key)
	f.mu.Unlock()
}

func (f *notificationForward) warn(message, eid string, sequence int64, err error) {
	if f == nil || f.logger == nil || err == nil {
		return
	}
	attrs := []any{"error", err}
	if eid != "" {
		attrs = append(attrs, "eid", eid, "seq_number", sequence)
	}
	f.logger.Warn(message, attrs...)
}

func (f *notificationForward) logStopped(notification storage.Notification, cause error, attempts int) {
	if f == nil || f.logger == nil {
		return
	}
	f.logger.Error("notification forward stopped",
		"eid", notification.EID,
		"seq_number", notification.SequenceNumber,
		"address", pendingNotificationAddress(notification.Payload),
		"attempts", attempts,
		"error", cause,
	)
}

func (f *notificationForward) logNonCompliantReply(notification storage.Notification, binding relay.NotificationBinding, reply *relay.NotificationReply, delivered bool) {
	if f == nil {
		return
	}
	logNotificationReply(f.logger, reply, delivered,
		"eid", notification.EID,
		"seq_number", notification.SequenceNumber,
		"address", pendingNotificationAddress(notification.Payload),
		"binding", string(binding),
	)
}

// logNotificationReply records an SM-DP+ HandleNotification reply that was not
// the empty HTTP 204 SGP.22 §6.3 requires, as per-SM-DP+ evidence. delivered
// reports whether the notification was accepted despite that reply.
func logNotificationReply(logger *slog.Logger, reply *relay.NotificationReply, delivered bool, attrs ...any) {
	if reply == nil {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Warn("SM-DP+ notification reply is not an empty 204", append(attrs,
		"delivered", delivered,
		"http_status", reply.HTTPStatus,
		"execution_status", reply.ExecutionStatus,
		"subject_code", reply.SubjectCode,
		"reason_code", reply.ReasonCode,
	)...)
}

func (f *notificationForward) logSkipped(notification storage.Notification, high int64) {
	if f == nil || f.logger == nil {
		return
	}
	f.logger.Warn("notification forward skipped",
		"eid", notification.EID,
		"seq_number", notification.SequenceNumber,
		"forwarded_seq", high,
		"iccid", notificationICCID(notification.Payload),
		"error", ErrNotificationStaleSequence,
	)
}

func forwardKey(notification storage.Notification) string {
	return notification.EID + "/" + strconv.FormatInt(notification.SequenceNumber, 10)
}

func notificationNeedsForward(local []string, payload []byte) bool {
	address := pendingNotificationAddress(payload)
	if address == "" {
		return false
	}
	return !isLocalNotificationAddress(local, address)
}

func pendingNotificationAddress(payload []byte) string {
	tlv, err := parseOneTLV(payload)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(firstUTF8String(tlv))
}

func firstUTF8String(tlv *bertlv.TLV) string {
	if tlv == nil {
		return ""
	}
	if tlv.Tag.Equal(bertlv.Universal.Primitive(12)) && len(tlv.Value) > 0 {
		return string(tlv.Value)
	}
	for _, child := range tlv.Children {
		if value := firstUTF8String(child); value != "" {
			return value
		}
	}
	return ""
}

func isLocalNotificationAddress(local []string, address string) bool {
	address = normalizeNotificationHost(address)
	if address == "" {
		return false
	}
	for _, item := range local {
		if normalizeNotificationHost(item) == address {
			return true
		}
	}
	return false
}

func normalizeNotificationHost(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "https://")
	value = strings.TrimPrefix(value, "http://")
	if slash := strings.IndexByte(value, '/'); slash >= 0 {
		value = value[:slash]
	}
	value = strings.TrimRight(value, ".")
	return strings.ToLower(value)
}

// es9HandleNotificationBody builds the ES9+ HandleNotification body, tag BF3D.
// The ESipa pendingNotification [0] arm is not included. A compact
// other-signed notification is expanded to SGP.22 OtherSignedNotification
// first: NotificationMetadata and the eUICC signature are copied byte for
// byte, and the eUICC and EUM certificates are appended. The stored payload
// is not modified.
func (f *notificationForward) es9HandleNotificationBody(ctx context.Context, notification storage.Notification) ([]byte, error) {
	root, n, err := readRawTLV(notification.Payload)
	if err != nil {
		return nil, err
	}
	if n != len(notification.Payload) {
		return nil, errors.New("esipa: trailing data after notification")
	}
	pending, strippedList, err := unwrapPendingNotification(root)
	if err != nil {
		return nil, err
	}
	if pending.tag.Equal(bertlv.ContextSpecific.Constructed(1)) {
		expanded, err := f.expandCompactOtherSigned(ctx, notification.EID, pending)
		if err != nil {
			return nil, err
		}
		return encodeTLV(tagHandleNotify, expanded)
	}
	if root.tag.Equal(tagHandleNotify) && !strippedList {
		return cloneBytes(notification.Payload), nil
	}
	return encodeTLV(tagHandleNotify, pending.raw)
}

// unwrapPendingNotification removes an outer HandleNotification BF3D and an
// ESipa pendingNotification [0] wrapper when each contains one child.
func unwrapPendingNotification(root rawTLV) (rawTLV, bool, error) {
	current := root
	strippedList := false
	for current.tag.Equal(tagHandleNotify) || current.tag.Equal(tagNotificationList) {
		children, err := readRawTLVs(current.value)
		if err != nil {
			return rawTLV{}, false, err
		}
		if len(children) != 1 {
			return current, strippedList, nil
		}
		if current.tag.Equal(tagNotificationList) {
			strippedList = true
		}
		current = children[0]
	}
	return current, strippedList, nil
}

// expandCompactOtherSigned rebuilds SGP.22 OtherSignedNotification from
// SGP.32 CompactOtherSignedNotification. BF2F and 5F37 are the original
// bytes. eidValue and euiccCiPKIdentifierToBeUsed are omitted. Certificates
// on the IPA message win; the rest come from stored eUICC state.
//
// The ES9+ CHOICE arm is a universal SEQUENCE (30), not context [1] (A1).
// SGP.22 v2.7 Annex H tags profileInstallationResult as [55], so ITU-T X.680
// (02/2021) §29.2 does not apply automatic tagging to PendingNotification.
// SGP.22 v2.7 §6.6.2.4 carries it inside HandleNotification (BF3D).
func (f *notificationForward) expandCompactOtherSigned(ctx context.Context, eid string, compact rawTLV) ([]byte, error) {
	children, err := readRawTLVs(compact.value)
	if err != nil {
		return nil, err
	}
	var meta, signature rawTLV
	var euicc, eum []byte
	var sequenceCerts [][]byte
	for _, child := range children {
		switch {
		case child.tag.Equal(tagNotificationMeta):
			meta = child
		case child.tag.Equal(tagSignature):
			signature = child
		case child.tag.Equal(bertlv.ContextSpecific.Constructed(6)):
			euicc, err = otherSignedCertificate(child.raw)
			if err != nil {
				return nil, err
			}
		case child.tag.Equal(bertlv.ContextSpecific.Constructed(5)):
			eum, err = otherSignedCertificate(child.raw)
			if err != nil {
				return nil, err
			}
		case child.tag.Equal(tagSequence):
			sequenceCerts = append(sequenceCerts, child.raw)
		}
	}
	if len(meta.raw) == 0 || len(signature.raw) == 0 {
		return nil, errors.New("esipa: compact other signed notification is incomplete")
	}
	for _, cert := range sequenceCerts {
		switch {
		case len(euicc) == 0:
			euicc = cert
		case len(eum) == 0:
			eum = cert
		}
	}
	if len(euicc) == 0 || len(eum) == 0 {
		storedEUICC, storedEUM, err := f.notificationCertificates(ctx, eid)
		if err != nil {
			return nil, err
		}
		if len(euicc) == 0 {
			euicc = storedEUICC
		}
		if len(eum) == 0 {
			eum = storedEUM
		}
	}
	if len(euicc) == 0 || len(eum) == 0 {
		return nil, errMissingNotificationCertificates
	}
	content := make([]byte, 0, len(meta.raw)+len(signature.raw)+len(euicc)+len(eum))
	content = append(content, meta.raw...)
	content = append(content, signature.raw...)
	content = append(content, euicc...)
	content = append(content, eum...)
	return encodeTLV(tagSequence, content)
}

func (f *notificationForward) notificationCertificates(ctx context.Context, eid string) ([]byte, []byte, error) {
	if f == nil || f.store == nil || eid == "" {
		return nil, nil, errMissingNotificationCertificates
	}
	state, err := f.store.GetEUICCState(ctx, f.tenantID, eid)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil, errMissingNotificationCertificates
		}
		return nil, nil, err
	}
	euicc, euiccErr := otherSignedCertificate(state.EUICCCertificate)
	eum, eumErr := otherSignedCertificate(state.EUMCertificate)
	if euiccErr != nil && eumErr != nil {
		return nil, nil, errMissingNotificationCertificates
	}
	return euicc, eum, nil
}

// otherSignedCertificate returns one SGP.22 Certificate TLV. stored is either
// that Certificate or an A5/A6 wrapper from eUICC state.
func otherSignedCertificate(stored []byte) ([]byte, error) {
	if len(stored) == 0 {
		return nil, errMissingNotificationCertificates
	}
	wrapper, err := parseRelayTLV(stored)
	if err != nil {
		return nil, errMissingNotificationCertificates
	}
	if wrapper.Tag.Equal(tagSequence) {
		return wrapper.MarshalBinary()
	}
	der, err := protocolasn1.CertificateDERFromTagged(wrapper)
	if err != nil {
		return nil, errMissingNotificationCertificates
	}
	cert, err := parseRelayTLV(der)
	if err != nil || !cert.Tag.Equal(tagSequence) {
		return nil, errMissingNotificationCertificates
	}
	return cert.MarshalBinary()
}

func forwardErrorText(err error) string {
	if err == nil {
		return "notification forward failed"
	}
	text := err.Error()
	if text == "" {
		return "notification forward failed"
	}
	runes := []rune(text)
	if len(runes) > maxForwardErrorRunes {
		return string(runes[:maxForwardErrorRunes])
	}
	return text
}

func permanentForwardError(err error) bool {
	var status *relay.StatusError
	if errors.As(err, &status) {
		return status.StatusCode >= 400 && status.StatusCode < 500
	}
	var dns *net.DNSError
	return errors.As(err, &dns)
}

func earlierPending(items []storage.Notification, iccid string, sequence int64) bool {
	for _, item := range items {
		if notificationICCID(item.Payload) != iccid || item.SequenceNumber >= sequence {
			continue
		}
		if item.ForwardRequired && item.ForwardedAt == nil {
			return true
		}
	}
	return false
}

func forwardedHighWater(items []storage.Notification, iccid string) int64 {
	var high int64
	for _, item := range items {
		if item.ForwardedAt == nil || notificationICCID(item.Payload) != iccid {
			continue
		}
		if item.SequenceNumber > high {
			high = item.SequenceNumber
		}
	}
	return high
}

// notificationICCID is the SGP.22 Iccid inside NotificationMetadata, tag 5A
// and ten octets. The same tag with sixteen octets is an EID and is ignored.
func notificationICCID(payload []byte) string {
	tlv, err := parseOneTLV(payload)
	if err != nil {
		return ""
	}
	meta := notificationMetadataTLV(tlv)
	if meta == nil {
		return ""
	}
	for _, child := range meta.Children {
		if child.Tag.Equal(tagEID) && len(child.Value) == iccidOctets {
			return hex.EncodeToString(child.Value)
		}
	}
	return ""
}

func notificationMetadataTLV(tlv *bertlv.TLV) *bertlv.TLV {
	if tlv == nil {
		return nil
	}
	if tlv.Tag.Equal(tagNotificationMeta) {
		return tlv
	}
	for _, child := range tlv.Children {
		if found := notificationMetadataTLV(child); found != nil {
			return found
		}
	}
	return nil
}

// noteRelayedInstallation records a profile installation result that ES9+ has
// already accepted. The row is the high-water sequence for that EID and ICCID.
// A missing sequence is skipped. Store errors are returned so the caller can
// log them; the IPA response does not depend on this write.
func noteRelayedInstallation(ctx context.Context, store storage.Store, tenantID storage.TenantID, eid string, installation []byte, logger *slog.Logger) error {
	if store == nil || eid == "" || len(installation) == 0 {
		return nil
	}
	tlv, err := parseOneTLV(installation)
	if err != nil {
		return nil
	}
	meta := notificationMetadataTLV(tlv)
	if meta == nil {
		return nil
	}
	var parsed protocolasn1.NotificationMetadata
	if err := parsed.UnmarshalBERTLV(meta); err != nil || parsed.SequenceNumber <= 0 {
		return nil
	}
	kind := parsed.Kind()
	if kind == "" {
		kind = "install"
	}
	now := time.Now().UTC()
	if err := store.StoreNotification(ctx, tenantID, storage.Notification{
		EID:             eid,
		SequenceNumber:  parsed.SequenceNumber,
		Kind:            kind,
		Payload:         cloneBytes(installation),
		ForwardChecked:  true,
		ForwardRequired: true,
		ForwardedAt:     &now,
	}); err != nil {
		return err
	}
	if notificationICCID(installation) == "" && logger != nil {
		logger.Warn("relayed installation result has no ICCID",
			"eid", eid,
			"seq_number", parsed.SequenceNumber,
		)
	}
	return nil
}
