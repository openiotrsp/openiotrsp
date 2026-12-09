package esipa

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/damonto/euicc-go/bertlv"
	protocolasn1 "github.com/openiotrsp/openiotrsp/asn1"
	"github.com/openiotrsp/openiotrsp/relay"
	"github.com/openiotrsp/openiotrsp/storage"
	"github.com/openiotrsp/openiotrsp/storage/memory"
)

const deleteNotificationAddress = "tlt.prod.ondemandconnectivity.com"

func TestForwardDeleteNotificationToSMDP(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0x71)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, 41, deleteNotificationAddress)
	transport := notificationTransport()
	handler := newForwardHandler(store, transport, nil)

	response := handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	assertEmptyNotification(t, response)
	assertStoredDelete(t, ctx, store, eidKey, 41)
	waitNotificationCalls(t, transport, 1)
	posted := lastNotificationCall(t, transport)
	if posted.endpoint != relay.EndpointHandleNotification {
		t.Fatalf("endpoint = %s, want %s", posted.endpoint, relay.EndpointHandleNotification)
	}
	if posted.address != deleteNotificationAddress {
		t.Fatalf("SM-DP+ address = %q, want %s", posted.address, deleteNotificationAddress)
	}
	want := marshalTLV(t, bertlv.NewChildren(tagHandleNotify, pending))
	if !bytes.Equal(posted.payload, want) {
		t.Fatalf("ES9+ body = %x, want BF3D { pending } %x", posted.payload, want)
	}
	if bytes.Equal(posted.payload, marshalTLV(t, esipaNotification(pending))) {
		t.Fatal("ES9+ body kept the ESipa pendingNotification CHOICE tag")
	}
	waitForwarded(t, ctx, store, eidKey, 41)

	handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	time.Sleep(150 * time.Millisecond)
	if calls := notificationCalls(transport); calls != 1 {
		t.Fatalf("ES9+ HandleNotification calls after redelivery = %d, want 1", calls)
	}
}

func TestForwardCompactOtherSignedNotificationExpandsCertificates(t *testing.T) {
	t.Parallel()

	for i, kind := range []string{"delete", "enable", "disable"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			store := memory.New()
			eid := testEID(byte(0xA0 + i))
			eidKey := hex.EncodeToString(eid)
			registerForwardDevice(t, ctx, store, eidKey)
			euiccDER, eumDER := storeForwardCertificates(t, ctx, store, eidKey)
			iccid := bytes.Repeat([]byte{0x98}, 10)
			pending := compactOtherSignedNotification(t, eid, int64(180+i), kind, deleteNotificationAddress, iccid,
				bertlv.NewValue(tagOctetString, []byte{0x99}),
			)
			compact := marshalTLV(t, pending)
			transport := notificationTransport()
			handler := newForwardHandler(store, transport, nil)

			response := handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
			assertEmptyNotification(t, response)
			waitNotificationCalls(t, transport, 1)
			posted := lastNotificationCall(t, transport)
			if posted.address != deleteNotificationAddress {
				t.Fatalf("SM-DP+ address = %q, want %s", posted.address, deleteNotificationAddress)
			}
			assertExpandedOtherSigned(t, posted.payload, compact, euiccDER, eumDER)
			notifications, err := store.ListNotifications(ctx, storage.DefaultTenantID, eidKey)
			if err != nil {
				t.Fatal(err)
			}
			if len(notifications) != 1 || notifications[0].Kind != kind || !bytes.Equal(notifications[0].Payload, compact) {
				t.Fatalf("stored notification = %#v, want compact %s payload", notifications, kind)
			}
			waitForwarded(t, ctx, store, eidKey, int64(180+i))
		})
	}
}

func TestForwardCompactOtherSignedKeepsSignedBytes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0xB1)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	euiccDER, eumDER := storeForwardCertificates(t, ctx, store, eidKey)
	meta := longLengthTLV(t, tagNotificationMeta, joinBytes(
		marshalTLV(t, mustTestIntegerTLV(t, bertlv.ContextSpecific.Primitive(0), 179)),
		marshalTLV(t, mustTestBitStringTLV(t, bertlv.ContextSpecific.Primitive(1), notificationEventBits("delete"))),
		marshalTLV(t, bertlv.NewValue(bertlv.Universal.Primitive(12), []byte(deleteNotificationAddress))),
	))
	signature := marshalTLV(t, bertlv.NewValue(tagSignature, bytes.Repeat([]byte{0x5a}, 64)))
	compact, err := encodeTLV(bertlv.ContextSpecific.Constructed(1), joinBytes(
		marshalTLV(t, bertlv.NewValue(tagEID, eid)),
		meta,
		signature,
	))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.StoreNotification(ctx, storage.DefaultTenantID, storage.Notification{
		EID: eidKey, SequenceNumber: 179, Kind: "delete", Payload: compact,
	}); err != nil {
		t.Fatal(err)
	}
	transport := notificationTransport()
	handler := newForwardHandler(store, transport, nil)
	queued, err := handler.ForwardStoredNotification(ctx, eidKey, 179)
	if err != nil || !queued {
		t.Fatalf("ForwardStoredNotification() = %v, %v", queued, err)
	}
	waitNotificationCalls(t, transport, 1)
	posted := lastNotification(t, transport)
	assertExpandedOtherSigned(t, posted, compact, euiccDER, eumDER)
	if !bytes.Contains(posted, meta) || !bytes.Contains(posted, signature) {
		t.Fatal("ES9+ body re-encoded BF2F or 5F37")
	}
	notifications, err := store.ListNotifications(ctx, storage.DefaultTenantID, eidKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(notifications[0].Payload, compact) || notifications[0].ForwardedAt == nil {
		t.Fatalf("stored notification changed or was not accepted: %#v", notifications[0])
	}
}

func TestForwardCompactOtherSignedMissingCertificates(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0xB2)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := compactOtherSignedNotification(t, eid, 181, "delete", deleteNotificationAddress, nil)
	compact := marshalTLV(t, pending)
	transport := notificationTransport()
	handler := newForwardHandler(store, transport, nil)

	response := handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	assertEmptyNotification(t, response)
	waitForwardState(t, ctx, store, eidKey, 181, func(notification storage.Notification) bool {
		return notification.ForwardedAt == nil && !notification.ForwardRequired && strings.Contains(notification.ForwardError, "certificate")
	})
	time.Sleep(80 * time.Millisecond)
	if calls := notificationCalls(transport); calls != 0 {
		t.Fatalf("ES9+ calls = %d, want none without certificates", calls)
	}
	notifications, err := store.ListNotifications(ctx, storage.DefaultTenantID, eidKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(notifications[0].Payload, compact) {
		t.Fatalf("stored payload = %x, want compact %x", notifications[0].Payload, compact)
	}
}

func TestForwardCompactOtherSignedPrefersMessageCertificates(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0xB3)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	storeForwardCertificates(t, ctx, store, eidKey)
	messageEUICC := certificateWrapper(6, 0x31)
	messageEUM := certificateWrapper(5, 0x32)
	pending := compactOtherSignedNotification(t, eid, 182, "delete", deleteNotificationAddress, nil, messageEUICC, messageEUM)
	compact := marshalTLV(t, pending)
	euiccDER, err := otherSignedCertificate(marshalTLV(t, messageEUICC))
	if err != nil {
		t.Fatal(err)
	}
	eumDER, err := otherSignedCertificate(marshalTLV(t, messageEUM))
	if err != nil {
		t.Fatal(err)
	}
	transport := notificationTransport()
	handler := newForwardHandler(store, transport, nil)
	response := handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	assertEmptyNotification(t, response)
	waitNotificationCalls(t, transport, 1)
	assertExpandedOtherSigned(t, lastNotification(t, transport), compact, euiccDER, eumDER)
}

func TestForwardCompactOtherSignedStripsEsipaWrapper(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0xB4)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	euiccDER, eumDER := storeForwardCertificates(t, ctx, store, eidKey)
	pending := compactOtherSignedNotification(t, eid, 183, "enable", deleteNotificationAddress, nil)
	compact := marshalTLV(t, pending)
	list, err := encodeTLV(tagNotificationList, compact)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := encodeTLV(tagHandleNotify, list)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.StoreNotification(ctx, storage.DefaultTenantID, storage.Notification{
		EID: eidKey, SequenceNumber: 183, Kind: "enable", Payload: wrapped,
	}); err != nil {
		t.Fatal(err)
	}
	transport := notificationTransport()
	handler := newForwardHandler(store, transport, nil)
	if queued, err := handler.ForwardStoredNotification(ctx, eidKey, 183); err != nil || !queued {
		t.Fatalf("ForwardStoredNotification() = %v, %v", queued, err)
	}
	waitNotificationCalls(t, transport, 1)
	posted := lastNotification(t, transport)
	assertExpandedOtherSigned(t, posted, compact, euiccDER, eumDER)
	if bytes.Contains(posted, list) {
		t.Fatal("ES9+ body kept the ESipa pendingNotification CHOICE arm")
	}
	notifications, err := store.ListNotifications(ctx, storage.DefaultTenantID, eidKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(notifications[0].Payload, wrapped) {
		t.Fatal("stored payload was rewritten")
	}
}

func TestForwardSkipsNotificationAddressedToEIM(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0x72)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, 42, "openiotrsp.eim")
	transport := notificationTransport()
	handler := newForwardHandler(store, transport, []string{"OpenIoTRSP.EIM."})

	response := handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	assertEmptyNotification(t, response)
	assertStoredDelete(t, ctx, store, eidKey, 42)
	time.Sleep(150 * time.Millisecond)
	if calls := notificationCalls(transport); calls != 0 {
		t.Fatalf("ES9+ HandleNotification calls = %d, want none for this eIM", calls)
	}
	notifications, err := store.ListNotifications(ctx, storage.DefaultTenantID, eidKey)
	if err != nil {
		t.Fatal(err)
	}
	if notifications[0].ForwardRequired || notifications[0].ForwardedAt != nil {
		t.Fatalf("local notification = %#v, want stored without a forward", notifications[0])
	}
}

func TestForwardRetriesWithoutBlockingOrDuplicating(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0x73)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, 43, deleteNotificationAddress)
	var attempts atomic.Int32
	transport := notificationTransport()
	transport.hook = func(_ context.Context, endpoint relay.Endpoint) error {
		if endpoint != relay.EndpointHandleNotification {
			return nil
		}
		if attempts.Add(1) == 1 {
			return errors.New("smdp unavailable")
		}
		return nil
	}
	handler := newForwardHandler(store, transport, nil)
	handler.notificationRetryBase = 20 * time.Millisecond

	response := handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	assertEmptyNotification(t, response)
	waitForwarded(t, ctx, store, eidKey, 43)
	if got := attempts.Load(); got != 2 {
		t.Fatalf("delivery attempts = %d, want 2", got)
	}
	if calls := notificationCalls(transport); calls != 2 {
		t.Fatalf("ES9+ HandleNotification calls = %d, want 2", calls)
	}
	time.Sleep(80 * time.Millisecond)
	if calls := notificationCalls(transport); calls != 2 {
		t.Fatalf("ES9+ HandleNotification calls after success = %d, want 2", calls)
	}
}

func TestForwardDoesNotBlockIPAResponse(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0x74)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, 44, deleteNotificationAddress)
	releaseCh := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(releaseCh) }) }
	t.Cleanup(release)
	transport := notificationTransport()
	transport.hook = func(_ context.Context, endpoint relay.Endpoint) error {
		if endpoint == relay.EndpointHandleNotification {
			<-releaseCh
		}
		return nil
	}
	handler := newForwardHandler(store, transport, nil)
	server := httptest.NewServer(handler.HTTPHandler())
	t.Cleanup(server.Close)

	payload := encode(t, &protocolasn1.ESipaMessageFromIpaToEim{Raw: esipaNotification(pending)})
	done := make(chan *http.Response, 1)
	go func() {
		response, err := server.Client().Post(server.URL+DefaultPath, MediaType, bytes.NewReader(payload))
		if err != nil {
			return
		}
		done <- response
	}()
	select {
	case response := <-done:
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusNoContent || len(body) != 0 {
			t.Fatalf("response = %s body %x, want empty 204 while SM-DP+ is blocked", response.Status, body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("IPA response blocked on ES9+ HandleNotification")
	}
	second, err := server.Client().Post(server.URL+DefaultPath, MediaType, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	secondBody, _ := io.ReadAll(second.Body)
	_ = second.Body.Close()
	if second.StatusCode != http.StatusNoContent || len(secondBody) != 0 {
		t.Fatalf("redelivery = %s body %x, want empty 204", second.Status, secondBody)
	}
	release()
	waitNotificationCalls(t, transport, 1)
	waitForwarded(t, ctx, store, eidKey, 44)
	if calls := notificationCalls(transport); calls != 1 {
		t.Fatalf("ES9+ HandleNotification calls = %d, want 1", calls)
	}
}

func TestForwardNotificationsInsideProvideEimPackageResult(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0x75)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	if _, err := store.EnqueueOperation(ctx, storage.DefaultTenantID, storage.OperationRequest{
		EID:     eidKey,
		Kind:    storage.OperationEuiccPackage,
		Payload: encode(t, samplePSMOEuiccPackageRequest(eid, protocolasn1.PsmoEnable, 3)),
	}); err != nil {
		t.Fatal(err)
	}
	pending := signedDeleteNotification(t, eid, 45, deleteNotificationAddress)
	releaseCh := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(releaseCh) }) }
	t.Cleanup(release)
	transport := notificationTransport()
	transport.hook = func(_ context.Context, endpoint relay.Endpoint) error {
		if endpoint == relay.EndpointHandleNotification {
			<-releaseCh
		}
		return nil
	}
	handler := newForwardHandler(store, transport, nil)
	handler.AllowUnverifiedEUICCPackageResults = true
	resultAndNotifications := bertlv.NewChildren(tagSequence,
		mustTLV(t, sampleEuiccPackageResult(1)),
		bertlv.NewChildren(tagNotificationList, pending),
	)

	response, err := handler.handle(ctx, envelopeRequest(t, &protocolasn1.ProvideEimPackageResult{
		EID:              eid,
		EimPackageResult: protocolasn1.EimPackageResult{Raw: resultAndNotifications},
	}))
	if err != nil {
		t.Fatal(err)
	}
	ack := decodeProvideResultAck(t, encodeResponse(t, response))
	if len(ack.SequenceNumbers) != 2 || ack.SequenceNumbers[0] != 1 || ack.SequenceNumbers[1] != 45 {
		t.Fatalf("ack = %v, want [1 45] before the SM-DP+ accepts the notification", ack.SequenceNumbers)
	}
	if calls := notificationCalls(transport); calls != 0 {
		t.Fatalf("ES9+ HandleNotification calls before release = %d, want the ack to return first", calls)
	}
	release()
	waitNotificationCalls(t, transport, 1)
	posted := lastNotificationCall(t, transport)
	want := marshalTLV(t, bertlv.NewChildren(tagHandleNotify, pending))
	if posted.address != deleteNotificationAddress || !bytes.Equal(posted.payload, want) {
		t.Fatalf("forward = address %q body %x, want %s %x", posted.address, posted.payload, deleteNotificationAddress, want)
	}
	assertStoredDelete(t, ctx, store, eidKey, 45)
}

func TestStartDoesNotForwardStoredNotifications(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0x76)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	external := signedDeleteNotification(t, eid, 46, deleteNotificationAddress)
	if err := store.StoreNotification(ctx, storage.DefaultTenantID, storage.Notification{
		EID: eidKey, SequenceNumber: 46, Kind: "delete", Payload: marshalTLV(t, external),
		ForwardChecked: true,
	}); err != nil {
		t.Fatal(err)
	}
	transport := notificationTransport()
	handler := newForwardHandler(store, transport, nil)
	handler.Start(ctx)
	time.Sleep(150 * time.Millisecond)
	if calls := notificationCalls(transport); calls != 0 {
		t.Fatalf("ES9+ HandleNotification calls = %d, want none on startup", calls)
	}

	queued, err := handler.ForwardStoredNotification(ctx, eidKey, 46)
	if err != nil || !queued {
		t.Fatalf("ForwardStoredNotification() = %v, %v, want queued", queued, err)
	}
	waitForwarded(t, ctx, store, eidKey, 46)
	if calls := notificationCalls(transport); calls != 1 {
		t.Fatalf("ES9+ HandleNotification calls = %d, want 1", calls)
	}
	queued, err = handler.ForwardStoredNotification(ctx, eidKey, 46)
	if err != nil || queued {
		t.Fatalf("second ForwardStoredNotification() = %v, %v, want already forwarded", queued, err)
	}
	time.Sleep(80 * time.Millisecond)
	if calls := notificationCalls(transport); calls != 1 {
		t.Fatalf("ES9+ HandleNotification calls after operator repeat = %d, want 1", calls)
	}
}

func TestRedeliveryDoesNotArmStoredNotification(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0x77)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, 48, deleteNotificationAddress)
	if err := store.StoreNotification(ctx, storage.DefaultTenantID, storage.Notification{
		EID: eidKey, SequenceNumber: 48, Kind: "delete", Payload: marshalTLV(t, pending),
		ForwardChecked: true,
	}); err != nil {
		t.Fatal(err)
	}
	transport := notificationTransport()
	handler := newForwardHandler(store, transport, nil)
	response := handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	assertEmptyNotification(t, response)
	time.Sleep(150 * time.Millisecond)
	if calls := notificationCalls(transport); calls != 0 {
		t.Fatalf("ES9+ HandleNotification calls = %d, want none for a stored notification", calls)
	}
	notifications, err := store.ListNotifications(ctx, storage.DefaultTenantID, eidKey)
	if err != nil {
		t.Fatal(err)
	}
	if notifications[0].ForwardRequired || notifications[0].ForwardedAt != nil {
		t.Fatalf("stored notification = %#v, want it left not forwarded", notifications[0])
	}
}

func TestForwardInSequenceOrder(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0x78)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	first := signedDeleteNotification(t, eid, 50, deleteNotificationAddress)
	second := signedDeleteNotification(t, eid, 51, deleteNotificationAddress)
	releaseCh := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(releaseCh) }) }
	t.Cleanup(release)
	var posts atomic.Int32
	entered := make(chan struct{})
	transport := notificationTransport()
	transport.hook = func(_ context.Context, endpoint relay.Endpoint) error {
		if endpoint != relay.EndpointHandleNotification {
			return nil
		}
		if posts.Add(1) == 1 {
			close(entered)
			<-releaseCh
		}
		return nil
	}
	handler := newForwardHandler(store, transport, nil)
	response := handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(first)))
	assertEmptyNotification(t, response)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first notification was not offered to the SM-DP+")
	}
	response = handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(second)))
	assertEmptyNotification(t, response)
	time.Sleep(80 * time.Millisecond)
	if got := posts.Load(); got != 1 {
		t.Fatalf("ES9+ calls while sequence 50 is in flight = %d, want 1", got)
	}
	release()
	waitForwarded(t, ctx, store, eidKey, 51)
	calls := transport.handleNotificationCalls()
	if len(calls) != 2 {
		t.Fatalf("ES9+ calls = %d, want 2", len(calls))
	}
	wantFirst := marshalTLV(t, bertlv.NewChildren(tagHandleNotify, first))
	wantSecond := marshalTLV(t, bertlv.NewChildren(tagHandleNotify, second))
	if !bytes.Equal(calls[0].payload, wantFirst) || !bytes.Equal(calls[1].payload, wantSecond) {
		t.Fatalf("forward order = %x then %x, want sequence 50 then 51", calls[0].payload, calls[1].payload)
	}
}

func TestForwardDropsSequenceOlderThanAcceptedProfile(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0x79)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	iccid := bytes.Repeat([]byte{0x89}, 10)
	other := bytes.Repeat([]byte{0x67}, 10)
	accepted := time.Now().UTC()
	install := signedDeleteNotificationWithICCID(t, eid, 20, deleteNotificationAddress, iccid)
	if err := store.StoreNotification(ctx, storage.DefaultTenantID, storage.Notification{
		EID: eidKey, SequenceNumber: 20, Kind: "install", Payload: marshalTLV(t, install),
		ForwardChecked: true, ForwardRequired: true, ForwardedAt: &accepted,
	}); err != nil {
		t.Fatal(err)
	}
	transport := notificationTransport()
	handler := newForwardHandler(store, transport, nil)
	stale := signedDeleteNotificationWithICCID(t, eid, 10, deleteNotificationAddress, iccid)
	response := handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(stale)))
	assertEmptyNotification(t, response)
	waitForwardState(t, ctx, store, eidKey, 10, func(notification storage.Notification) bool {
		return !notification.ForwardRequired && notification.ForwardError != ""
	})
	if calls := notificationCalls(transport); calls != 0 {
		t.Fatalf("ES9+ calls for a stale delete = %d, want 0", calls)
	}
	live := signedDeleteNotificationWithICCID(t, eid, 21, deleteNotificationAddress, other)
	response = handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(live)))
	assertEmptyNotification(t, response)
	waitNotificationCalls(t, transport, 1)
	if posted := lastNotificationCall(t, transport); posted.address != deleteNotificationAddress {
		t.Fatalf("SM-DP+ address = %q", posted.address)
	}
}

func TestForwardDropsSequenceOlderThanRelayedInstall(t *testing.T) {
	t.Parallel()

	fx := startIndirectDownload(t, 0x7a, bytes.Repeat([]byte{0x7a}, 16))
	response := handleTLV(t, fx.ctx, fx.handler, compactInstall(t, fx.smdpTx, compactSuccess(compactAidOf(fx.aid))))
	assertEmptyNotification(t, response)
	if notificationCalls(fx.transport) != 1 {
		t.Fatalf("install notifications = %d, want 1", notificationCalls(fx.transport))
	}
	waitForwarded(t, fx.ctx, fx.store, fx.eidKey, 9)
	stale := signedDeleteNotificationWithICCID(t, fx.eid, 8, deleteNotificationAddress, bytes.Repeat([]byte{0x89}, 10))
	response = handleTLV(t, fx.ctx, fx.handler, marshalTLV(t, esipaNotification(stale)))
	assertEmptyNotification(t, response)
	waitForwardState(t, fx.ctx, fx.store, fx.eidKey, 8, func(notification storage.Notification) bool {
		return strings.Contains(notification.ForwardError, "older than")
	})
	if calls := notificationCalls(fx.transport); calls != 1 {
		t.Fatalf("ES9+ calls after a stale delete = %d, want only the install", calls)
	}
	live := signedDeleteNotificationWithICCID(t, fx.eid, 10, deleteNotificationAddress, bytes.Repeat([]byte{0x89}, 10))
	response = handleTLV(t, fx.ctx, fx.handler, marshalTLV(t, esipaNotification(live)))
	assertEmptyNotification(t, response)
	waitNotificationCalls(t, fx.transport, 2)
}

func TestForwardStopsOnDNSAndStatus4xx(t *testing.T) {
	t.Parallel()

	t.Run("dns", func(t *testing.T) {
		t.Parallel()
		assertPermanentForward(t, 0x7b, 60, &net.DNSError{
			Err:        "no such host",
			Name:       deleteNotificationAddress,
			IsNotFound: true,
		})
	})
	t.Run("status 4xx", func(t *testing.T) {
		t.Parallel()
		assertPermanentForward(t, 0x7c, 61, &relay.StatusError{
			StatusCode: http.StatusBadRequest,
			Status:     "400 Bad Request",
			Body:       "rejected",
		})
	})
}

func TestForwardBoundsServerErrors(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0x7d)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, 62, deleteNotificationAddress)
	transport := notificationTransport()
	transport.hook = func(_ context.Context, endpoint relay.Endpoint) error {
		if endpoint != relay.EndpointHandleNotification {
			return nil
		}
		return &relay.StatusError{StatusCode: http.StatusBadGateway, Status: "502 Bad Gateway"}
	}
	handler := newForwardHandler(store, transport, nil)
	handler.notificationRetryBase = time.Millisecond
	response := handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	assertEmptyNotification(t, response)
	waitForwardState(t, ctx, store, eidKey, 62, func(notification storage.Notification) bool {
		return !notification.ForwardRequired && notification.ForwardAttempts == maxNotificationForwardAttempts
	})
	if calls := notificationCalls(transport); calls != maxNotificationForwardAttempts {
		t.Fatalf("ES9+ calls = %d, want %d", calls, maxNotificationForwardAttempts)
	}
	time.Sleep(50 * time.Millisecond)
	if calls := notificationCalls(transport); calls != maxNotificationForwardAttempts {
		t.Fatalf("ES9+ calls after the bound = %d, want %d", calls, maxNotificationForwardAttempts)
	}
}

func TestForwardProvideResultInSequenceOrder(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0x7e)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	if _, err := store.EnqueueOperation(ctx, storage.DefaultTenantID, storage.OperationRequest{
		EID:     eidKey,
		Kind:    storage.OperationEuiccPackage,
		Payload: encode(t, samplePSMOEuiccPackageRequest(eid, protocolasn1.PsmoEnable, 3)),
	}); err != nil {
		t.Fatal(err)
	}
	higher := signedDeleteNotification(t, eid, 64, deleteNotificationAddress)
	lower := signedDeleteNotification(t, eid, 63, deleteNotificationAddress)
	transport := notificationTransport()
	handler := newForwardHandler(store, transport, nil)
	handler.AllowUnverifiedEUICCPackageResults = true
	resultAndNotifications := bertlv.NewChildren(tagSequence,
		mustTLV(t, sampleEuiccPackageResult(1)),
		bertlv.NewChildren(tagNotificationList, higher, lower),
	)
	response, err := handler.handle(ctx, envelopeRequest(t, &protocolasn1.ProvideEimPackageResult{
		EID:              eid,
		EimPackageResult: protocolasn1.EimPackageResult{Raw: resultAndNotifications},
	}))
	if err != nil {
		t.Fatal(err)
	}
	ack := decodeProvideResultAck(t, encodeResponse(t, response))
	if len(ack.SequenceNumbers) != 3 || ack.SequenceNumbers[0] != 1 {
		t.Fatalf("ack = %v, want the package result and both notifications", ack.SequenceNumbers)
	}
	waitForwarded(t, ctx, store, eidKey, 64)
	calls := transport.handleNotificationCalls()
	if len(calls) != 2 {
		t.Fatalf("ES9+ calls = %d, want 2", len(calls))
	}
	wantLower := marshalTLV(t, bertlv.NewChildren(tagHandleNotify, lower))
	wantHigher := marshalTLV(t, bertlv.NewChildren(tagHandleNotify, higher))
	if !bytes.Equal(calls[0].payload, wantLower) || !bytes.Equal(calls[1].payload, wantHigher) {
		t.Fatalf("forward order = %x then %x, want sequence 63 then 64", calls[0].payload, calls[1].payload)
	}
}

func assertPermanentForward(t *testing.T, last byte, sequence int64, cause error) {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	eid := testEID(last)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, sequence, deleteNotificationAddress)
	transport := notificationTransport()
	transport.hook = func(_ context.Context, endpoint relay.Endpoint) error {
		if endpoint != relay.EndpointHandleNotification {
			return nil
		}
		return cause
	}
	handler := newForwardHandler(store, transport, nil)
	handler.notificationRetryBase = 20 * time.Millisecond
	response := handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	assertEmptyNotification(t, response)
	waitForwardState(t, ctx, store, eidKey, sequence, func(notification storage.Notification) bool {
		return !notification.ForwardRequired && notification.ForwardAttempts == 1 && notification.ForwardError != ""
	})
	time.Sleep(80 * time.Millisecond)
	if calls := notificationCalls(transport); calls != 1 {
		t.Fatalf("ES9+ calls = %d, want 1 permanent failure", calls)
	}
	response = handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	assertEmptyNotification(t, response)
	time.Sleep(80 * time.Millisecond)
	if calls := notificationCalls(transport); calls != 1 {
		t.Fatalf("ES9+ calls after redelivery = %d, want 1", calls)
	}
}

func waitForwardState(t *testing.T, ctx context.Context, store storage.Store, eidKey string, sequence int64, ready func(storage.Notification) bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		notifications, err := store.ListNotifications(ctx, storage.DefaultTenantID, eidKey)
		if err != nil {
			t.Fatal(err)
		}
		for _, notification := range notifications {
			if notification.SequenceNumber == sequence && ready(notification) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("notification %d = %#v, condition not met", sequence, notifications)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func compactOtherSignedNotification(t *testing.T, eid []byte, sequence int64, kind, address string, iccid []byte, extra ...*bertlv.TLV) *bertlv.TLV {
	t.Helper()
	meta := []*bertlv.TLV{
		mustTestIntegerTLV(t, bertlv.ContextSpecific.Primitive(0), sequence),
		mustTestBitStringTLV(t, bertlv.ContextSpecific.Primitive(1), notificationEventBits(kind)),
		bertlv.NewValue(bertlv.Universal.Primitive(12), []byte(address)),
	}
	if len(iccid) > 0 {
		meta = append(meta, bertlv.NewValue(tagEID, append([]byte(nil), iccid...)))
	}
	children := []*bertlv.TLV{
		bertlv.NewValue(tagEID, append([]byte(nil), eid...)),
		bertlv.NewChildren(tagNotificationMeta, meta...),
		bertlv.NewValue(tagSignature, bytes.Repeat([]byte{0x5a}, 64)),
	}
	return bertlv.NewChildren(bertlv.ContextSpecific.Constructed(1), append(children, extra...)...)
}

func certificateWrapper(contextNumber uint64, marker byte) *bertlv.TLV {
	return bertlv.NewChildren(bertlv.ContextSpecific.Constructed(contextNumber),
		bertlv.NewChildren(tagSequence, bertlv.NewValue(tagOctetString, []byte{marker})),
	)
}

func storeForwardCertificates(t *testing.T, ctx context.Context, store storage.Store, eidKey string) (euiccDER, eumDER []byte) {
	t.Helper()
	euiccWrapped := certificateWrapper(6, 0x11)
	eumWrapped := certificateWrapper(5, 0x22)
	state, err := store.GetEUICCState(ctx, storage.DefaultTenantID, eidKey)
	if errors.Is(err, storage.ErrNotFound) {
		state = storage.EUICCState{EID: eidKey}
		err = nil
	}
	if err != nil {
		t.Fatal(err)
	}
	state.EID = eidKey
	state.EUICCCertificate = marshalTLV(t, euiccWrapped)
	state.EUMCertificate = marshalTLV(t, eumWrapped)
	if err := store.SetEUICCState(ctx, storage.DefaultTenantID, state); err != nil {
		t.Fatal(err)
	}
	euiccDER, err = otherSignedCertificate(state.EUICCCertificate)
	if err != nil {
		t.Fatal(err)
	}
	eumDER, err = otherSignedCertificate(state.EUMCertificate)
	if err != nil {
		t.Fatal(err)
	}
	return euiccDER, eumDER
}

func assertExpandedOtherSigned(t *testing.T, posted, compact, euiccDER, eumDER []byte) {
	t.Helper()
	root, n, err := readRawTLV(posted)
	if err != nil || n != len(posted) || !root.tag.Equal(tagHandleNotify) {
		t.Fatalf("ES9+ body = %x, want one BF3D", posted)
	}
	pending, err := readRawTLVs(root.value)
	if err != nil || len(pending) != 1 || !pending[0].tag.Equal(tagSequence) {
		t.Fatalf("pending notification = %x, want one OtherSignedNotification SEQUENCE", root.value)
	}
	if root.value[0] != 0x30 {
		t.Fatalf("pending notification tag = %#x, want 0x30", root.value[0])
	}
	fields, err := readRawTLVs(pending[0].value)
	if err != nil || len(fields) != 4 {
		t.Fatalf("OtherSignedNotification fields = %d (%x), want metadata, signature, two certificates", len(fields), pending[0].value)
	}
	source, n, err := readRawTLV(compact)
	if err != nil || n != len(compact) {
		t.Fatal(err)
	}
	if source.tag.Equal(tagHandleNotify) || source.tag.Equal(tagNotificationList) {
		children, err := readRawTLVs(source.value)
		if err != nil || len(children) != 1 {
			t.Fatal("compact wrapper")
		}
		source = children[0]
	}
	compactFields, err := readRawTLVs(source.value)
	if err != nil {
		t.Fatal(err)
	}
	var meta, signature rawTLV
	for _, field := range compactFields {
		switch {
		case field.tag.Equal(tagNotificationMeta):
			meta = field
		case field.tag.Equal(tagSignature):
			signature = field
		}
	}
	if !bytes.Equal(fields[0].raw, meta.raw) || !bytes.Equal(fields[1].raw, signature.raw) {
		t.Fatalf("signed fields changed: meta %x vs %x, signature %x vs %x", fields[0].raw, meta.raw, fields[1].raw, signature.raw)
	}
	if !bytes.Equal(fields[2].raw, euiccDER) || !bytes.Equal(fields[3].raw, eumDER) {
		t.Fatalf("certificates = %x %x, want %x %x", fields[2].raw, fields[3].raw, euiccDER, eumDER)
	}
	for _, field := range fields {
		if field.tag.Equal(tagEID) || (field.tag.Equal(tagOctetString) && bytes.Equal(field.value, []byte{0x99})) {
			t.Fatalf("compact-only field %s leaked into ES9+", field.tag)
		}
	}
}

func longLengthTLV(t *testing.T, tag bertlv.Tag, content []byte) []byte {
	t.Helper()
	if len(content) > 255 {
		t.Fatalf("content length %d does not fit one length octet", len(content))
	}
	out := make([]byte, 0, len(tag)+2+len(content))
	out = append(out, tag...)
	out = append(out, 0x81, byte(len(content)))
	return append(out, content...)
}

func signedDeleteNotification(t *testing.T, eid []byte, sequence int64, address string) *bertlv.TLV {
	t.Helper()
	return signedDeleteNotificationWithICCID(t, eid, sequence, address, nil)
}

func signedDeleteNotificationWithICCID(t *testing.T, eid []byte, sequence int64, address string, iccid []byte) *bertlv.TLV {
	t.Helper()
	meta := []*bertlv.TLV{
		mustTestIntegerTLV(t, bertlv.ContextSpecific.Primitive(0), sequence),
		mustTestBitStringTLV(t, bertlv.ContextSpecific.Primitive(1), notificationEventBits("delete")),
		bertlv.NewValue(bertlv.Universal.Primitive(12), []byte(address)),
	}
	if len(iccid) > 0 {
		meta = append(meta, bertlv.NewValue(tagEID, append([]byte(nil), iccid...)))
	}
	return bertlv.NewChildren(tagSequence,
		bertlv.NewValue(tagEID, append([]byte(nil), eid...)),
		bertlv.NewChildren(tagNotificationMeta, meta...),
		bertlv.NewValue(bertlv.Application.Primitive(55), []byte{0x01}),
		bertlv.NewChildren(tagSequence),
		bertlv.NewChildren(tagSequence),
	)
}

func esipaNotification(pending *bertlv.TLV) *bertlv.TLV {
	return bertlv.NewChildren(tagHandleNotify, bertlv.NewChildren(tagNotificationList, pending))
}

func notificationTransport() *esipaRecordingTransport {
	return &esipaRecordingTransport{responses: map[relay.Endpoint]relay.Response{
		relay.EndpointHandleNotification: {NoContent: true},
	}}
}

func newForwardHandler(store storage.Store, transport *esipaRecordingTransport, local []string) *Handler {
	handler := NewHandler(store, storage.DefaultTenantID)
	handler.Logger = discardLogger()
	handler.Relay = relay.New(transport)
	handler.LocalNotificationAddresses = append([]string(nil), local...)
	return handler
}

func registerForwardDevice(t *testing.T, ctx context.Context, store storage.Store, eidKey string) {
	t.Helper()
	if err := store.RegisterDevice(ctx, storage.DefaultTenantID, storage.Device{EID: eidKey}); err != nil {
		t.Fatal(err)
	}
}

func assertStoredDelete(t *testing.T, ctx context.Context, store storage.Store, eidKey string, sequence int64) {
	t.Helper()
	notifications, err := store.ListNotifications(ctx, storage.DefaultTenantID, eidKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(notifications) != 1 || notifications[0].SequenceNumber != sequence || notifications[0].Kind != "delete" {
		t.Fatalf("notifications = %#v, want one delete sequence %d", notifications, sequence)
	}
}

func waitForwarded(t *testing.T, ctx context.Context, store storage.Store, eidKey string, sequence int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		notifications, err := store.ListNotifications(ctx, storage.DefaultTenantID, eidKey)
		if err != nil {
			t.Fatal(err)
		}
		for _, notification := range notifications {
			if notification.SequenceNumber == sequence && notification.ForwardedAt != nil {
				if notification.ForwardError != "" {
					t.Fatalf("forward error = %q after acceptance", notification.ForwardError)
				}
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("notification %d was not accepted", sequence)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
