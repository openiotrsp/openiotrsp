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
