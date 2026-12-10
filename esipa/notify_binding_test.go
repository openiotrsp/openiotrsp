package esipa

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openiotrsp/openiotrsp/relay"
	"github.com/openiotrsp/openiotrsp/storage"
	"github.com/openiotrsp/openiotrsp/storage/memory"
)

func TestForwardNotificationBindingHookSelectsBindingPerNotification(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		choice relay.NotificationBinding
		want   relay.NotificationBinding
	}{
		{name: "json", choice: relay.NotificationBindingJSON, want: relay.NotificationBindingJSON},
		{name: "asn1", choice: relay.NotificationBindingASN1, want: relay.NotificationBindingASN1},
		{name: "unknown value falls back to asn1", choice: relay.NotificationBinding("xml"), want: relay.NotificationBindingASN1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			store := memory.New()
			eid := testEID(0xD1)
			eidKey := hex.EncodeToString(eid)
			registerForwardDevice(t, ctx, store, eidKey)
			iccid := bytes.Repeat([]byte{0x98}, iccidOctets)
			pending := signedDeleteNotificationWithICCID(t, eid, 52, deleteNotificationAddress, iccid)

			var mu sync.Mutex
			var seen []NotificationForwardInfo
			var used []relay.NotificationBinding
			transport := notificationTransport()
			transport.hook = func(ctx context.Context, endpoint relay.Endpoint) error {
				if endpoint == relay.EndpointHandleNotification {
					mu.Lock()
					used = append(used, relay.NotificationBindingFromContext(ctx))
					mu.Unlock()
				}
				return nil
			}
			handler := newForwardHandler(store, transport, nil)
			handler.NotificationBinding = func(_ context.Context, info NotificationForwardInfo) relay.NotificationBinding {
				mu.Lock()
				seen = append(seen, info)
				mu.Unlock()
				return tc.choice
			}

			handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
			waitNotificationCalls(t, transport, 1)
			waitForwarded(t, ctx, store, eidKey, 52)

			mu.Lock()
			defer mu.Unlock()
			if len(seen) != 1 {
				t.Fatalf("hook calls = %d, want 1", len(seen))
			}
			want := NotificationForwardInfo{
				EID:            eidKey,
				SequenceNumber: 52,
				Kind:           "delete",
				ICCID:          hex.EncodeToString(iccid),
				SMDPAddress:    deleteNotificationAddress,
			}
			if seen[0] != want {
				t.Fatalf("hook info = %#v, want %#v", seen[0], want)
			}
			if len(used) != 1 || used[0] != tc.want {
				t.Fatalf("transport bindings = %v, want [%s]", used, tc.want)
			}
		})
	}
}

func TestForwardNotificationWithoutBindingHookUsesASN1(t *testing.T) {
	t.Parallel()
	assertForwardBindingASN1(t, 0xD2, 53, nil, nil)
}

func TestForwardNotificationBindingHookPanicUsesASN1(t *testing.T) {
	t.Parallel()
	var logs lockedBuffer
	assertForwardBindingASN1(t, 0xD3, 54, func(context.Context, NotificationForwardInfo) relay.NotificationBinding {
		panic("hook failed")
	}, slog.New(slog.NewTextHandler(&logs, nil)))

	got := logs.String()
	for _, want := range []string{"level=ERROR", `msg="notification binding hook panicked"`, "seq_number=54", `panic="hook failed"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("log = %s, want %s", got, want)
		}
	}
}

func TestForwardNotificationRetries5xx(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0xD6)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, 57, deleteNotificationAddress)

	var mu sync.Mutex
	attempts := 0
	transport := notificationTransport()
	transport.hook = func(_ context.Context, endpoint relay.Endpoint) error {
		if endpoint != relay.EndpointHandleNotification {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		attempts++
		if attempts == 1 {
			return &relay.StatusError{StatusCode: 503, Status: "503 Service Unavailable"}
		}
		return nil
	}
	handler := newForwardHandler(store, transport, nil)
	handler.notificationRetryBase = time.Millisecond

	var logs lockedBuffer
	handler.Logger = slog.New(slog.NewTextHandler(&logs, nil))

	handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	waitNotificationCalls(t, transport, 2)
	waitForwarded(t, ctx, store, eidKey, 57)
	if calls := notificationCalls(transport); calls != 2 {
		t.Fatalf("ES9+ HandleNotification calls = %d, want 2 (one 503, one retry)", calls)
	}
	for _, want := range []string{"delivered=false", "http_status=503"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log = %s, want %s", logs.String(), want)
		}
	}
}

func TestForwardNotificationLogsErrorReplyCodes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0xD7)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, 58, deleteNotificationAddress)

	transport := notificationTransport()
	transport.hook = func(_ context.Context, endpoint relay.Endpoint) error {
		if endpoint != relay.EndpointHandleNotification {
			return nil
		}
		return &relay.StatusError{StatusCode: 400, Status: "400 Bad Request",
			Body: `{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.1","reasonCode":"6.1"}}}}`}
	}
	var logs lockedBuffer
	handler := newForwardHandler(store, transport, nil)
	handler.Logger = slog.New(slog.NewTextHandler(&logs, nil))

	handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	waitNotificationCalls(t, transport, 1)
	waitForLog(t, &logs, `msg="SM-DP+ notification reply is not an empty 204"`)
	for _, want := range []string{"seq_number=58", "delivered=false", "http_status=400", "execution_status=Failed", "subject_code=8.1", "reason_code=6.1"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log = %s, want %s", logs.String(), want)
		}
	}
}

func TestIndirectInstallationLogsNonCompliantReply(t *testing.T) {
	t.Parallel()

	fx := startIndirectDownload(t, 0x2A, bytes.Repeat([]byte{0x2A}, 16))
	fx.transport.responses[relay.EndpointHandleNotification] = relay.Response{
		NoContent:         true,
		NonCompliantReply: &relay.NotificationReply{HTTPStatus: 200, ExecutionStatus: "Executed-WithWarning", SubjectCode: "8.1", ReasonCode: "3.1"},
	}
	var logs lockedBuffer
	fx.handler.Logger = slog.New(slog.NewTextHandler(&logs, nil))

	response := handleTLV(t, fx.ctx, fx.handler, compactInstall(t, fx.smdpTx, compactSuccess(compactAidOf(fx.aid))))
	assertEmptyNotification(t, response)
	for _, want := range []string{`msg="SM-DP+ notification reply is not an empty 204"`, "path=indirect_installation", "delivered=true", "execution_status=Executed-WithWarning", "reason_code=3.1"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log = %s, want %s", logs.String(), want)
		}
	}
}

func TestIndirectInstallationLogsErrorReply(t *testing.T) {
	t.Parallel()

	fx := startIndirectDownload(t, 0x2B, bytes.Repeat([]byte{0x2B}, 16))
	fx.transport.fail = map[relay.Endpoint]error{
		relay.EndpointHandleNotification: &relay.NotificationStatusError{Reply: relay.NotificationReply{
			HTTPStatus: 200, ExecutionStatus: "Failed", SubjectCode: "8.1", ReasonCode: "6.1",
		}},
	}
	var logs lockedBuffer
	fx.handler.Logger = slog.New(slog.NewTextHandler(&logs, nil))

	if _, err := handleRequest(t, fx, compactInstall(t, fx.smdpTx, compactSuccess(compactAidOf(fx.aid)))); err == nil {
		t.Fatal("HandleNotification error = nil, want the SM-DP+ rejection")
	}
	for _, want := range []string{`msg="SM-DP+ notification reply is not an empty 204"`, "path=indirect_installation", "delivered=false", "execution_status=Failed", "subject_code=8.1", "reason_code=6.1"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log = %s, want %s", logs.String(), want)
		}
	}
	assertStillPending(t, fx)
}

// Not parallel: it replaces the process default logger.
func TestForwardNotificationBindingHookPanicWithoutLoggerUsesDefault(t *testing.T) {
	var logs lockedBuffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0xD8)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, 59, deleteNotificationAddress)
	transport := notificationTransport()
	handler := newForwardHandler(store, transport, nil)
	handler.Logger = nil
	handler.NotificationBinding = func(context.Context, NotificationForwardInfo) relay.NotificationBinding {
		panic("hook failed")
	}

	handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	waitForwarded(t, ctx, store, eidKey, 59)
	for _, want := range []string{"level=ERROR", `msg="notification binding hook panicked"`, "seq_number=59"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("default log = %s, want %s", logs.String(), want)
		}
	}
}

func waitForLog(t *testing.T, logs *lockedBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("log = %s, want %s", logs.String(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPermanentForwardErrorStatusClasses(t *testing.T) {
	t.Parallel()

	for status, want := range map[int]bool{400: true, 404: true, 499: true, 500: false, 503: false} {
		if got := permanentForwardError(&relay.StatusError{StatusCode: status}); got != want {
			t.Fatalf("permanentForwardError(HTTP %d) = %v, want %v", status, got, want)
		}
	}
}

func TestForwardCompactOtherSignedOverJSONBindingPostsSequence(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var posted []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != string(relay.EndpointHandleNotification) {
			t.Errorf("path = %q, want %s", r.URL.Path, relay.EndpointHandleNotification)
		}
		var body struct {
			PendingNotification string `json:"pendingNotification"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		decoded, err := base64.StdEncoding.DecodeString(body.PendingNotification)
		if err != nil {
			t.Errorf("decode pendingNotification: %v", err)
		}
		mu.Lock()
		posted = decoded
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0xD5)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	euiccDER, eumDER := storeForwardCertificates(t, ctx, store, eidKey)
	pending := compactOtherSignedNotification(t, eid, 56, "delete", server.URL, bytes.Repeat([]byte{0x98}, iccidOctets))
	compact := marshalTLV(t, pending)

	handler := NewHandler(store, storage.DefaultTenantID)
	handler.Logger = discardLogger()
	handler.Relay = relay.New(relay.HTTPTransport{HTTPClient: server.Client()})
	handler.NotificationBinding = func(context.Context, NotificationForwardInfo) relay.NotificationBinding {
		return relay.NotificationBindingJSON
	}

	handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	waitForwarded(t, ctx, store, eidKey, 56)

	mu.Lock()
	defer mu.Unlock()
	if len(posted) == 0 || posted[0] != 0x30 {
		t.Fatalf("pendingNotification = %x, want a universal SEQUENCE (30)", posted)
	}
	wrapped, err := encodeTLV(tagHandleNotify, posted)
	if err != nil {
		t.Fatal(err)
	}
	assertExpandedOtherSigned(t, wrapped, compact, euiccDER, eumDER)
}

func TestForwardNotificationLogsNonCompliantReply(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0xD4)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, 55, deleteNotificationAddress)

	transport := notificationTransport()
	transport.responses[relay.EndpointHandleNotification] = relay.Response{
		NoContent: true,
		NonCompliantReply: &relay.NotificationReply{
			HTTPStatus:      200,
			ExecutionStatus: "Executed-WithWarning",
			SubjectCode:     "8.1",
			ReasonCode:      "3.1",
		},
	}
	var logs lockedBuffer
	handler := newForwardHandler(store, transport, nil)
	handler.Logger = slog.New(slog.NewTextHandler(&logs, nil))

	handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	waitNotificationCalls(t, transport, 1)
	waitForwarded(t, ctx, store, eidKey, 55)

	got := logs.String()
	for _, want := range []string{`msg="SM-DP+ notification reply is not an empty 204"`, "delivered=true", "http_status=200", "execution_status=Executed-WithWarning", "subject_code=8.1", "reason_code=3.1"} {
		if !strings.Contains(got, want) {
			t.Fatalf("log = %s, want %s", got, want)
		}
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func assertForwardBindingASN1(t *testing.T, eidByte byte, sequence int64, hook func(context.Context, NotificationForwardInfo) relay.NotificationBinding, logger *slog.Logger) {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	eid := testEID(eidByte)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, sequence, deleteNotificationAddress)

	var mu sync.Mutex
	var used []relay.NotificationBinding
	transport := notificationTransport()
	transport.hook = func(ctx context.Context, endpoint relay.Endpoint) error {
		if endpoint == relay.EndpointHandleNotification {
			mu.Lock()
			used = append(used, relay.NotificationBindingFromContext(ctx))
			mu.Unlock()
		}
		return nil
	}
	handler := newForwardHandler(store, transport, nil)
	handler.NotificationBinding = hook
	if logger != nil {
		handler.Logger = logger
	}

	handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	waitNotificationCalls(t, transport, 1)
	waitForwarded(t, ctx, store, eidKey, sequence)

	mu.Lock()
	defer mu.Unlock()
	if len(used) != 1 || used[0] != relay.NotificationBindingASN1 {
		t.Fatalf("transport bindings = %v, want [asn1]", used)
	}
}
