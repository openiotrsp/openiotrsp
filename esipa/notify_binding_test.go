package esipa

import (
	"bytes"
	"context"
	"encoding/hex"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/openiotrsp/openiotrsp/relay"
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
	assertForwardBindingASN1(t, 0xD2, 53, nil)
}

func TestForwardNotificationBindingHookPanicUsesASN1(t *testing.T) {
	t.Parallel()
	assertForwardBindingASN1(t, 0xD3, 54, func(context.Context, NotificationForwardInfo) relay.NotificationBinding {
		panic("hook failed")
	})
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
	for _, want := range []string{`msg="SM-DP+ notification reply is not an empty 204"`, "http_status=200", "execution_status=Executed-WithWarning", "subject_code=8.1", "reason_code=3.1"} {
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

func assertForwardBindingASN1(t *testing.T, eidByte byte, sequence int64, hook func(context.Context, NotificationForwardInfo) relay.NotificationBinding) {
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

	handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	waitNotificationCalls(t, transport, 1)
	waitForwarded(t, ctx, store, eidKey, sequence)

	mu.Lock()
	defer mu.Unlock()
	if len(used) != 1 || used[0] != relay.NotificationBindingASN1 {
		t.Fatalf("transport bindings = %v, want [asn1]", used)
	}
}
