package esipa

import (
	"bytes"
	"context"
	"encoding/hex"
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

	ctx := context.Background()
	store := memory.New()
	eid := testEID(0xD2)
	eidKey := hex.EncodeToString(eid)
	registerForwardDevice(t, ctx, store, eidKey)
	pending := signedDeleteNotification(t, eid, 53, deleteNotificationAddress)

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

	handleTLV(t, ctx, handler, marshalTLV(t, esipaNotification(pending)))
	waitNotificationCalls(t, transport, 1)
	waitForwarded(t, ctx, store, eidKey, 53)

	mu.Lock()
	defer mu.Unlock()
	if len(used) != 1 || used[0] != relay.NotificationBindingASN1 {
		t.Fatalf("transport bindings = %v, want [asn1]", used)
	}
}
