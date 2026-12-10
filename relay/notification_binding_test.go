package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// BF3D { 30 { BF2F { 0C "example" }, 5F37 00 } }: an OtherSignedNotification.
const jsonBindingNotificationHex = "bf3d12" + "3010" + "bf2f090c076578616d706c65" + "5f370100"

func TestNotificationBindingFromContextDefaultsToASN1(t *testing.T) {
	t.Parallel()

	for name, ctx := range map[string]context.Context{
		"background": context.Background(),
		"asn1":       WithNotificationBinding(context.Background(), NotificationBindingASN1),
		"unknown":    WithNotificationBinding(context.Background(), NotificationBinding("xml")),
	} {
		if got := NotificationBindingFromContext(ctx); got != NotificationBindingASN1 {
			t.Fatalf("%s: binding = %q, want %q", name, got, NotificationBindingASN1)
		}
	}
	if got := NotificationBindingFromContext(WithNotificationBinding(context.Background(), NotificationBindingJSON)); got != NotificationBindingJSON {
		t.Fatalf("json: binding = %q, want %q", got, NotificationBindingJSON)
	}
}

func TestHTTPTransportSendsHandleNotificationOverJSONBinding(t *testing.T) {
	t.Parallel()

	request := mustHex(t, jsonBindingNotificationHex)
	pending := request[3:]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != string(EndpointHandleNotification) {
			t.Errorf("request path = %q, want %q", r.URL.Path, EndpointHandleNotification)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", got)
		}
		if got := r.Header.Get("X-Admin-Protocol"); got != "gsma/rsp/v2.5.0" {
			t.Errorf("X-Admin-Protocol = %q, want gsma/rsp/v2.5.0", got)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if len(body) != 1 {
			t.Errorf("request fields = %v, want only pendingNotification", body)
		}
		got, err := base64.StdEncoding.DecodeString(body["pendingNotification"])
		if err != nil || !bytes.Equal(got, pending) {
			t.Errorf("pendingNotification = %x (%v), want %x without the BF3D wrapper", got, err, pending)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	ctx := WithNotificationBinding(context.Background(), NotificationBindingJSON)
	response, err := (HTTPTransport{HTTPClient: server.Client()}).Post(ctx, server.URL, EndpointHandleNotification, request)
	if err != nil {
		t.Fatalf("Post() error = %v", err)
	}
	if !response.NoContent {
		t.Fatalf("response = %#v, want NoContent", response)
	}
}

func TestHTTPTransportJSONBindingOnlyAppliesToHandleNotification(t *testing.T) {
	t.Parallel()

	initRequest := mustHex(t, "bf398110830b6578616d706c652e636f6d8101ff")
	initResponse := mustHex(t, "bf3981058003010203")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != es9ASN1Path || r.Header.Get("Content-Type") != es9ASN1MediaType {
			t.Errorf("request = %s %q, want ASN.1 binding", r.URL.Path, r.Header.Get("Content-Type"))
		}
		responseBody, err := wrapRemoteProfileProvisioning(initResponse)
		if err != nil {
			t.Errorf("wrap response: %v", err)
		}
		_, _ = w.Write(responseBody)
	}))
	t.Cleanup(server.Close)

	ctx := WithNotificationBinding(context.Background(), NotificationBindingJSON)
	response, err := (HTTPTransport{HTTPClient: server.Client()}).Post(ctx, server.URL, EndpointInitiateAuthentication, initRequest)
	if err != nil {
		t.Fatalf("Post() error = %v", err)
	}
	if !bytes.Equal(response.Payload, initResponse) {
		t.Fatalf("response payload = %x, want %x", response.Payload, initResponse)
	}
}

func TestHTTPTransportHandleNotificationDefaultsToASN1Binding(t *testing.T) {
	t.Parallel()

	request := mustHex(t, jsonBindingNotificationHex)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != es9ASN1Path || r.Header.Get("Content-Type") != es9ASN1MediaType {
			t.Errorf("request = %s %q, want ASN.1 binding", r.URL.Path, r.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(r.Body)
		want, _ := wrapRemoteProfileProvisioning(request)
		if !bytes.Equal(body, want) {
			t.Errorf("request body = %x, want %x", body, want)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	response, err := (HTTPTransport{HTTPClient: server.Client()}).Post(context.Background(), server.URL, EndpointHandleNotification, request)
	if err != nil || !response.NoContent {
		t.Fatalf("Post() = %#v, %v, want NoContent", response, err)
	}
}

func TestHTTPTransportJSONNotificationErrors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		status     int
		body       string
		wantStatus int
		wantText   string
	}{
		{name: "client error is a StatusError", status: http.StatusBadRequest, body: "bad", wantStatus: http.StatusBadRequest},
		{name: "server error is a StatusError", status: http.StatusServiceUnavailable, body: "down", wantStatus: http.StatusServiceUnavailable},
		{name: "expired execution status", status: http.StatusOK, body: `{"header":{"functionExecutionStatus":{"status":"Expired","statusCodeData":{"subjectCode":"8.1","reasonCode":"6.1"}}}}`, wantText: "status Expired (subject 8.1, reason 6.1)"},
		{name: "failed execution status", status: http.StatusOK, body: `{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.1","reasonCode":"6.1"}}}}`, wantText: "status Failed (subject 8.1, reason 6.1)"},
		{name: "invalid JSON body", status: http.StatusOK, body: "not json", wantText: "invalid SM-DP+ handleNotification JSON response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(server.Close)

			ctx := WithNotificationBinding(context.Background(), NotificationBindingJSON)
			_, err := (HTTPTransport{HTTPClient: server.Client()}).Post(ctx, server.URL, EndpointHandleNotification, mustHex(t, jsonBindingNotificationHex))
			if err == nil {
				t.Fatal("Post() error = nil")
			}
			if tc.wantStatus != 0 {
				var status *StatusError
				if !errors.As(err, &status) || status.StatusCode != tc.wantStatus {
					t.Fatalf("error = %v, want StatusError %d", err, tc.wantStatus)
				}
			}
			if tc.wantText != "" && !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("error = %v, want %q", err, tc.wantText)
			}
		})
	}
}

func TestNotificationReplyFromError(t *testing.T) {
	t.Parallel()

	failed := `{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.1","reasonCode":"6.1"}}}}`
	for _, tc := range []struct {
		name string
		err  error
		want *NotificationReply
	}{
		{name: "no reply", err: errors.New("dial tcp: connection refused")},
		{name: "execution status", err: fmt.Errorf("wrapped: %w", &NotificationStatusError{Reply: NotificationReply{HTTPStatus: 200, ExecutionStatus: "Expired", SubjectCode: "8.1", ReasonCode: "6.1"}}),
			want: &NotificationReply{HTTPStatus: 200, ExecutionStatus: "Expired", SubjectCode: "8.1", ReasonCode: "6.1"}},
		{name: "status with JSON body", err: &StatusError{StatusCode: 400, Body: failed},
			want: &NotificationReply{HTTPStatus: 400, ExecutionStatus: "Failed", SubjectCode: "8.1", ReasonCode: "6.1"}},
		{name: "status with text body", err: &StatusError{StatusCode: 503, Body: "down"},
			want: &NotificationReply{HTTPStatus: 503}},
		{name: "unparsed 2xx body", err: &NotificationReplyError{HTTPStatus: 200, Err: errors.New("bad body")},
			want: &NotificationReply{HTTPStatus: 200}},
	} {
		got := NotificationReplyFromError(tc.err)
		switch {
		case tc.want == nil && got != nil:
			t.Fatalf("%s: reply = %#v, want nil", tc.name, got)
		case tc.want != nil && (got == nil || *got != *tc.want):
			t.Fatalf("%s: reply = %#v, want %#v", tc.name, got, tc.want)
		}
	}
}

func TestHTTPTransportJSONNotificationFailedIsStatusError(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.1","reasonCode":"6.1"}}}}`)
	}))
	t.Cleanup(server.Close)

	ctx := WithNotificationBinding(context.Background(), NotificationBindingJSON)
	_, err := (HTTPTransport{HTTPClient: server.Client()}).Post(ctx, server.URL, EndpointHandleNotification, mustHex(t, jsonBindingNotificationHex))
	var execution *NotificationStatusError
	if !errors.As(err, &execution) {
		t.Fatalf("error = %v, want *NotificationStatusError", err)
	}
	want := NotificationReply{HTTPStatus: http.StatusOK, ExecutionStatus: "Failed", SubjectCode: "8.1", ReasonCode: "6.1"}
	if execution.Reply != want {
		t.Fatalf("reply = %#v, want %#v", execution.Reply, want)
	}
}

func TestHTTPTransportNotificationUnparsedReplyKeepsStatus(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, "not a reply")
	}))
	t.Cleanup(server.Close)

	transport := HTTPTransport{HTTPClient: server.Client()}
	for name, ctx := range map[string]context.Context{
		"json": WithNotificationBinding(context.Background(), NotificationBindingJSON),
		"asn1": context.Background(),
	} {
		_, err := transport.Post(ctx, server.URL, EndpointHandleNotification, mustHex(t, jsonBindingNotificationHex))
		reply := NotificationReplyFromError(err)
		if err == nil || reply == nil || reply.HTTPStatus != http.StatusAccepted {
			t.Fatalf("%s: error = %v, reply = %#v, want HTTP 202", name, err, reply)
		}
	}
}

func TestHTTPTransportJSONNotificationNetworkError(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	client := server.Client()
	address := server.URL
	server.Close()

	ctx := WithNotificationBinding(context.Background(), NotificationBindingJSON)
	_, err := (HTTPTransport{HTTPClient: client}).Post(ctx, address, EndpointHandleNotification, mustHex(t, jsonBindingNotificationHex))
	if err == nil {
		t.Fatal("Post() error = nil")
	}
	var dial *net.OpError
	if !errors.As(err, &dial) || dial.Op != "dial" {
		t.Fatalf("error = %v, want a dial *net.OpError", err)
	}
}

func TestHTTPTransportJSONNotificationDeliveredReplies(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   *NotificationReply
	}{
		{name: "empty 204 is compliant", status: http.StatusNoContent},
		{name: "empty 200", status: http.StatusOK, want: &NotificationReply{HTTPStatus: http.StatusOK}},
		{name: "executed success", status: http.StatusOK, body: `{"header":{"functionExecutionStatus":{"status":"Executed-Success"}}}`,
			want: &NotificationReply{HTTPStatus: http.StatusOK, ExecutionStatus: "Executed-Success"}},
		{name: "executed with warning is not resent", status: http.StatusOK, body: `{"header":{"functionExecutionStatus":{"status":"Executed-WithWarning","statusCodeData":{"subjectCode":"8.1","reasonCode":"3.1"}}}}`,
			want: &NotificationReply{HTTPStatus: http.StatusOK, ExecutionStatus: "Executed-WithWarning", SubjectCode: "8.1", ReasonCode: "3.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(server.Close)

			ctx := WithNotificationBinding(context.Background(), NotificationBindingJSON)
			response, err := (HTTPTransport{HTTPClient: server.Client()}).Post(ctx, server.URL, EndpointHandleNotification, mustHex(t, jsonBindingNotificationHex))
			if err != nil || !response.NoContent {
				t.Fatalf("Post() = %#v, %v, want NoContent", response, err)
			}
			if tc.want == nil {
				if response.NonCompliantReply != nil {
					t.Fatalf("NonCompliantReply = %#v, want nil", response.NonCompliantReply)
				}
				return
			}
			if response.NonCompliantReply == nil || *response.NonCompliantReply != *tc.want {
				t.Fatalf("NonCompliantReply = %#v, want %#v", response.NonCompliantReply, tc.want)
			}
		})
	}
}

func TestHTTPTransportASN1NotificationReportsNon204Reply(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body, err := wrapRemoteProfileProvisioning(mustHex(t, "bf3d00"))
		if err != nil {
			t.Errorf("wrap response: %v", err)
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)

	response, err := (HTTPTransport{HTTPClient: server.Client()}).Post(context.Background(), server.URL, EndpointHandleNotification, mustHex(t, jsonBindingNotificationHex))
	if err != nil {
		t.Fatalf("Post() error = %v", err)
	}
	if response.NonCompliantReply == nil || response.NonCompliantReply.HTTPStatus != http.StatusOK {
		t.Fatalf("NonCompliantReply = %#v, want HTTP 200", response.NonCompliantReply)
	}
}

func TestHTTPTransportJSONNotificationRejectsNonHandleNotificationPayload(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	ctx := WithNotificationBinding(context.Background(), NotificationBindingJSON)
	transport := HTTPTransport{HTTPClient: server.Client()}
	for name, tc := range map[string]struct{ payload, wantText string }{
		"wrong tag":     {payload: "bf3b058003010203", wantText: "handleNotification tag bf3b, want bf3d"},
		"two children":  {payload: "bf3d0780010181020202", wantText: "must contain one PendingNotification"},
		"empty wrapper": {payload: "bf3d00", wantText: "must contain one PendingNotification"},
	} {
		_, err := transport.Post(ctx, server.URL, EndpointHandleNotification, mustHex(t, tc.payload))
		if err == nil || !strings.Contains(err.Error(), tc.wantText) {
			t.Fatalf("%s: Post() error = %v, want %q", name, err, tc.wantText)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 0 {
		t.Fatalf("SM-DP+ requests = %d, want 0 for rejected payloads", calls)
	}
}
