// Package relay forwards indirect profile-download ES9+ messages between the
// IPA and SM-DP+ without interpreting their signed payloads.
package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/damonto/euicc-go/bertlv"
	"github.com/damonto/euicc-go/driver"
	euichttp "github.com/damonto/euicc-go/http"
)

// Endpoint identifies the ES9+ HTTP endpoint reached through the relay.
type Endpoint string

const (
	EndpointInitiateAuthentication Endpoint = "/gsma/rsp2/es9plus/initiateAuthentication"
	EndpointAuthenticateClient     Endpoint = "/gsma/rsp2/es9plus/authenticateClient"
	EndpointGetBoundProfilePackage Endpoint = "/gsma/rsp2/es9plus/getBoundProfilePackage"
	EndpointHandleNotification     Endpoint = "/gsma/rsp2/es9plus/handleNotification"
	EndpointCancelSession          Endpoint = "/gsma/rsp2/es9plus/cancelSession"
)

const (
	defaultAdminProtocolVersion = "2.5.0"
	es9ASN1Path                 = "/gsma/rsp2/asn1"
	es9ASN1MediaType            = "application/x-gsma-rsp-asn1"
	es9JSONMediaType            = "application/json"
	es9JSONExecutedSuccess      = "Executed-Success"
	es9JSONExecutedWithWarning  = "Executed-WithWarning"
)

var (
	errMissingTransport   = errors.New("relay: missing transport")
	errMissingSMDPAddress = errors.New("relay: missing SM-DP+ address")
	errUnknownSession     = errors.New("relay: unknown SM-DP+ relay session")

	tagTransactionID             = bertlv.ContextSpecific.Primitive(0)
	tagEuiccChallenge            = bertlv.ContextSpecific.Primitive(1)
	tagSMDPAddress               = bertlv.ContextSpecific.Primitive(3)
	tagUTF8                      = bertlv.Universal.Primitive(12)
	tagInitiateAuthentication    = bertlv.ContextSpecific.Constructed(57)
	tagHandleNotification        = bertlv.ContextSpecific.Constructed(61)
	tagEUICCInfo1                = bertlv.ContextSpecific.Constructed(32)
	tagRemoteProfileProvisioning = byte(0xa2)
)

// Response is the raw SM-DP+ response returned by a relay transport.
type Response struct {
	Payload   []byte
	NoContent bool
	// NonCompliantReply is set when the SM-DP+ accepted a HandleNotification
	// with a reply other than the empty HTTP 204 that SGP.22 §6.3 requires.
	NonCompliantReply *NotificationReply
}

// NotificationReply describes an SM-DP+ reply to HandleNotification. The
// execution status and codes come from a JSON binding response header.
type NotificationReply struct {
	HTTPStatus      int
	ExecutionStatus string
	SubjectCode     string
	ReasonCode      string
}

// NotificationStatusError is a 2xx JSON HandleNotification reply whose
// functionExecutionStatus is not a delivered status, such as Failed or Expired.
type NotificationStatusError struct {
	Reply NotificationReply
}

func (e *NotificationStatusError) Error() string {
	return fmt.Sprintf("relay: SM-DP+ handleNotification status %s (subject %s, reason %s)",
		e.Reply.ExecutionStatus, e.Reply.SubjectCode, e.Reply.ReasonCode)
}

// NotificationReplyError is a 2xx HandleNotification reply whose body could
// not be parsed.
type NotificationReplyError struct {
	HTTPStatus int
	Err        error
}

func (e *NotificationReplyError) Error() string { return e.Err.Error() }

func (e *NotificationReplyError) Unwrap() error { return e.Err }

// NotificationReplyFromError returns the SM-DP+ reply behind a failed
// HandleNotification, or nil when no reply was received. Codes are read from
// an error body that carries a JSON functionExecutionStatus.
func NotificationReplyFromError(err error) *NotificationReply {
	var execution *NotificationStatusError
	if errors.As(err, &execution) {
		reply := execution.Reply
		return &reply
	}
	var unparsed *NotificationReplyError
	if errors.As(err, &unparsed) {
		return &NotificationReply{HTTPStatus: unparsed.HTTPStatus}
	}
	var status *StatusError
	if !errors.As(err, &status) {
		return nil
	}
	reply := &NotificationReply{HTTPStatus: status.StatusCode}
	var body es9JSONResponse
	if json.Unmarshal([]byte(status.Body), &body) == nil {
		execution := body.Header.FunctionExecutionStatus
		reply.ExecutionStatus = execution.Status
		reply.SubjectCode = execution.StatusCodeData.SubjectCode
		reply.ReasonCode = execution.StatusCodeData.ReasonCode
	}
	return reply
}

// Transport posts an already-formed ES9+ request to an SM-DP+ endpoint.
type Transport interface {
	Post(ctx context.Context, smdpAddress string, endpoint Endpoint, request []byte) (Response, error)
}

// Relay keeps only the routing state required to send all messages in a
// transaction to the same SM-DP+.
type Relay struct {
	Transport Transport

	mu            sync.Mutex
	byTransaction map[string]string
	downloads     map[string]DownloadContext
}

// New creates a Relay using transport.
func New(transport Transport) *Relay {
	return &Relay{Transport: transport}
}

// Active reports whether the relay has an SM-DP+ route for an in-flight
// indirect-download session.
func (r *Relay) Active() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byTransaction) > 0
}

// InitiateAuthentication relays ES9+.InitiateAuthentication.
//
// The IPA posts ESipa InitiateAuthenticationRequestEsipa (BF39), which may
// carry unsigned eIM correlation metadata such as eimTransactionId [2]. The
// SM-DP+ ES9+ InitiateAuthenticationRequest shares tag BF39 but must not
// include those ESipa-only fields, so the outbound request is adapted before
// the SM-DP+ hop. Signed eUICC-originated TLVs on later relay arms stay
// byte-preserving.
func (r *Relay) InitiateAuthentication(ctx context.Context, request []byte) (Response, error) {
	smdpAddress, err := smdpAddressFromInitiateAuthentication(request)
	if err != nil {
		return Response{}, err
	}
	es9Request, err := es9InitiateAuthenticationRequest(request)
	if err != nil {
		return Response{}, err
	}
	response, err := r.post(ctx, smdpAddress, EndpointInitiateAuthentication, es9Request)
	if err != nil {
		return Response{}, err
	}
	r.rememberTransaction(transactionID(es9Request), smdpAddress)
	r.rememberTransaction(transactionID(response.Payload), smdpAddress)
	return response, nil
}

// AuthenticateClient relays ES9+.AuthenticateClient.
func (r *Relay) AuthenticateClient(ctx context.Context, request []byte) (Response, error) {
	smdpAddress, err := r.smdpForTransaction(transactionID(request))
	if err != nil {
		return Response{}, err
	}
	response, err := r.post(ctx, smdpAddress, EndpointAuthenticateClient, request)
	if err != nil {
		return Response{}, err
	}
	r.rememberTransaction(transactionID(response.Payload), smdpAddress)
	return response, nil
}

// GetBoundProfilePackage relays ES9+.GetBoundProfilePackage.
func (r *Relay) GetBoundProfilePackage(ctx context.Context, request []byte) (Response, error) {
	smdpAddress, err := r.smdpForTransaction(transactionID(request))
	if err != nil {
		return Response{}, err
	}
	response, err := r.post(ctx, smdpAddress, EndpointGetBoundProfilePackage, request)
	if err != nil {
		return Response{}, err
	}
	r.rememberTransaction(transactionID(response.Payload), smdpAddress)
	return response, nil
}

// HandleNotification relays ES9+.HandleNotification. A 204 response from the
// SM-DP+ is surfaced as NoContent for the ESipa transport.
func (r *Relay) HandleNotification(ctx context.Context, request []byte) (Response, error) {
	smdpAddress := notificationAddress(request)
	if smdpAddress == "" {
		var err error
		smdpAddress, err = r.smdpForTransaction(transactionID(request))
		if err != nil {
			return Response{}, err
		}
	}
	if smdpAddress == "" {
		return Response{}, errMissingSMDPAddress
	}
	return r.post(ctx, smdpAddress, EndpointHandleNotification, request)
}

// CanHandleNotification reports whether a HandleNotification payload carries
// enough routing metadata for the relay to handle it without using a global
// fallback.
func (r *Relay) CanHandleNotification(request []byte) bool {
	if r == nil {
		return false
	}
	if notificationAddress(request) != "" {
		return true
	}
	transactionID := transactionID(request)
	if len(transactionID) == 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byTransaction == nil {
		return false
	}
	return r.byTransaction[hex.EncodeToString(transactionID)] != ""
}

// CancelSession relays ES9+.CancelSession and forgets the transaction route on
// success.
func (r *Relay) CancelSession(ctx context.Context, request []byte) (Response, error) {
	txID := transactionID(request)
	smdpAddress, err := r.smdpForTransaction(txID)
	if err != nil {
		return Response{}, err
	}
	response, err := r.post(ctx, smdpAddress, EndpointCancelSession, request)
	if err != nil {
		return Response{}, err
	}
	r.forgetTransaction(txID)
	return response, nil
}

func (r *Relay) post(ctx context.Context, smdpAddress string, endpoint Endpoint, request []byte) (Response, error) {
	if r == nil || r.Transport == nil {
		return Response{}, errMissingTransport
	}
	if strings.TrimSpace(smdpAddress) == "" {
		return Response{}, errMissingSMDPAddress
	}
	return r.Transport.Post(ctx, smdpAddress, endpoint, cloneBytes(request))
}

func (r *Relay) rememberTransaction(transactionID []byte, smdpAddress string) {
	if r == nil || len(transactionID) == 0 || smdpAddress == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byTransaction == nil {
		r.byTransaction = make(map[string]string)
	}
	r.byTransaction[hex.EncodeToString(transactionID)] = smdpAddress
}

func (r *Relay) forgetTransaction(transactionID []byte) {
	if r == nil || len(transactionID) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.byTransaction, hex.EncodeToString(transactionID))
}

func (r *Relay) smdpForTransaction(transactionID []byte) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(transactionID) > 0 && r.byTransaction != nil {
		if smdpAddress := r.byTransaction[hex.EncodeToString(transactionID)]; smdpAddress != "" {
			return smdpAddress, nil
		}
	}
	return "", errUnknownSession
}

// StatusError is an HTTP response from the SM-DP+ other than a 2xx.
// StatusCode is the numeric status. Status is the status line, and Body is
// the response body.
type StatusError struct {
	StatusCode int
	Status     string
	Body       string
}

// Error returns the same text the relay used before StatusError existed.
func (e *StatusError) Error() string {
	if e == nil {
		return "relay: SM-DP+ request failed"
	}
	status := e.Status
	if status == "" {
		status = http.StatusText(e.StatusCode)
	}
	return fmt.Sprintf("relay: SM-DP+ returned %s: %s", status, strings.TrimSpace(e.Body))
}

// NotificationBinding is the SGP.22 ES9+ HTTP binding used for one
// HandleNotification request.
type NotificationBinding string

const (
	// NotificationBindingASN1 posts A2 { BF3D } to /gsma/rsp2/asn1 (SGP.22 §6.6).
	NotificationBindingASN1 NotificationBinding = "asn1"
	// NotificationBindingJSON posts {"pendingNotification": base64} to
	// /gsma/rsp2/es9plus/handleNotification (SGP.22 §6.5).
	NotificationBindingJSON NotificationBinding = "json"
)

type notificationBindingKey struct{}

// WithNotificationBinding returns a context that selects binding for a
// HandleNotification sent with it.
func WithNotificationBinding(ctx context.Context, binding NotificationBinding) context.Context {
	return context.WithValue(ctx, notificationBindingKey{}, binding)
}

// NotificationBindingFromContext returns the binding selected on ctx. A
// context without one selects NotificationBindingASN1.
func NotificationBindingFromContext(ctx context.Context) NotificationBinding {
	if ctx != nil {
		if binding, ok := ctx.Value(notificationBindingKey{}).(NotificationBinding); ok && binding == NotificationBindingJSON {
			return NotificationBindingJSON
		}
	}
	return NotificationBindingASN1
}

// HTTPTransport posts raw relay payloads using the SGP.22 ES9+ ASN.1 HTTP
// binding and euicc-go's HTTP client configuration so the SGP.26 CI root bundle
// is trusted. A HandleNotification whose context selects
// NotificationBindingJSON uses the SGP.22 JSON binding instead.
type HTTPTransport struct {
	HTTPClient           *http.Client
	AdminProtocolVersion string
}

// Post sends a raw ES9+ function message to smdpAddress using the ASN.1
// RemoteProfileProvisioningRequest wrapper required by SGP.22.
func (t HTTPTransport) Post(ctx context.Context, smdpAddress string, endpoint Endpoint, payload []byte) (Response, error) {
	if endpoint == EndpointHandleNotification && NotificationBindingFromContext(ctx) == NotificationBindingJSON {
		return t.postJSONNotification(ctx, smdpAddress, payload)
	}
	target, err := endpointURL(smdpAddress)
	if err != nil {
		return Response{}, err
	}
	requestPayload, err := wrapRemoteProfileProvisioning(payload)
	if err != nil {
		return Response{}, err
	}
	status, body, err := t.do(ctx, target, es9ASN1MediaType, requestPayload)
	if err != nil {
		return Response{}, err
	}
	if status == http.StatusNoContent {
		return Response{NoContent: true}, nil
	}
	responsePayload, err := unwrapRemoteProfileProvisioning(body)
	if err != nil {
		if endpoint == EndpointHandleNotification {
			return Response{}, &NotificationReplyError{HTTPStatus: status, Err: err}
		}
		return Response{}, err
	}
	response := Response{Payload: responsePayload}
	if endpoint == EndpointHandleNotification {
		response.NonCompliantReply = &NotificationReply{HTTPStatus: status}
	}
	return response, nil
}

// postJSONNotification sends ES9+.HandleNotification over the SGP.22 JSON
// binding with the base64 PendingNotification from inside BF3D. The function
// has no output data (SGP.22 §5.6.4), so an empty 204 is success. Any other
// 2xx is also delivered, and reported as NonCompliantReply, when its body is
// empty or its functionExecutionStatus is absent, Executed-Success or
// Executed-WithWarning; resending would only duplicate the notification.
func (t HTTPTransport) postJSONNotification(ctx context.Context, smdpAddress string, payload []byte) (Response, error) {
	pending, err := pendingNotificationFromHandleNotification(payload)
	if err != nil {
		return Response{}, err
	}
	base, err := smdpBaseURL(smdpAddress)
	if err != nil {
		return Response{}, err
	}
	requestBody, err := json.Marshal(es9JSONHandleNotificationRequest{
		PendingNotification: base64.StdEncoding.EncodeToString(pending),
	})
	if err != nil {
		return Response{}, err
	}
	target := base.JoinPath(strings.TrimPrefix(string(EndpointHandleNotification), "/"))
	status, body, err := t.do(ctx, target, es9JSONMediaType, requestBody)
	if err != nil {
		return Response{}, err
	}
	if status == http.StatusNoContent {
		return Response{NoContent: true}, nil
	}
	reply := &NotificationReply{HTTPStatus: status}
	if len(bytes.TrimSpace(body)) == 0 {
		return Response{NoContent: true, NonCompliantReply: reply}, nil
	}
	var response es9JSONResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return Response{}, &NotificationReplyError{HTTPStatus: status, Err: fmt.Errorf("relay: invalid SM-DP+ handleNotification JSON response: %w", err)}
	}
	execution := response.Header.FunctionExecutionStatus
	reply.ExecutionStatus = execution.Status
	reply.SubjectCode = execution.StatusCodeData.SubjectCode
	reply.ReasonCode = execution.StatusCodeData.ReasonCode
	switch execution.Status {
	case "", es9JSONExecutedSuccess, es9JSONExecutedWithWarning:
		return Response{NoContent: true, NonCompliantReply: reply}, nil
	}
	return Response{}, &NotificationStatusError{Reply: *reply}
}

// do posts body and returns the HTTP status and response body. A status above
// 299 is returned as *StatusError.
func (t HTTPTransport) do(ctx context.Context, target *url.URL, contentType string, body []byte) (int, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	request.Header = t.header(contentType)
	client := t.HTTPClient
	if client == nil {
		client = driver.NewHTTPClient(slog.Default(), 60*time.Second)
	}
	httpResponse, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		_ = httpResponse.Body.Close()
	}()
	if httpResponse.StatusCode == http.StatusNoContent {
		return http.StatusNoContent, nil, nil
	}
	responseBody, err := io.ReadAll(httpResponse.Body)
	if err != nil {
		return 0, nil, err
	}
	if httpResponse.StatusCode > 299 {
		return 0, nil, &StatusError{
			StatusCode: httpResponse.StatusCode,
			Status:     httpResponse.Status,
			Body:       string(responseBody),
		}
	}
	return httpResponse.StatusCode, responseBody, nil
}

func (t HTTPTransport) header(contentType string) http.Header {
	version := strings.TrimSpace(t.AdminProtocolVersion)
	if version == "" {
		version = defaultAdminProtocolVersion
	}
	header := (&euichttp.Client{AdminProtocolVersion: version}).Header()
	header.Set("Content-Type", contentType)
	return header
}

type es9JSONHandleNotificationRequest struct {
	PendingNotification string `json:"pendingNotification"`
}

type es9JSONResponse struct {
	Header struct {
		FunctionExecutionStatus struct {
			Status         string `json:"status"`
			StatusCodeData struct {
				SubjectCode string `json:"subjectCode"`
				ReasonCode  string `json:"reasonCode"`
			} `json:"statusCodeData"`
		} `json:"functionExecutionStatus"`
	} `json:"header"`
}

// pendingNotificationFromHandleNotification returns the one PendingNotification
// TLV inside an ES9+ HandleNotification (BF3D).
func pendingNotificationFromHandleNotification(payload []byte) ([]byte, error) {
	tag, content, err := tlvContent(payload)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(tag, tagHandleNotification) {
		return nil, fmt.Errorf("relay: handleNotification tag %x, want bf3d", tag)
	}
	if _, _, err := tlvContent(content); err != nil {
		return nil, fmt.Errorf("relay: handleNotification must contain one PendingNotification: %w", err)
	}
	return cloneBytes(content), nil
}

func endpointURL(smdpAddress string) (*url.URL, error) {
	base, err := smdpBaseURL(smdpAddress)
	if err != nil {
		return nil, err
	}
	return base.JoinPath(strings.TrimPrefix(es9ASN1Path, "/")), nil
}

func smdpBaseURL(smdpAddress string) (*url.URL, error) {
	raw := strings.TrimSpace(smdpAddress)
	if raw == "" {
		return nil, errMissingSMDPAddress
	}
	if !strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "http://") {
		raw = "https://" + raw
	}
	base, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if base.Host == "" {
		return nil, fmt.Errorf("relay: invalid SM-DP+ address %q", smdpAddress)
	}
	return base, nil
}

func wrapRemoteProfileProvisioning(payload []byte) ([]byte, error) {
	if _, _, err := tlvContent(payload); err != nil {
		return nil, err
	}
	out := []byte{tagRemoteProfileProvisioning}
	out = append(out, encodeDERLength(len(payload))...)
	out = append(out, cloneBytes(payload)...)
	return out, nil
}

func unwrapRemoteProfileProvisioning(payload []byte) ([]byte, error) {
	tag, content, err := tlvContent(payload)
	if err != nil {
		return nil, err
	}
	if len(tag) != 1 || tag[0] != tagRemoteProfileProvisioning {
		return nil, fmt.Errorf("relay: SM-DP+ response has tag %x, want a2", tag)
	}
	if _, _, err := tlvContent(content); err != nil {
		return nil, fmt.Errorf("relay: invalid RemoteProfileProvisioningResponse child: %w", err)
	}
	return cloneBytes(content), nil
}

func tlvContent(data []byte) ([]byte, []byte, error) {
	tag, length, headerLen, err := tlvHeader(data)
	if err != nil {
		return nil, nil, err
	}
	if len(data)-headerLen != length {
		return nil, nil, errors.New("relay: trailing or truncated BER-TLV payload")
	}
	return tag, data[headerLen:], nil
}

func tlvHeader(data []byte) ([]byte, int, int, error) {
	if len(data) == 0 {
		return nil, 0, 0, errors.New("relay: empty BER-TLV payload")
	}
	index := 1
	if data[0]&0x1f == 0x1f {
		for {
			if index >= len(data) {
				return nil, 0, 0, errors.New("relay: truncated BER-TLV tag")
			}
			b := data[index]
			index++
			if b&0x80 == 0 {
				break
			}
		}
	}
	if index >= len(data) {
		return nil, 0, 0, errors.New("relay: missing BER-TLV length")
	}
	lengthByte := data[index]
	index++
	if lengthByte&0x80 == 0 {
		return cloneBytes(data[:index-1]), int(lengthByte), index, nil
	}
	lengthOctets := int(lengthByte & 0x7f)
	if lengthOctets == 0 {
		return nil, 0, 0, errors.New("relay: indefinite BER-TLV length is not supported")
	}
	if lengthOctets > len(data)-index {
		return nil, 0, 0, errors.New("relay: truncated BER-TLV length")
	}
	length := 0
	for _, b := range data[index : index+lengthOctets] {
		length = length<<8 | int(b)
	}
	index += lengthOctets
	return cloneBytes(data[:index-lengthOctets-1]), length, index, nil
}

func encodeDERLength(length int) []byte {
	if length < 0 {
		panic("negative length")
	}
	if length < 0x80 {
		return []byte{byte(length)}
	}
	var reversed [8]byte
	count := 0
	for value := length; value > 0; value >>= 8 {
		reversed[count] = byte(value)
		count++
	}
	out := make([]byte, 1+count)
	out[0] = 0x80 | byte(count)
	for index := range count {
		out[1+index] = reversed[count-1-index]
	}
	return out
}

func smdpAddressFromInitiateAuthentication(data []byte) (string, error) {
	tlv, err := parseTLV(data)
	if err != nil {
		return "", err
	}
	child := firstTLV(tlv, tagSMDPAddress)
	if child == nil || len(child.Value) == 0 {
		return "", errMissingSMDPAddress
	}
	return string(child.Value), nil
}

// es9InitiateAuthenticationRequest adapts ESipa BF39
// InitiateAuthenticationRequestEsipa to ES9+ InitiateAuthenticationRequest.
// Only ES9+ children are kept: euiccChallenge [1], smdpAddress [3], and
// EUICCInfo1 (BF20). ESipa-only unsigned metadata such as eimTransactionId [2]
// is stripped. Child TLV bytes that remain are copied verbatim.
func es9InitiateAuthenticationRequest(data []byte) ([]byte, error) {
	tag, content, err := tlvContent(data)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(tag, tagInitiateAuthentication) {
		return nil, fmt.Errorf("relay: initiateAuthentication tag %x, want bf39", tag)
	}
	kept := make([]byte, 0, len(content))
	stripped := false
	rest := content
	for len(rest) > 0 {
		childTag, childLen, headerLen, err := tlvHeader(rest)
		if err != nil {
			return nil, err
		}
		total := headerLen + childLen
		if total > len(rest) {
			return nil, errors.New("relay: truncated BER-TLV child")
		}
		if keepES9InitiateAuthenticationChild(childTag) {
			kept = append(kept, rest[:total]...)
		} else {
			stripped = true
		}
		rest = rest[total:]
	}
	if !stripped {
		return cloneBytes(data), nil
	}
	out := append(cloneBytes(tag), encodeDERLength(len(kept))...)
	out = append(out, kept...)
	return out, nil
}

func keepES9InitiateAuthenticationChild(tag []byte) bool {
	return bytes.Equal(tag, tagEuiccChallenge) ||
		bytes.Equal(tag, tagSMDPAddress) ||
		bytes.Equal(tag, tagEUICCInfo1)
}

func transactionID(data []byte) []byte {
	tlv, err := parseTLV(data)
	if err != nil {
		return nil
	}
	if child := firstTLV(tlv, tagTransactionID); child != nil {
		return cloneBytes(child.Value)
	}
	return nil
}

func notificationAddress(data []byte) string {
	tlv, err := parseTLV(data)
	if err != nil {
		return ""
	}
	if child := firstTLV(tlv, tagUTF8); child != nil {
		return string(child.Value)
	}
	return ""
}

func parseTLV(data []byte) (*bertlv.TLV, error) {
	if len(data) == 0 {
		return nil, errors.New("relay: empty BER-TLV payload")
	}
	reader := bytes.NewReader(data)
	tlv := new(bertlv.TLV)
	n, err := tlv.ReadFrom(reader)
	if err != nil {
		return nil, err
	}
	if n != int64(len(data)) || reader.Len() != 0 {
		return nil, errors.New("relay: trailing data after BER-TLV payload")
	}
	return tlv, nil
}

func firstTLV(tlv *bertlv.TLV, tag bertlv.Tag) *bertlv.TLV {
	if tlv == nil {
		return nil
	}
	if tlv.Tag.Equal(tag) {
		return tlv
	}
	for _, child := range tlv.Children {
		if found := firstTLV(child, tag); found != nil {
			return found
		}
	}
	return nil
}

func cloneBytes(value []byte) []byte {
	if value == nil {
		return nil
	}
	out := make([]byte, len(value))
	copy(out, value)
	return out
}
