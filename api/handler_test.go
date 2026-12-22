package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/damonto/euicc-go/bertlv"
	protocolasn1 "github.com/openiotrsp/openiotrsp/asn1"
	"github.com/openiotrsp/openiotrsp/esipa"
	"github.com/openiotrsp/openiotrsp/euiccpkg"
	"github.com/openiotrsp/openiotrsp/mockipa"
	"github.com/openiotrsp/openiotrsp/profiledownload"
	signingfile "github.com/openiotrsp/openiotrsp/signing/file"
	"github.com/openiotrsp/openiotrsp/storage"
	"github.com/openiotrsp/openiotrsp/storage/memory"
)

const (
	testEID = "89049032000000000000000000000001"
	// SGP.22 Iccid is OCTET STRING (SIZE(10)).
	testICCID = "89101122334455667788"
)

var nextMockNotificationSequence atomic.Int64

func TestProfileDownloadEndpointCompletesThroughMockIPA(t *testing.T) {
	t.Parallel()

	store := memory.New()
	server := newTestServer(t, store, DefaultTenantResolver{})

	queued := postJSON[enqueueResponse](t, server, "/v1/profile-downloads", map[string]any{
		"eid":            testEID,
		"activationCode": "1$smdpp.test.rsp.sysmocom.de$TS48V1-B-UNIQUE",
	}, http.StatusAccepted)
	if len(queued.Operations) != 1 {
		t.Fatalf("queued operations = %#v, want one", queued.Operations)
	}

	runMockIPAOnce(t, server)

	// The activation code's matching ID, TS48V1-B-UNIQUE, is not an ICCID, and
	// SGP.22 section 3.1.3 installs a downloaded profile disabled. Nothing about
	// the installed profile is knowable from the trigger, so the inventory stays
	// empty until the first listProfileInfo reports the eUICC's own view.
	status := getJSON[statusResponse](t, server, "/v1/devices/"+testEID+"/status", http.StatusOK)
	if len(status.Profiles) != 0 {
		t.Fatalf("status = %#v, want no profile synthesised from the activation code", status)
	}
	notifications := getJSON[notificationsResponse](t, server, "/v1/devices/"+testEID+"/notifications", http.StatusOK)
	if len(notifications.Notifications) != 1 || notifications.Notifications[0].Kind != "install" || notifications.Notifications[0].PayloadBase64 == "" {
		t.Fatalf("notifications = %#v, want one persisted install notification", notifications)
	}
	result := getJSON[operationResultResponse](t, server, "/v1/operations/"+itoa(queued.Operations[0].ID), http.StatusOK)
	if result.Operation.Status != string(storage.OperationDone) || result.Result == nil {
		t.Fatalf("operation result = %#v, want done result", result)
	}
}

// TestProfileDownloadRejectsMalformedActivationCode uses the code that reached a
// real eUICC before the trigger builder validated it: the SGP.22 section 4.1
// format version is missing, so the card rejected the download with no ES9+
// attempt. The eIM must refuse it before anything is signed or queued.
func TestProfileDownloadRejectsMalformedActivationCode(t *testing.T) {
	t.Parallel()

	store := memory.New()
	server := newTestServer(t, store, DefaultTenantResolver{})

	postJSON[errorResponse](t, server, "/v1/profile-downloads", map[string]any{
		"eid":            testEID,
		"activationCode": "$tlt.prod.ondemandconnectivity.com$EA5E356CE67A71744F8C23097B859D16",
	}, http.StatusBadRequest)

	pending, err := store.FetchPendingOperations(context.Background(), storage.DefaultTenantID, testEID, 10)
	if err != nil {
		t.Fatalf("FetchPendingOperations() error = %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending = %#v, want nothing queued for a malformed activation code", pending)
	}
}

// TestProfileOperationRejectsNonICCIDPathSegment uses the SM-DP+ matching ID an
// operator aimed a disable at after it had been recorded as a profile: 32 bytes
// where SGP.22 Iccid is 10. The eUICC can only reject such a PSMO, and it
// consumes a counter value doing so, so the route refuses it before signing.
func TestProfileOperationRejectsNonICCIDPathSegment(t *testing.T) {
	t.Parallel()

	store := memory.New()
	server := newTestServer(t, store, DefaultTenantResolver{})
	const matchingID = "ea5e356ce67a71744f8c23097b859d16c398b73c6f010e7ab7e4aea7e3317190"

	for _, route := range []string{"/enable", "/disable", "/fallback"} {
		postJSON[errorResponse](t, server, "/v1/devices/"+testEID+"/profiles/"+matchingID+route, nil, http.StatusBadRequest)
	}
	deleteResponse := doRequest(t, server, http.MethodDelete, "/v1/devices/"+testEID+"/profiles/"+matchingID, nil)
	if deleteResponse.Code != http.StatusBadRequest {
		t.Fatalf("DELETE status = %d body = %s, want %d", deleteResponse.Code, deleteResponse.Body.String(), http.StatusBadRequest)
	}

	pending, err := store.FetchPendingOperations(context.Background(), storage.DefaultTenantID, testEID, 10)
	if err != nil {
		t.Fatalf("FetchPendingOperations() error = %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending = %#v, want nothing queued for a non-ICCID path segment", pending)
	}
}

func TestEUICCDataEndpointCompletesThroughMockIPA(t *testing.T) {
	t.Parallel()

	store := memory.New()
	server := newTestServer(t, store, DefaultTenantResolver{})

	queued := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/euicc-data/fetch", map[string]any{
		"tagListHex":                  "bf20bf22a0a8",
		"notificationSeqNumber":       7,
		"euiccPackageResultSeqNumber": 9,
	}, http.StatusAccepted)
	if len(queued.Operations) != 1 {
		t.Fatalf("queued operations = %#v, want one", queued.Operations)
	}

	runMockIPAOnce(t, server)

	data := getJSON[euiccDataResponse](t, server, "/v1/devices/"+testEID+"/euicc-data", http.StatusOK)
	if data.EUICCInfo1Base64 == "" || data.IPACapabilitiesBase64 == "" {
		t.Fatalf("eUICC data = %#v, want eUICCInfo1 and IPA capabilities", data)
	}
	if len(data.CertificateIdentifiers) == 0 {
		t.Fatalf("certificate identifiers = %#v, want CI identifiers from eUICCInfo", data.CertificateIdentifiers)
	}
	if len(data.Profiles) != 0 {
		t.Fatalf("profiles = %#v, want empty inventory before download", data.Profiles)
	}
	assertOperationDone(t, server, queued.Operations[0].ID)
}

func TestProfileLifecycleEndpointsCompleteThroughMockIPA(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	if err := store.RegisterDevice(ctx, storage.DefaultTenantID, storage.Device{EID: testEID}); err != nil {
		t.Fatalf("RegisterDevice() error = %v", err)
	}
	if err := store.SetProfileState(ctx, storage.DefaultTenantID, storage.ProfileState{
		EID:       testEID,
		ICCID:     testICCID,
		IsEnabled: false,
	}); err != nil {
		t.Fatalf("SetProfileState() error = %v", err)
	}
	server := newTestServer(t, store, DefaultTenantResolver{})

	enable := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/"+testICCID+"/enable", nil, http.StatusAccepted)
	runMockIPAOnce(t, server)
	assertProfileState(t, server, testICCID, true)
	assertOperationDone(t, server, enable.Operations[0].ID)

	disable := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/"+testICCID+"/disable", nil, http.StatusAccepted)
	runMockIPAOnce(t, server)
	assertProfileState(t, server, testICCID, false)
	assertOperationDone(t, server, disable.Operations[0].ID)

	deleteResponse := doRequest(t, server, http.MethodDelete, "/v1/devices/"+testEID+"/profiles/"+testICCID, nil)
	if deleteResponse.Code != http.StatusAccepted {
		t.Fatalf("DELETE status = %d body = %s, want %d", deleteResponse.Code, deleteResponse.Body.String(), http.StatusAccepted)
	}
	runMockIPAOnce(t, server)
	status := getJSON[statusResponse](t, server, "/v1/devices/"+testEID+"/status", http.StatusOK)
	if len(status.Profiles) != 0 {
		t.Fatalf("profiles after delete = %#v, want none", status.Profiles)
	}
	notifications := getJSON[notificationsResponse](t, server, "/v1/devices/"+testEID+"/notifications", http.StatusOK)
	gotKinds := make([]string, 0, len(notifications.Notifications))
	for _, notification := range notifications.Notifications {
		gotKinds = append(gotKinds, notification.Kind)
		if notification.SequenceNumber <= 0 || notification.PayloadBase64 == "" {
			t.Fatalf("notification = %#v, want sequence and payload", notification)
		}
	}
	if !reflect.DeepEqual(gotKinds, []string{"enable", "disable", "delete"}) {
		t.Fatalf("notification kinds = %#v, want enable/disable/delete", gotKinds)
	}
}

func TestEnableProfileQueuesRollbackFlag(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		body         any
		wantRollback bool
	}{
		{name: "empty body", body: nil, wantRollback: false},
		{name: "field absent", body: map[string]any{}, wantRollback: false},
		{name: "rollback false", body: map[string]any{"rollback": false}, wantRollback: false},
		{name: "rollback true", body: map[string]any{"rollback": true}, wantRollback: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			store := memory.New()
			server := newTestServer(t, store, DefaultTenantResolver{})
			postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/"+testICCID+"/enable", tt.body, http.StatusAccepted)

			pending, err := store.FetchPendingOperations(context.Background(), storage.DefaultTenantID, testEID, 1)
			if err != nil {
				t.Fatalf("FetchPendingOperations() error = %v", err)
			}
			if len(pending) != 1 {
				t.Fatalf("pending operations = %d, want 1", len(pending))
			}
			var request protocolasn1.EuiccPackageRequest
			if err := protocolasn1.Decode(pending[0].Payload, &request); err != nil {
				t.Fatalf("Decode(EuiccPackageRequest) error = %v", err)
			}
			psmos := request.EuiccPackageSigned.EuiccPackage.PSMOs
			if len(psmos) != 1 || psmos[0].Operation != protocolasn1.PsmoEnable {
				t.Fatalf("queued PSMOs = %#v, want one enable operation", psmos)
			}
			if psmos[0].RollbackFlag != tt.wantRollback {
				t.Fatalf("RollbackFlag = %v, want %v", psmos[0].RollbackFlag, tt.wantRollback)
			}
		})
	}
}

func TestListProfileInfoEnqueuesEuiccPackage(t *testing.T) {
	t.Parallel()

	store := memory.New()
	server := newTestServer(t, store, DefaultTenantResolver{})
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/list", nil, http.StatusAccepted)

	pending, err := store.FetchPendingOperations(context.Background(), storage.DefaultTenantID, testEID, 1)
	if err != nil {
		t.Fatalf("FetchPendingOperations() error = %v", err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending operations = %d, want 1", len(pending))
	}
	if pending[0].Kind != storage.OperationEuiccPackage {
		t.Fatalf("operation kind = %q, want euicc-package", pending[0].Kind)
	}
	var request protocolasn1.EuiccPackageRequest
	if err := protocolasn1.Decode(pending[0].Payload, &request); err != nil {
		t.Fatalf("Decode(EuiccPackageRequest) error = %v", err)
	}
	psmos := request.EuiccPackageSigned.EuiccPackage.PSMOs
	if len(psmos) != 1 || psmos[0].Operation != protocolasn1.PsmoListProfileInfo {
		t.Fatalf("queued PSMOs = %#v, want one listProfileInfo operation", psmos)
	}
}

func TestListProfileInfoCustomTagList(t *testing.T) {
	t.Parallel()

	store := memory.New()
	server := newTestServer(t, store, DefaultTenantResolver{})
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/list", map[string]any{
		"tagListHex": "5a9f709f26",
	}, http.StatusAccepted)

	pending, err := store.FetchPendingOperations(context.Background(), storage.DefaultTenantID, testEID, 1)
	if err != nil {
		t.Fatalf("FetchPendingOperations() error = %v", err)
	}
	var request protocolasn1.EuiccPackageRequest
	if err := protocolasn1.Decode(pending[0].Payload, &request); err != nil {
		t.Fatalf("Decode(EuiccPackageRequest) error = %v", err)
	}
	tagListTLV := request.EuiccPackageSigned.EuiccPackage.PSMOs[0].ProfileInfoListRequest.First(bertlv.Application.Primitive(28))
	if tagListTLV == nil {
		t.Fatal("ProfileInfoListRequest missing tagList")
	}
	want := []byte{0x5a, 0x9f, 0x70, 0x9f, 0x26}
	if !bytes.Equal(tagListTLV.Value, want) {
		t.Fatalf("tagList = %x, want %x", tagListTLV.Value, want)
	}
}

func TestPSMOEndpointsCompleteThroughMockIPA(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	if err := store.RegisterDevice(ctx, storage.DefaultTenantID, storage.Device{EID: testEID}); err != nil {
		t.Fatalf("RegisterDevice() error = %v", err)
	}
	device := mockipa.NewDeviceState()
	device.SeedProfile(testICCID, false, true)
	if err := store.SetProfileState(ctx, storage.DefaultTenantID, storage.ProfileState{
		EID:       testEID,
		ICCID:     testICCID,
		IsEnabled: false,
	}); err != nil {
		t.Fatalf("SetProfileState() error = %v", err)
	}
	server := newTestServer(t, store, DefaultTenantResolver{})

	list := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/list", nil, http.StatusAccepted)
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, list.Operations[0].ID)
	assertProfileFallback(t, server, testICCID, true)

	setFallback := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/"+testICCID+"/fallback", nil, http.StatusAccepted)
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, setFallback.Operations[0].ID)
	assertProfileFallback(t, server, testICCID, true)

	unsetResponse := doRequest(t, server, http.MethodDelete, "/v1/devices/"+testEID+"/profiles/fallback", nil)
	if unsetResponse.Code != http.StatusAccepted {
		t.Fatalf("DELETE fallback status = %d body = %s, want %d", unsetResponse.Code, unsetResponse.Body.String(), http.StatusAccepted)
	}
	var unset enqueueResponse
	if err := json.NewDecoder(unsetResponse.Body).Decode(&unset); err != nil {
		t.Fatalf("Decode(unset fallback) error = %v", err)
	}
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, unset.Operations[0].ID)
	assertProfileFallback(t, server, testICCID, false)

	configure := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/immediate-enable", map[string]any{
		"immediateEnableFlag": true,
		"defaultSmdpOid":      "1.2.840.113549",
		"defaultSmdpAddress":  "smdp.example",
	}, http.StatusAccepted)
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, configure.Operations[0].ID)

	getRAT := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/get-rat", nil, http.StatusAccepted)
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, getRAT.Operations[0].ID)

	setDefault := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/default-dp-address", map[string]any{
		"defaultDpAddress": "smdp.example",
	}, http.StatusAccepted)
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, setDefault.Operations[0].ID)
}

func TestEIMConfigurationEndpointsCompleteThroughMockIPA(t *testing.T) {
	t.Parallel()

	store := memory.New()
	server := newTestServer(t, store, DefaultTenantResolver{})
	device := mockipa.NewDeviceState()

	add := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/eims", map[string]any{
		"eimFqdn":      "test.eim",
		"counterValue": 1,
	}, http.StatusAccepted)
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, add.Operations[0].ID)
	assertAssociatedEIMState(t, server, "test.eim", 1, 1)

	update := putJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/eims/test.eim", map[string]any{
		"eimFqdn":      "test.eim",
		"counterValue": 2,
	}, http.StatusAccepted)
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, update.Operations[0].ID)
	assertAssociatedEIMState(t, server, "test.eim", 2, 1)

	list := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/eims/list", nil, http.StatusAccepted)
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, list.Operations[0].ID)

	deleteResponse := doRequest(t, server, http.MethodDelete, "/v1/devices/"+testEID+"/eims/test.eim", nil)
	if deleteResponse.Code != http.StatusAccepted {
		t.Fatalf("DELETE eIM status = %d body = %s, want %d", deleteResponse.Code, deleteResponse.Body.String(), http.StatusAccepted)
	}
	var deleted enqueueResponse
	if err := json.NewDecoder(deleteResponse.Body).Decode(&deleted); err != nil {
		t.Fatalf("Decode(delete eIM) error = %v", err)
	}
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, deleted.Operations[0].ID)
	status := getJSON[eimStatusResponse](t, server, "/v1/devices/"+testEID+"/eims", http.StatusOK)
	if len(status.EIMs) != 0 {
		t.Fatalf("associated eIMs after delete = %#v, want none", status.EIMs)
	}
	if !status.BootstrapAllowed {
		t.Fatalf("bootstrapAllowed = false after last eIM delete, want true")
	}
}

func TestAssociationTokenLearnedThroughMockIPA(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.New()
	if err := store.RegisterDevice(ctx, storage.DefaultTenantID, storage.Device{EID: testEID}); err != nil {
		t.Fatalf("RegisterDevice() error = %v", err)
	}
	if err := store.SetProfileState(ctx, storage.DefaultTenantID, storage.ProfileState{
		EID:       testEID,
		ICCID:     testICCID,
		IsEnabled: false,
	}); err != nil {
		t.Fatalf("SetProfileState() error = %v", err)
	}
	server := newTestServer(t, store, DefaultTenantResolver{})
	device := mockipa.NewDeviceState()
	device.SeedProfile(testICCID, false, false)
	device.AssociationTokens = map[string]int64{"test.eim": 16}

	first := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/"+testICCID+"/enable", nil, http.StatusAccepted)
	runMockIPAOnce(t, server, device)
	failed := getJSON[operationResultResponse](t, server, "/v1/operations/"+itoa(first.Operations[0].ID), http.StatusOK)
	if failed.Operation.Status != string(storage.OperationFailed) || failed.Result == nil || failed.Result.Reason == "" {
		t.Fatalf("first operation = %#v, want failed with candidate reason", failed)
	}

	pending, err := store.FetchPendingOperations(ctx, storage.DefaultTenantID, testEID, 10)
	if err != nil {
		t.Fatalf("FetchPendingOperations() error = %v", err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending after candidate = %#v, want one re-signed package", pending)
	}
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, pending[0].ID)
	assertAssociatedEIMState(t, server, "test.eim", 1, 16)
	assertProfileState(t, server, testICCID, true)

	disable := postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/"+testICCID+"/disable", nil, http.StatusAccepted)
	runMockIPAOnce(t, server, device)
	assertOperationDone(t, server, disable.Operations[0].ID)
	assertProfileState(t, server, testICCID, false)
}

func TestInitialEIMBootstrapEndpoints(t *testing.T) {
	t.Parallel()

	store := memory.New()
	server := newTestServer(t, store, DefaultTenantResolver{})

	missingFQDN, err := json.Marshal(map[string]any{"counterValue": 1})
	if err != nil {
		t.Fatalf("Marshal(missing FQDN) error = %v", err)
	}
	response := doRequest(t, server, http.MethodPost, "/v1/eims/initial-configuration", bytes.NewReader(missingFQDN))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("initial config without eimFqdn status = %d body = %s, want %d", response.Code, response.Body.String(), http.StatusBadRequest)
	}

	config := postJSON[eimConfigurationResponse](t, server, "/v1/eims/initial-configuration", map[string]any{
		"eimFqdn":      "test.eim",
		"counterValue": 1,
	}, http.StatusOK)
	if config.EIMID != "test.eim" || config.Config.EIMFQDN != "test.eim" || config.Config.CounterValue == nil || *config.Config.CounterValue != 1 || config.PayloadBase64 == "" {
		t.Fatalf("initial config response = %#v, want provisioning-ready test.eim config", config)
	}

	association := postJSON[initialEIMAssociationResponse](t, server, "/v1/devices/"+testEID+"/eims/initial-association", map[string]any{
		"associationToken": 42,
	}, http.StatusOK)
	if association.BootstrapAllowed || association.EIM.AssociationToken == nil || *association.EIM.AssociationToken != 42 {
		t.Fatalf("initial association response = %#v, want token 42 and bootstrap disabled", association)
	}
	assertAssociatedEIMState(t, server, "test.eim", 1, 42)
}

func TestDefaultTenantResolverQueuesUnderDefaultTenant(t *testing.T) {
	t.Parallel()

	store := memory.New()
	server := newTestServer(t, store, DefaultTenantResolver{})
	postJSON[enqueueResponse](t, server, "/v1/profile-downloads", map[string]any{
		"eid":            testEID,
		"activationCode": "1$smdpp.example$match",
	}, http.StatusAccepted)

	pending, err := store.FetchPendingOperations(context.Background(), storage.DefaultTenantID, testEID, 1)
	if err != nil {
		t.Fatalf("FetchPendingOperations(default tenant) error = %v", err)
	}
	if len(pending) != 1 {
		t.Fatalf("default tenant pending = %d, want 1", len(pending))
	}
}

func TestEveryEndpointResolvesTenant(t *testing.T) {
	t.Parallel()

	store := memory.New()
	resolver := &recordingResolver{tenantID: storage.DefaultTenantID}
	server := newTestServer(t, store, resolver)
	queued := postJSON[enqueueResponse](t, server, "/v1/profile-downloads", map[string]any{
		"eid":            testEID,
		"activationCode": "1$smdpp.example$match",
	}, http.StatusAccepted)
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/"+testICCID+"/enable", nil, http.StatusAccepted)
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/"+testICCID+"/disable", nil, http.StatusAccepted)
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/"+testICCID+"/fallback", nil, http.StatusAccepted)
	fallbackDeleteResponse := doRequest(t, server, http.MethodDelete, "/v1/devices/"+testEID+"/profiles/fallback", nil)
	if fallbackDeleteResponse.Code != http.StatusAccepted {
		t.Fatalf("DELETE fallback status = %d body = %s, want %d", fallbackDeleteResponse.Code, fallbackDeleteResponse.Body.String(), http.StatusAccepted)
	}
	deleteResponse := doRequest(t, server, http.MethodDelete, "/v1/devices/"+testEID+"/profiles/"+testICCID, nil)
	if deleteResponse.Code != http.StatusAccepted {
		t.Fatalf("DELETE status = %d body = %s, want %d", deleteResponse.Code, deleteResponse.Body.String(), http.StatusAccepted)
	}
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/list", nil, http.StatusAccepted)
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/get-rat", nil, http.StatusAccepted)
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/immediate-enable", map[string]any{"immediateEnableFlag": true}, http.StatusAccepted)
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/profiles/default-dp-address", map[string]any{"defaultDpAddress": "smdp.example"}, http.StatusAccepted)
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/eims", map[string]any{"counterValue": 1}, http.StatusAccepted)
	putJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/eims/test.eim", map[string]any{"counterValue": 2}, http.StatusAccepted)
	eimDeleteResponse := doRequest(t, server, http.MethodDelete, "/v1/devices/"+testEID+"/eims/test.eim", nil)
	if eimDeleteResponse.Code != http.StatusAccepted {
		t.Fatalf("DELETE eIM status = %d body = %s, want %d", eimDeleteResponse.Code, eimDeleteResponse.Body.String(), http.StatusAccepted)
	}
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/eims/list", nil, http.StatusAccepted)
	postJSON[enqueueResponse](t, server, "/v1/devices/"+testEID+"/euicc-data/fetch", nil, http.StatusAccepted)
	if err := store.SetEUICCState(context.Background(), storage.DefaultTenantID, storage.EUICCState{
		EID:                testEID,
		DefaultSMDPAddress: "smdp.example",
	}); err != nil {
		t.Fatalf("SetEUICCState() error = %v", err)
	}
	getJSON[euiccDataResponse](t, server, "/v1/devices/"+testEID+"/euicc-data", http.StatusOK)
	getJSON[eimStatusResponse](t, server, "/v1/devices/"+testEID+"/eims", http.StatusOK)
	getJSON[statusResponse](t, server, "/v1/devices/"+testEID+"/status", http.StatusOK)
	getJSON[operationResultResponse](t, server, "/v1/operations/"+itoa(queued.Operations[0].ID), http.StatusOK)

	if got := resolver.calls.Load(); got != 19 {
		t.Fatalf("tenant resolver calls = %d, want 19", got)
	}
}

func TestForwardNotificationRoute(t *testing.T) {
	t.Parallel()

	handler := NewHandler(memory.New(), DefaultTenantResolver{}, nil)
	server := httptest.NewServer(handler.HTTPHandler())
	t.Cleanup(server.Close)

	missing := doRequest(t, server, http.MethodPost, "/v1/devices/"+testEID+"/notifications/41/forward", nil)
	if missing.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 when forward is not configured", missing.Code)
	}
	var gotEID string
	var gotSeq int64
	handler.ForwardNotification = func(_ context.Context, eid string, sequence int64) (bool, error) {
		gotEID = eid
		gotSeq = sequence
		return true, nil
	}
	queued := doRequest(t, server, http.MethodPost, "/v1/devices/"+testEID+"/notifications/41/forward", nil)
	if queued.Code != http.StatusAccepted {
		t.Fatalf("status = %d body = %s, want 202", queued.Code, queued.Body.String())
	}
	if gotEID != testEID || gotSeq != 41 {
		t.Fatalf("forward(%s, %d), want %s sequence 41", gotEID, gotSeq, testEID)
	}
	var body notificationForwardResponse
	if err := json.Unmarshal(queued.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "queued" || body.SequenceNumber != 41 {
		t.Fatalf("body = %#v, want queued sequence 41", body)
	}
}

func newTestServer(t *testing.T, store storage.Store, resolver TenantResolver) *httptest.Server {
	t.Helper()
	fixture, err := mockipa.LoadSGP26SoftwareFixture("")
	if err != nil {
		t.Fatalf("LoadSGP26SoftwareFixture() error = %v", err)
	}
	euiccResolver, err := esipa.NewStaticEUICCCertificateResolver(fixture.CICertificate, fixture.EUMCertificate, fixture.EUICCCertificate)
	if err != nil {
		t.Fatalf("NewStaticEUICCCertificateResolver() error = %v", err)
	}
	signer, err := signingfile.NewFromECDSA(fixture.EIMKey, fixture.EIMCertificate)
	if err != nil {
		t.Fatalf("NewFromECDSA() error = %v", err)
	}
	packageService := &euiccpkg.Service{
		Store:  store,
		Signer: signer,
		EimID:  "test.eim",
	}
	apiHandler := NewHTTPHandler(store, resolver, packageService)
	root := http.NewServeMux()
	root.Handle("/v1/", apiHandler)
	esipaHandler := esipa.NewHandler(store, storage.DefaultTenantID)
	esipaHandler.EUICCPublicKey = euiccResolver
	esipaHandler.PackageService = packageService
	esipaHandler.EimFQDN = "test.eim"
	root.Handle(esipa.DefaultPath, esipaHandler)
	server := httptest.NewServer(root)
	t.Cleanup(server.Close)
	return server
}

type testProfileDownloader struct{}

func (testProfileDownloader) Download(_ context.Context, activation profiledownload.ActivationCode) (mockipa.DownloadResult, error) {
	return mockipa.DownloadResult{
		ProfileID: activation.ProfileID(),
		SMDP:      activation.SMDPAddress,
		Offline:   true,
	}, nil
}

func runMockIPAOnce(t *testing.T, server *httptest.Server, device ...*mockipa.DeviceState) {
	t.Helper()
	var dev *mockipa.DeviceState
	if len(device) > 0 {
		dev = device[0]
	}
	fixture, err := mockipa.LoadSGP26SoftwareFixture("")
	if err != nil {
		t.Fatalf("LoadSGP26SoftwareFixture() error = %v", err)
	}
	transport := mockipa.HTTPTransport{
		Endpoint:   server.URL + esipa.DefaultPath,
		HTTPClient: server.Client(),
	}
	runner := mockipa.Runner{
		Client:                   mockipa.Client{Transport: transport},
		Downloader:               testProfileDownloader{},
		Fixture:                  fixture,
		Device:                   dev,
		EID:                      mustEIDBytes(t, testEID),
		Once:                     true,
		NextNotificationSequence: nextMockNotificationSequence.Add(1),
		Logger:                   slog.New(slog.NewTextHandler(testWriter{t: t}, nil)),
	}
	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("mock IPA Run() error = %v", err)
	}
}

func assertProfileState(t *testing.T, server *httptest.Server, iccid string, enabled bool) {
	t.Helper()
	status := getJSON[statusResponse](t, server, "/v1/devices/"+testEID+"/status", http.StatusOK)
	for _, profile := range status.Profiles {
		if profile.ICCID == iccid {
			if profile.IsEnabled != enabled {
				t.Fatalf("profile %s enabled = %v, want %v", iccid, profile.IsEnabled, enabled)
			}
			return
		}
	}
	t.Fatalf("profile %s not found in status %#v", iccid, status)
}

func assertProfileFallback(t *testing.T, server *httptest.Server, iccid string, fallback bool) {
	t.Helper()
	status := getJSON[statusResponse](t, server, "/v1/devices/"+testEID+"/status", http.StatusOK)
	for _, profile := range status.Profiles {
		if profile.ICCID == iccid {
			if profile.IsFallback != fallback {
				t.Fatalf("profile %s fallback = %v, want %v", iccid, profile.IsFallback, fallback)
			}
			return
		}
	}
	t.Fatalf("profile %s not found in status %#v", iccid, status)
}

func assertOperationDone(t *testing.T, server *httptest.Server, operationID int64) {
	t.Helper()
	result := getJSON[operationResultResponse](t, server, "/v1/operations/"+itoa(operationID), http.StatusOK)
	if result.Operation.Status != string(storage.OperationDone) || result.Result == nil {
		t.Fatalf("operation result = %#v, want done with result", result)
	}
}

func assertAssociatedEIMState(t *testing.T, server *httptest.Server, eimID string, counter int64, associationToken int64) {
	t.Helper()
	status := getJSON[eimStatusResponse](t, server, "/v1/devices/"+testEID+"/eims", http.StatusOK)
	for _, eim := range status.EIMs {
		if eim.EIMID == eimID {
			if eim.CounterValue == nil || *eim.CounterValue != counter {
				t.Fatalf("eIM %s counter = %#v, want %d", eimID, eim.CounterValue, counter)
			}
			if eim.AssociationToken == nil || *eim.AssociationToken != associationToken {
				t.Fatalf("eIM %s association token = %#v, want %d", eimID, eim.AssociationToken, associationToken)
			}
			return
		}
	}
	t.Fatalf("eIM %s not found in status %#v", eimID, status)
}

func postJSON[T any](t *testing.T, server *httptest.Server, path string, body any, wantStatus int) T {
	t.Helper()
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		reader = bytes.NewReader(payload)
	}
	response := doRequest(t, server, http.MethodPost, path, reader)
	if response.Code != wantStatus {
		t.Fatalf("POST %s status = %d body = %s, want %d", path, response.Code, response.Body.String(), wantStatus)
	}
	var out T
	if err := json.NewDecoder(response.Body).Decode(&out); err != nil {
		t.Fatalf("Decode(%s) error = %v", path, err)
	}
	return out
}

func putJSON[T any](t *testing.T, server *httptest.Server, path string, body any, wantStatus int) T {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	response := doRequest(t, server, http.MethodPut, path, bytes.NewReader(payload))
	if response.Code != wantStatus {
		t.Fatalf("PUT %s status = %d body = %s, want %d", path, response.Code, response.Body.String(), wantStatus)
	}
	var out T
	if err := json.NewDecoder(response.Body).Decode(&out); err != nil {
		t.Fatalf("Decode(%s) error = %v", path, err)
	}
	return out
}

func getJSON[T any](t *testing.T, server *httptest.Server, path string, wantStatus int) T {
	t.Helper()
	response := doRequest(t, server, http.MethodGet, path, nil)
	if response.Code != wantStatus {
		t.Fatalf("GET %s status = %d body = %s, want %d", path, response.Code, response.Body.String(), wantStatus)
	}
	var out T
	if err := json.NewDecoder(response.Body).Decode(&out); err != nil {
		t.Fatalf("Decode(%s) error = %v", path, err)
	}
	return out
}

func doRequest(t *testing.T, server *httptest.Server, method string, path string, body *bytes.Reader) *httptest.ResponseRecorder {
	t.Helper()
	if body == nil {
		body = bytes.NewReader(nil)
	}
	request := httptest.NewRequest(method, server.URL+path, body)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.Config.Handler.ServeHTTP(response, request)
	return response
}

type recordingResolver struct {
	tenantID storage.TenantID
	calls    atomic.Int32
}

func (r *recordingResolver) ResolveTenant(ctx context.Context, _ *http.Request) (storage.TenantID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	r.calls.Add(1)
	return r.tenantID, nil
}

func mustEIDBytes(t *testing.T, eid string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(eid)
	if err != nil {
		t.Fatalf("decode EID: %v", err)
	}
	return decoded
}

func itoa(value int64) string {
	return strconv.FormatInt(value, 10)
}

type testWriter struct {
	t *testing.T
}

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}
