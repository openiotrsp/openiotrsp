# OpenIoTRSP Usage

## Local Demo

Run the default demo from the repository root:

```bash
docker compose up
```

The stack starts Postgres, `eim-server`, and `mockipa`. The eIM registers the demo EID, queues a direct profile download trigger for `1$smdpp.test.rsp.sysmocom.de$TS48V1-B-UNIQUE`, and serves the SGP.32 ASN.1 binding on `http://localhost:8080/gsma/rsp2/asn1`, the GSMA HTTP JSON binding on `/gsma/rsp2/esipa/{getEimPackage,provideEimPackageResult,handleNotification}`, and the same BER-TLV messages on the legacy `/esipa` path. The mock IPA polls ESipa, handles the trigger, and uploads a profile download result. Override the demo profile with `OPENIOTRSP_DEMO_SMDP_ADDRESS` and `OPENIOTRSP_DEMO_MATCHING_ID`.

### ESipa bindings and HTTP headers

`esipa.Handler.HTTPHandler()` mounts all three HTTP surfaces, so one handler serves an IPAe and an IPAd:

| Path | Binding | Response `Content-Type` |
| --- | --- | --- |
| `/gsma/rsp2/asn1` (`esipa.GSMAPathASN1`) | SGP.32 §6.1.1 ASN.1 | `application/x-gsma-rsp-asn1` |
| `/gsma/rsp2/esipa/{getEimPackage,provideEimPackageResult,handleNotification}` | SGP.32 §6.1.2 JSON | `application/json;charset=UTF-8` |
| `/esipa` (`esipa.DefaultPath`) | same ASN.1 messages, legacy path | `application/x-gsma-rsp-asn1` |

Every response carries `X-Admin-Protocol`. The requester's value is echoed when it names a `gsma/rsp/` protocol, otherwise `esipa.DefaultAdminProtocol` (`gsma/rsp/v2.1.0`) is sent. Responses do not force `Connection: close`, so a constrained device can reuse one TLS session across a `getEimPackage` / `provideEimPackageResult` / `getEimPackage` exchange.

The request `Content-Type` is not inspected; the binding is chosen by path. Probe a running eIM with a `getEimPackageRequest` for an EID that has nothing queued:

```bash
printf '\xbf\x4f\x12\x5a\x10\x89\x04\x40\x45\x93\x00\x00\x00\x00\x00\x00\x21\x53\x89\x32\x10' > getpkg.ber
curl -s -D - -o resp.ber -X POST --data-binary @getpkg.ber \
  -H 'Content-Type: application/x-gsma-rsp-asn1' \
  -H 'X-Admin-Protocol: gsma/rsp/v2.1.0' \
  -H 'User-Agent: gsma-rsp-ipae' \
  http://127.0.0.1:8080/gsma/rsp2/asn1
```

The response headers must include `X-Admin-Protocol: gsma/rsp/v2.1.0` and `Content-Type: application/x-gsma-rsp-asn1`, and `resp.ber` must be one `EsipaMessageFromEimToIpa`: `bf4f 03 02 01 01`, a `getEimPackageResponse` of `eimPackageError(1)`.

A `handleNotificationEsipa` request answers `204` with an empty body and no `Content-Type`, per SGP.32 §6.1.1.

`HandleNotificationEsipa` also has a `provideEimPackageResult` arm, and IPAe implementations use it: a profile download trigger result commonly arrives as `BF3D(BF50(BF54))` while eUICC Package Results arrive as a bare `BF50`. Both are recorded against the same operation, and the notification form keeps the `204` response. A host that resolves the routing EID itself — a multi-tenant eIM must, before it can pick the tenant — reaches the payload with `esipa.ProvideResultFromMessage`, which unwraps either shape, and passes the result to `esipa.ResolveProvideResultEID` without reimplementing the envelope rule:

```go
if eidValue, result, ok := esipa.ProvideResultFromMessage(message.Raw); ok {
	eid, errCode, err := esipa.ResolveProvideResultEID(ctx, store, tenantID, eidValue, result)
	// eid selects the tenant-scoped device; forward the original bytes unchanged.
}
```

An IPAe may omit `eidValue` at every depth, in which case `eimTransactionId` is the only routing key and `ResolveProvideResultEID` recovers the EID from the pending operation that carries it.

### BF52 vs profile inventory

`ipadata.DefaultTagList` (BF52 `IpaEuiccDataRequest`) requests eUICCInfo, notifications, EUM/eUICC certificates, and IPA capabilities. Profile inventory on production IPA/silicon is delivered as a signed `euiccPackageRequest` with `listProfileInfo` PSMO (BF51), not BF52. Hosts must not treat BF52 as a substitute for `listProfileInfo`. Presented EUM/eUICC certificates in `storage.EUICCState` remain observational unless the host validates them against an explicit CI root store before using them as EPR trust material.

### GSMA JSON `provideEimPackageResult` without `eidValue`

SGP.32 allows omitting `eidValue` on `ProvideEimPackageResult` (BF50). When GSMA JSON posts only `eimPackageResult` (for example a bare BF52 `ipaEuiccDataResponse`), OpenIoTRSP recovers the device EID before wrapping/handling:

1. Application 26 (`5A`) EID inside `ipaEuiccData`, when present
2. eUICC certificate (`A6`) subject `serialNumber` (32-digit hex EID encoding)
3. `eimTransactionId`, matched against the outstanding operations for the tenant

Decode accepts AUTOMATIC TAGS CHOICE `[0]` under BF52 (same class as BF51 / BF2D) and both A6 Certificate shapes: one nested SEQUENCE, or IMPLICIT TBS / AlgorithmIdentifier / signature siblings. EID recovery walks those data objects after CHOICE unwrap and does not require every `IpaEuiccData` field to decode successfully.

The same recovery runs in `provideTLVFromGSMA` / `ServeGSMAJSON` (and the ASN.1 provide path), so a consumer does not need its own `eimTransactionId`-to-EID adapter in front of the handler. Step 3 covers a bare BF51 `euiccPackageResult` that carries neither an embedded EID nor an eUICC certificate, which is what Kigen's IPA sends. It resolves only while the correlated operation is still outstanding: an IPA that omits `eidValue` on a redelivery after the operation completed cannot be associated to a device, so IPAs should still send `eidValue` whenever they have it.

### Profile download triggers

`profiledownload.NewActivationCodeTrigger` validates the activation code against the SGP.22 §4.1 structure — format version `1` and a non-empty SM-DP+ address — and strips a QR `LPA:` prefix, because the `activationCode` field carries the activation code itself. Every caller is covered, including `POST /v1/profile-downloads`, which answers `400` instead of signing a trigger the eUICC will reject after delivery.

A trigger result reports `profileDownloadError` with a `profileDownloadErrorReason`. SGP.32 v1.3 names only `ecallActive(104)` and `undefinedError(127)`; `asn1.ProfileDownloadErrorReason.String` renders any other value cards emit as the bare integer rather than inventing a name.

A successful download records the operation result and the install notification, and nothing else. No profile row is derived from the trigger: an activation code carries a matching ID, which is only sometimes an ICCID, and SGP.22 §3.1.3 installs a downloaded profile in the Disabled state. The profile inventory is populated from the eUICC's own `ProfileInfoListResponse` — `POST /v1/devices/{eid}/profiles/list`, or the `profileInfoList` object of an `IpaEuiccDataResponse` — which carries the real ICCID, `profileState`, and fallback attribute. Until one of those runs, `GET /v1/devices/{eid}/status` lists no profile for a freshly downloaded one. Consistently with that, the ICCID path segment of the profile routes must be 10 hex-encoded bytes (SGP.22 `Iccid`), so a matching ID cannot be mistaken for a profile and signed into a PSMO.

### Indirect download: omitted InitAuth fields

An IPA with `minimizeEsipaBytes` / `eimDownloadDataHandling` may post ESipa `InitiateAuthentication` (BF39) with only `euiccChallenge` and the trigger's `eimTransactionId`. Shared `esipa` restores missing `smdpAddress` from that pending activation code and missing `EUICCInfo1` from stored `EUICCState` before the ES9+ relay hop (which still strips `eimTransactionId`). Unknown transaction id → BF39 `invalidEimTransactionId(52)`. No stored `EUICCInfo1` → BF39 `undefinedError(127)`. A restored FQDN that does not match `serverSigned1.serverAddress` → BF39 `smdpAddressMismatch(50)`. Hosts must not paper this over outside `esipa`/`relay`: session lookup and request assembly belong there. A card that has never delivered BF20 via `IpaEuiccData` cannot complete InitAuth until that state exists.

When the stored IPA capabilities set `eimDownloadDataHandling`, the eIM appends the activation-code `matchingId` (universal UTF8String) to the SM-DP+ OK. When they set `eimCtxParams1Generation`, it also appends `ctxParams1` built from that matching ID and `EUICCState.DeviceInfo` (IpaEuiccData tag `A9`, requested by `ipadata.DefaultTagList`). Missing `DeviceInfo` in that case is BF39 `undefinedError(127)` after the SM-DP+ hop; the OK is not forwarded. When they set `minimizeEsipaBytes`, the OK sent to the IPA omits `transactionId` and truncates `euiccCiPKIdentifierToBeUsed` to the shortest unique prefix of `EUICCInfo1.euiccCiPKIdListForSigning`. One signing entry becomes `04 00`. `serverSigned1`, `serverSignature1`, and `serverCertificate` are copied from the SM-DP+ encoding. BF39 and its A0 success SEQUENCE are the only elements given new length octets. The relay still keeps the SM-DP+ transaction id from `serverSigned1` and the full CI public-key identifier. A signing list that cannot select that identifier is BF39 `undefinedError(127)`.

`AuthenticateClient` and `GetBoundProfilePackage` also omit `transactionId` for that IPA. `AuthenticateClient` omits it only when `smdpSigned2` is present. With `eimProfileMetadataVerification`, the eIM checks profile policy rules against the stored Rules Authorisation Table and does not send `profileMetadata`. PPR1 is refused when an installed profile has `profileClass` operational (`2`). A profile whose class was not reported is not treated as operational. No stored RAT, or a RAT that does not allow the profile owner, is BF3B `pprNotAllowed(50)`. `GetBoundProfilePackage` then compares the MAC-only `88` StoreMetadata segments in the bound package with the metadata from AuthenticateClient. A mismatch is BF3A `metadataMismatch(50)`. `BoundProfilePackage` is copied byte for byte, including BER length forms that are longer than the shortest encoding, because the eUICC MAC covers those octets. `AuthenticateClient` copies `smdpSigned2` and `smdpSignature2` the same way, including when only `profileMetadata` is removed. An error INTEGER is the SM-DP+ payload unchanged. So is a success when `minimizeEsipaBytes` is clear and no `profileMetadata` field is removed. Fetch the RAT with `getRAT` and the profile list with `listProfileInfo` (including tag `95`) before a download that carries PPRs. An `IpaEuiccData` refresh does not clear a RAT already stored from `getRAT`.

An IPA with `minimizeEsipaBytes` may then send compact `AuthenticateClient`, `GetBoundProfilePackage`, and profile-installation notifications. `esipa` rebuilds the SGP.22 structures before the ES9+ hop: `euiccSigned1` from the stored `EUICCInfo2` with `extCardResource` replaced, `ctxParams1` from the IPA or the remembered value, and certificates from the IPA or stored `A6`/`A5`; `euiccSigned2` from the transaction id plus `euiccOtpk` and optional `hashCc`; a compact installation result from the remembered notification address, ICCID, and ISD-P AID. The AID is the tag `4F` in AuthenticateClient `profileMetadata` when that metadata has one. Otherwise it is the first cleartext tag `4F` of 5 to 16 bytes in the GetBoundProfilePackage success. Encrypted `86` and `87` segments are not read. A tag `88` segment contributes only its MAC-stripped command. `compactAid` is bytes 14 and 15 of the ISD-P AID, counted from 1, not the final two octets. When a full AID is already stored, `compactAid` must equal those two bytes and `SuccessResult.aid` is the stored value. When none is stored, the eIM builds `A0000005591010FFFFFFFF8900 || compactAid || 00` and keeps that 16-byte AID on the in-memory download session. A compact success that omits `simaResponse` uses `30 07 A0 05 30 03 80 01 00`. A `compactAid` that does not match bytes 14 and 15 of a stored AID is BF3D `undefinedError(127)`, and ES9+ `HandleNotification` is not called. A compact `errorResult` is forwarded without an AID. A full `ProfileInstallationResult` (BF37) is forwarded unchanged, whether it is the HandleNotification child or the single child of `pendingNotification` `[0]`. Reading the AID does not rewrite BF36.

An accepted ES9+ `HandleNotification` of that installation result closes the profile-download-trigger that started the download. `InitiateAuthentication` stores that trigger's `eimTransactionId` on the in-memory download session, and only that id is matched: another pending trigger for the same eUICC stays pending. After the SM-DP+ accepts the notification, the eIM records a `ProfileDownloadTriggerResult` (BF54) with the remembered `eimTransactionId` and the BF37 that was forwarded. The BF54 is not sent to the IPA. The IPA still receives the empty 204 from SGP.32 v1.3 §3.2.3.2 step 23. A success final result marks the operation done, and an error final result marks it failed, so the next `GetEimPackage` is `noEimPackageAvailable`. The operation stays pending, and the IPA does not receive 204, when the compact form cannot be rebuilt, the SM-DP+ transaction has no download session, or the SM-DP+ rejects the notification. An `OtherSignedNotification` is forwarded and does not close the trigger. A session with no remembered `eimTransactionId` still forwards its installation result and writes no operation. A BF54 inside `HandleNotification` stays on the local path. No profile row is added from this result.

### Indirect notifications other than installation results

SGP.32 v1.3 §3.7 step 2b and §5.7.4: an IPA with no direct path to the SM-DP+ delivers each pending notification to the eIM, either as `ESipa.HandleNotification` or in a `notificationList` inside `ProvideEimPackageResult`. The eIM stores it and acknowledges the IPA before calling ES9+'. `HandleNotification`. The ES9+ body is BF3D containing that pending notification, without the ESipa `pendingNotification` `[0]` arm. A compact other-signed notification (CHOICE `[1]`, tag `A1`) is expanded first into a universal SEQUENCE (`30`): `BF2F` and `5F37` are copied unchanged, and the eUICC certificate then the EUM certificate are appended from the IPA message or from stored eUICC state (`A6` then `A5`). `eidValue` and `euiccCiPKIdentifierToBeUsed` are not sent. The stored row keeps the compact bytes. If either certificate is missing, the notification is not posted, `forwardError` is set, and `forwardedAt` stays empty. A full other-signed notification that already has certificates is posted without rewriting those signed fields. HTTP 204 from the SM-DP+ means the HTTP call was accepted and is recorded as `forwardedAt` only after this body was posted. The ASN.1 binding still posts that BF3D to `/gsma/rsp2/asn1` inside `RemoteProfileProvisioningRequest`, the same hop as an installation result.

A compact other-signed notification already marked `forwardedAt` is not sent again, so this expansion is not applied to it. Releasing a MatchingID that stayed bound after that delivery is done with the SM-DP+, or by deleting the profile on the eUICC again so the new notification is expanded and sent.

A notification with an empty address, or an address equal to this eIM's id (`OPENIOTRSP_EIM_ID`, compared without case or a trailing dot), stays in the store. Profile installation results for an in-progress indirect download stay on the synchronous path above: rebuild a compact result, relay, then record BF54. Once the SM-DP+ accepts that result, its sequence is stored with `forwardedAt` already set. That row is not sent again.

For one EID and ICCID, notifications are sent in sequence-number order. A sequence number lower than one already accepted for that profile, including an installation result relayed during the download, is stored and not sent. The ICCID is the optional `Iccid` in `NotificationMetadata` (tag `5A`, ten octets). A notification with no ICCID is ordered only with other notifications that also have none.

A transport failure or an HTTP 5xx is kept on the notification as `forwardError` and retried with backoff, up to eight attempts. A DNS failure or an HTTP 4xx stops immediately and is logged. The IPA has already been acknowledged; neither failure changes that response. Acceptance is `forwardedAt`, keyed by EID and sequence number, so a redelivery is not sent again. `GET /v1/devices/{eid}/notifications` returns both fields.

Notifications already stored when this behavior is installed are marked not forwarded. The server does not send them on startup, and a later copy of the same notification from the IPA does not send them either. Sending one stored notification is explicit:

```bash
curl -X POST http://localhost:8080/v1/devices/{eid}/notifications/{sequence}/forward
```

The response is `202` with `"status": "queued"` when a delivery was armed, or `200` with `"status": "forwarded"` when that sequence was already accepted. A sequence older than one already delivered for the same profile is `409`. After the upgrade, a profile that is still installed has to be deleted on that eUICC again so the new delete is the notification that is forwarded. Forwarding an older delete for a profile the SM-DP+ still considers installed tells the SM-DP+ the profile is gone.

#### ES9+ binding for forwarded notifications

Forwarded notifications use the SGP.22 ES9+ ASN.1 binding (`/gsma/rsp2/asn1`, `A2 { BF3D }`) unless the embedding application selects JSON for that notification. Set `esipa.Handler.NotificationBinding`; it is called before each delivery attempt with the EID, sequence number, kind, ICCID (lowercase hex), and SM-DP+ address, and returns `relay.NotificationBindingASN1` or `relay.NotificationBindingJSON`. A panic in the hook is recovered, logged, and that attempt uses ASN.1. JSON posts `{"pendingNotification": "<base64 PendingNotification>"}` to `/gsma/rsp2/es9plus/handleNotification` with `Content-Type: application/json` and the same `X-Admin-Protocol`. An empty HTTP 204 is acceptance. Another 2xx is also acceptance when its body is empty or its `functionExecutionStatus` is absent, `Executed-Success`, or `Executed-WithWarning`; it is not sent again. Any other `functionExecutionStatus` is a retried failure, and HTTP 4xx stops as above. The `forwarded notification` log line carries `binding`. Every SM-DP+ reply that is not an empty 204, on either binding, is logged as `SM-DP+ notification reply is not an empty 204` with `delivered`, `http_status`, `execution_status`, `subject_code`, and `reason_code`. That covers accepted 2xx replies, error replies (4xx, 5xx, `Failed`, `Expired`, or a 2xx body that cannot be parsed), and installation results relayed during an indirect download (`path=indirect_installation`). A transport error with no reply is not logged this way. Installation results relayed during an indirect download, and every other ES9+ function, always use ASN.1. Another `relay.Transport` can read the choice with `relay.NotificationBindingFromContext`.

`GET /v1/devices/{eid}/euicc-data` includes `ipaFeatures.directRspServerCommunication` and `ipaFeatures.indirectRspServerCommunication` from the stored `IpaCapabilities`. The object is omitted when no `IpaCapabilities` is stored or it cannot be decoded. When `IpaCapabilities` carries no `ipaFeatures`, the object is present and both fields are `false`.

A GetBoundProfilePackage body larger than 1024 bytes is served as CoAP Block2. The body is cached for one minute after the last block that was actually served, per remote address and path. A card that keeps requesting blocks still receives the next slice when that request is more than a minute after the first block. A transfer that goes quiet for a minute is dropped, and a later empty Block2 request is CoAP 4.00. That miss is not decoded as a new ESipa message. A response that fits in one block is one 2.05 and is not cached. A Block2 number past the end of the payload is 4.00. The cached bytes are the response body unchanged. `ListenAndServeCoAPDTLS` leaves go-coap block-wise transfer off.

### eUICC Package Result signatures (`euiccSignEPR` / `euiccSignEPE`)

Strict verify accepts both ASN.1 DER ECDSA and BSI TR-03111 fixed-width `r||s` (64 octets on P-256) under tag `5F37`. DER is tried first; TR-03111 is the common encoding from production eUICC silicon.

Per SGP.32, the signed input is the wire `euiccPackageResultDataSigned` (or error) SEQUENCE concatenated with `associationToken` (`[4] INTEGER`). When no token is configured for the Associated eIM, the token value is zero (`84 01 00`). AUTOMATIC TAGS BF51 CHOICE `[0]`/`[1]` do not change the covered bytes: still the inner data SEQUENCE, not `BF51`/`A0`/`5F37`.

When a card was associated by a third party with an association token the eIM does not yet store, the first signed package fails on the card. If the IPA then uploads `EuiccPackageErrorUnsigned` carrying that `associationToken`, and the error correlates to a pending package for this eIM, the eIM stores the value as a candidate, fails the original operation with a reason such as `association token candidate 16 learned; re-signed as op N`, and queues the same package signed with the candidate. The candidate is committed only when the next signed eUICC result verifies with it. A forged unsigned error cannot stick: confirmation requires `euiccSignEPR` over the candidate. A committed token is never replaced automatically; a later unsigned error that reports a different value fails the operation with `association token mismatch: card reports X, eIM has Y`. Operators can still set the token with `POST /v1/devices/{eid}/eims/initial-association`. Unsigned errors without `associationToken` stay rejected while eUICC result verification is enabled. Candidate learns are limited to three per EID per UTC day.

### Unrecognised `EuiccResultData` alternatives

`asn1.EuiccResultData` keeps whatever alternative tag it is given. A result the eIM cannot name never fails the enclosing `EuiccPackageResult`: by the time a result is sent the eUICC has executed the operation and advanced its counter, and refusing to decode only prevents the eIM from learning what happened and from routing a message whose `eimTransactionId` may be its sole key. `euiccpkg.ParseOperationResult` and `VerifyPackageResult` map one deviation seen in the field — the base type identifier `02 01 02` where a single-operation package expects, say, `disableResult` `84 01 02` — onto the operation the request names. Anything still unmatched returns `euiccpkg.ErrResultNotFound`, which the ESipa handler records as a failed operation with the raw result payload, rather than answering `400` and leaving the IPAe to retry a completed operation.

The adoption log line is:

```text
trigger->download->enable complete
```

Check persisted state with:

```bash
curl http://localhost:8080/status
```

Restart the stack without deleting volumes:

```bash
docker compose down
docker compose up
```

The previously enabled profile state is stored in the Postgres volume and should still appear in `/status`. This cold-start and restart path must be run on a machine with Docker daemon access before considering the demo adoption path proven.

## Live Versus Offline

By default, `mockipa` uses live mode and runs the direct ES9+ flow against the public sysmocom test SM-DP+ host. The mock IPA loads the local SGP.26 Variant O fixture ZIP from `spec/SGP.26_v3.0.2-17-July-2025.zip` and signs the eUICC-side authentication/download/install responses with that test eUICC key. Override the path with `OPENIOTRSP_SGP26_FIXTURE_ZIP` and the demo IMEI with `OPENIOTRSP_MOCKIPA_IMEI`.

The software eUICC is intentionally limited: it proves the signed ES9+ authentication, BPP receipt, and installation-result notification path through the SM-DP+, but it does not decrypt or provision the Bound Profile Package like real eUICC silicon. A successful mock IPA run records the demo profile as enabled in OpenIoTRSP profile state; it is not a physical profile install.

External mock IPA (`go run ./cmd/mockipa`) and the embedded eIM demo path differ in how they handle local mock SM-DP+ hosts such as `mock.smdp.local`. Enterprise eIM builds may generate activation codes like `1$mock.smdp.local$<hex-iccid>` for offline profile simulation. External mockipa auto-detects `.local` SM-DP+ hosts and uses the offline downloader without network access. You can also force offline mode with `OPENIOTRSP_MOCKIPA_DOWNLOAD_MODE=offline`.

For offline CI plumbing only:

```bash
OPENIOTRSP_MOCKIPA_DOWNLOAD_MODE=offline docker compose up
```

The offline mode is useful for deterministic ESipa, storage, and compose validation. It does not prove SM-DP+ signatures.

An optional labelled stub service is also available:

```bash
docker compose --profile offline up offline-smdp
```

## Tests

Run normal tests:

```bash
go test ./...
```

Run integration tests:

```bash
go test -tags=integration ./...
```

The live sysmocom test is gated by `OPENIOTRSP_LIVE_SMDP=1`. Use `OPENIOTRSP_LIVE_SMDP=skip` when intentionally running integration tests without the public SM-DP+ dependency. When sysmocom is unavailable, the live test should fail with the upstream HTTP/TLS error rather than falling back to the stub.

Postgres integration tests require `OPENIOTRSP_POSTGRES_TEST_DSN` in CI. Local ad hoc runs may skip when the DSN is absent, but CI must set the DSN or `OPENIOTRSP_REQUIRE_POSTGRES_TEST_DSN=1` so missing database coverage fails loudly.
