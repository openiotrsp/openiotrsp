# Interpretation Log

This file records deliberate readings of ambiguous specification text.

Each entry must include:

- Spec section
- Ambiguity
- Chosen reading
- Rationale
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it

## SGP.26 BrainpoolP256r1 Support Deferred

- Spec section: SGP.26 test certificate curve sets.
- Ambiguity: SGP.26 test PKI may include both prime256v1/P-256 and
  BrainpoolP256r1 variants, while Go's standard X.509 verifier supports P-256
  but not BrainpoolP256r1.
- Chosen reading: v1 validates only the mandatory P-256 SGP.26 test
  certificate chain through Go's standard `crypto/x509` verifier. Brainpool
  support is deliberately deferred as an optional curve.
- Rationale: Keeping v1 on `x509.Certificate.Verify()` avoids custom security
  parsing and reproducing certificate path validation. If a real counterparty
  requires Brainpool later, support must be confined to one narrow code path
  rather than replacing the standard validator.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.26 eUICC/EUM Name Constraints

- Spec section: SGP.26 v3.0.2 Variant O test certificates; SGP.32
  certificate fields carrying `CERT.EUICC.ECDSA` and `CERT.EUM.ECDSA`.
- Ambiguity: The real P-256 EUM test certificate carries a critical
  directory-name `nameConstraints` extension that Go's generic
  `x509.Certificate.Verify()` cannot apply to the eUICC EID subject, causing
  the real eUICC chain to fail generic RFC 5280 validation even though the EUM
  and eUICC signatures chain to the trusted CI.
- Chosen reading: Keep generic `x509.Certificate.Verify()` for ordinary
  eIM/server certificate chains. Validate eUICC/EUM/CI chains through a
  separate eSIM-specific path that uses Go's X.509 parser and ECDSA signature
  checks, but does not apply generic directory-name name-constraint subtree
  matching to the EUM certificate.
- Rationale: This confines the exception to the eUICC certificate role exposed
  by the real SGP.26 test PKI, without weakening strict validation for eIM or
  server certificates.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## eUICC Package Profile State Persistence

- Spec section: SGP.32 `EuiccPackageResultDataSigned` and SGP.22
  `ProfileState`.
- Ambiguity: The wire result reports operation success or failure, but the eIM's
  queryable orchestration state is an internal persistence boundary and is not
  specified by SGP.32.
- Chosen reading: Store the eIM's profile-state view as relational rows keyed by
  tenant, EID, and canonical lowercase hex ICCID, with discrete columns for
  enabled state and SM-DP+ address. A successful delete removes the profile row.
- Rationale: This keeps the wire encoding strictly in the ASN.1 package while
  giving the orchestration layer indexed profile state for fleet-wide queries.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: Partly. SGP.33-1
  sections 4.2.31 through 4.2.33 and Annex D settle the successful enable,
  disable, and delete state transitions. The exact relational persistence shape
  remains an OpenIoTRSP implementation detail.

## SGP.33-1 eUICC Package Known-Answer DER

- Spec section: SGP.33-1 sections 4.2.31 through 4.2.33, Annex C methods, and
  Annex D ESep responses.
- Ambiguity: SGP.33-1 defines symbolic ASN.1 fixtures such as
  `MTD_EUICC_PACKAGE_REQUEST_ENABLE`, `ENABLE_RES_OK_1`, and dynamic signature
  placeholders, but does not publish literal DER hex strings for those complete
  eUICC Package request/result values.
- Chosen reading: Keep known-answer tests hardcoded as DER hex, using fixed
  substitute values for the SGP.33-1 symbols and fixed signature octets. Do not
  derive the expected bytes by round-tripping the value under test.
- Rationale: This still pins the encoder output byte-for-byte while making clear
  which parts are fixed local substitutions for SGP.33-1 symbolic parameters.
  The OpenSSL differential parse test adds independent evidence that the
  produced DER is structurally well-formed and has the asserted ordered
  tag-length-value tree, including application-class tags. OpenSSL is a generic
  ASN.1 parser and does not know SGP.32, so this check does not independently
  prove that the asserted tree is the correct SGP.32 semantic structure.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No. It settles the
  ASN.1 structure and result behavior, not complete byte vectors.

## SGP.32 Initial eIM Association Bootstrap

- Spec section: SGP.32 `AddInitialEimRequest` and `AddInitialEimResponse`.
- Ambiguity: The eIM must participate in initial trust establishment, but
  `AddInitialEim` is an ES10b IPA-to-eUICC function and is unsigned because it
  is only valid when the eUICC has no Associated eIM.
- Chosen reading: OpenIoTRSP emits provisioning-ready `EimConfigurationData`
  and records the association token/state returned by vendor or IPA
  provisioning. It does not orchestrate ES10b `AddInitialEim` over the eIM
  ESipa surface. Although SGP.32 marks `eimFqdn` optional, OpenIoTRSP requires
  it for initial provisioning so a provisioned eUICC has a reachable eIM or
  intermediate-server address.
- Rationale: Once any eIM is associated, SGP.32 ECOs are signed eUICC Packages
  and the signature input includes the association token. Keeping bootstrap as a
  recorded vendor/IPA result avoids creating an unsigned eIM command path that
  the eIM interface does not own. When the last Associated eIM is deleted, the
  local eIM state reports the eUICC as bootstrappable again.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No. It confirms
  interoperability behavior around eIM configuration operations, but the ES10b
  bootstrap orchestration remains outside the eIM's ESipa surface.

## SGP.32 Fallback Attribute Boundary

- Spec section: SGP.32 `setFallbackAttribute` and `unsetFallbackAttribute`;
  ES10b `ExecuteFallbackMechanism` and `ReturnFromFallback`.
- Ambiguity: The eIM owns signed PSMO commands that mark which profile is the
  fallback profile, while the actual fallback switch is an IPA-to-eUICC ES10b
  procedure.
- Chosen reading: OpenIoTRSP exposes and persists eIM fallback attribute
  management only. It does not expose eIM commands for executing or returning
  from fallback; those events are observed through results, profile inventory,
  and notifications.
- Rationale: This keeps the eIM surface aligned with the signed SGP.32 PSMO
  CHOICE and avoids inventing an eIM command for an ES10b function performed by
  the device IPA.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No. It confirms the
  operation boundary, but fallback execution remains outside the eIM's direct
  ESipa command surface.

## SGP.32 Indirect ES9+ Relay Payloads

- Spec section: SGP.32 `EsipaMessageFromIpaToEim` relay arms
  `initiateAuthenticationRequestEsipa`, `authenticateClientRequestEsipa`,
  `getBoundProfilePackageRequestEsipa`, `handleNotificationEsipa`, and
  `cancelSessionRequestEsipa`.
- Ambiguity: The eIM must route indirect profile-download messages to the
  SM-DP+, but the relayed ES9+ exchange is signed between the eUICC and SM-DP+.
  ESipa and ES9+ also share function tags (for example BF39) while their
  SEQUENCEs are not identical: SGP.32 §6.3.2.1
  `InitiateAuthenticationRequestEsipa` may carry `eimTransactionId [2]` for
  eIM correlation when the download trigger supplied the same id, but SGP.22
  `InitiateAuthenticationRequest` has no such field.
- Chosen reading: The eIM routes by the ESipa tag and extracts the minimum
  routing metadata needed to choose the SM-DP+ address. On the SM-DP+ leg,
  ES9+' uses the SGP.22 ES9+ binding with the eIM in the LPA role; for ASN.1
  this means the BF39/BF3B/BF3A/BF41/BF3D function object is carried inside the
  `RemoteProfileProvisioningRequest`/`Response` `[2]` (`A2`) wrapper on
  `/gsma/rsp2/asn1`. The relay adapts the unsigned outer ESipa binding to the
  ES9+ shape: for InitAuth it keeps only `euiccChallenge [1]`, `smdpAddress
  [3]`, and `EUICCInfo1` (BF20) and strips ESipa-only unsigned metadata such as
  `eimTransactionId [2]`. When an IPA with `minimizeEsipaBytes` /
  `eimDownloadDataHandling` omits optional `smdpAddress` or `euiccInfo1`,
  shared `esipa` restores them before the relay hop: it identifies the pending
  `profile-download-trigger` by `eimTransactionId`, takes the FQDN from that
  trigger's activation code, and takes `EUICCInfo1` from stored
  `EUICCState` for that EID (never invented). Unknown `eimTransactionId`
  returns BF39 `invalidEimTransactionId(52)`; missing stored `EUICCInfo1`
  returns BF39 `undefinedError(127)`. Both are ESipa INTEGER responses, not
  plain-text transport errors. After a successful SM-DP+ OK, if the eIM
  restored the FQDN it checks `serverSigned1.serverAddress` and returns
  `smdpAddressMismatch(50)` on mismatch; if the activation code carries an
  SM-DP+ OID it compares that OID to the subject
  `organizationIdentifier` (2.5.4.97) of `serverCertificate` and returns
  `smdpOidMismatch(51)` on mismatch. Compact ESipa forms
  (`compactAuthenticateResponseOk`, `compactDownloadResponseOk`,
  `compactProfileInstallationResult`) are rebuilt into the SGP.22 structures
  before the ES9+ hop; the rebuilt signed TLV is the byte string the eUICC
  signed. A non-compact signed eUICC TLV is still forwarded unchanged.
  Byte-preserving applies to those signed eUICC TLVs, not to unsigned ESipa
  correlation fields.
- Rationale: Decoding and re-encoding the signed ES9+ objects would add eIM
  trust in data it does not own and risks changing signature input bytes. The
  eIM may adapt the unsigned outer interface binding, but must preserve the
  signed eUICC-originated TLVs. Forwarding Esipa-shaped InitAuth byte-for-byte
  caused production SM-DP+ rejections (`ciPKIdNotSupported` / `invalidInputData`)
  for an activation code that succeeded on direct download. Production IPAe
  devices that omit address/`euiccInfo1` on BF39 never reached the SM-DP+ until
  restore ran in shared esipa using the trigger's `eimTransactionId`.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No. It confirms the
  interface behavior, but byte-preserving relay handling is an implementation
  boundary. The InitAuth field split follows from comparing SGP.32 §6.3.2.1
  with SGP.22 `InitiateAuthenticationRequest`. Omitted-field restore follows
  SGP.32 indirect download procedure step 8 / ESipa.InitiateAuthentication.

## SGP.32 EimConfigurationData X.509 CHOICE Encoding

- Spec section: SGP.32 `EimConfigurationData` fields `eimPublicKeyData [5]` and
  `trustedPublicKeyDataTls [6]`, each a CHOICE of SubjectPublicKeyInfo
  (`eimPublicKey` / `trustedEimPkTls`, context tag `[0]`) or Certificate
  (`eimCertificate` / `trustedCertificateTls`, context tag `[1]`).
- Ambiguity: Two separate questions. First, whether the outer context
  `[5]`/`[6]` field embeds the X.509 object directly as a universal SEQUENCE
  (`30...`) or wraps it in the inner CHOICE arm tag (`A0`/`A1`). Second, given
  the arm tag is present, whether it is EXPLICIT (nesting the whole SEQUENCE,
  `A0 { 30 ... }`) or IMPLICIT (replacing the SEQUENCE's `30` identifier octet,
  so the X.509 fields become siblings directly under the arm, `A0 <contents>`).
- Chosen reading: The inner CHOICE arm tag is mandatory on the wire; a bare
  `30...` under `A5`/`A6` is rejected. On the second question, decode is
  tolerant and encode is strict: `unmarshalX509Choice` accepts both the
  EXPLICIT and the IMPLICIT shape and normalizes either to the X.509 object's
  own SEQUENCE, while `marshalX509Choice` continues to emit the EXPLICIT
  `A5 { A1 { 30... } }` form.
- Rationale: On the first question, SGP.32 defines CHOICE arms with distinct
  context tags, and vendor interop hex diffs plus a second eIM rejection on Add
  eIM ECO confirm bare `30...` is non-conformant. On the second, the module is
  `DEFINITIONS AUTOMATIC TAGS` and the arms underlie `SubjectPublicKeyInfo` and
  `Certificate`, which are SEQUENCEs rather than CHOICEs, so a strict reading
  makes the arm tag IMPLICIT and this library's EXPLICIT output carries one
  SEQUENCE layer too many. That reading is sound but not yet confirmed against
  a `GetEimConfigurationData` readout from real silicon or a vendor reference
  encoding, and changing the encoder changes signed-adjacent bytes on the wire.
  Accepting both shapes on input cannot invalidate stored data and removes the
  failure mode where a configuration written by a card or another eIM cannot be
  parsed at all; changing the output is deferred until reference bytes exist.
  The shapes are distinguishable without guessing: `SubjectPublicKeyInfo` has
  two fields and `Certificate` three, so a lone SEQUENCE child under the arm can
  only be a nested X.509 object. This mirrors `CertificateDERFromTagged`, which
  already accepts both shapes for A5/A6 `Certificate`.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No. The encode side
  remains open pending reference bytes.

## SGP.32 IpaEuiccDataRequest.tagList vs EID Tag 5A

- Spec section: SGP.32 `IpaEuiccDataRequest.tagList` (`[APPLICATION 28]`,
  wire tag `5C`); `IpaEuiccData` field tags (`BF20`, `BF22`, `BF2D`, `A5`, `A6`,
  `A8`, etc.); EID as `[APPLICATION 26]` / tag `5A` on other structures.
- Ambiguity: Whether EID tag `5A` may appear in the `tagList` OCTET STRING.
- Chosen reading: `tagList` contains only tags of data objects returned inside
  `IpaEuiccData`. EID (`5A`) is not a valid `tagList` entry; the IPA already
  knows the target EID from ESipa context. `incorrectTagList (1)` covers invalid
  lists.
- Rationale: Vendor IPA returned `ipaEuiccDataResponseError` /
  `incorrectTagList` when OpenIoTRSP sent `5A` as the first tagList byte.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 ProvideEimPackageResultResponse on IpaEuiccDataResponse.error

- Spec section: SGP.32 `ProvideEimPackageResultResponse` CHOICE
  (`eimAcknowledgements` / `emptyResponse` / `provideEimPackageResultError`);
  `EimAcknowledgements` as `SEQUENCE OF SequenceNumber`; `IpaEuiccDataResponse`
  CHOICE (`ipaEuiccData` / `ipaEuiccDataResponseError`).
- Ambiguity: Whether the eIM should return `eimAcknowledgements` containing the
  queued BF52 operation's internal sequence when the IPA reports
  `ipaEuiccDataResponseError`.
- Chosen reading: `EimAcknowledgements` sequence numbers identify pending
  notifications delivered in `notificationsList` (and analogous notification
  payloads bundled with eUICC package results). They are not eIM queue operation
  IDs. On `ipaEuiccDataResponseError`, or on successful `ipaEuiccData` with no
  `notificationsList`, return `emptyResponse`. Acknowledge only notification
  sequence numbers when `notificationsList` is present.
- Rationale: The spec provides `emptyResponse` for the no-acknowledgement case.
  "clear notification #1" and fail with NothingToDelete.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 IpaEuiccDataRequest.tagList vs BF2D ProfileInfoListResponse

- Spec section: SGP.32 `IpaEuiccDataRequest.tagList` (v1.2 §5.x / p.35); `IpaEuiccData`
  `notificationsList [0]` (tag `A0`); `ProfileInfoListResponse` (tag `BF2D`).
- Ambiguity: Whether `BF2D` may appear in `tagList` to request profile inventory via
  BF52 fetch.
- Chosen reading: `tagList` entries are tags of objects returned inside
  `IpaEuiccData`. Notifications are requested with `A0` (`notificationsList`).
  `BF2D` is a response CHOICE for PSMO `listProfileInfo`, not a valid `tagList`
  entry. Profile inventory is obtained via signed eUICC Package PSMO, not
  `IpaEuiccDataRequest.tagList`.
- Rationale: Vendor IPA returned `incorrectTagList` when OpenIoTRSP v0.2.2 sent
  `BF2D` in the default tag list (after v0.2.1 had already removed invalid `5A`).
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 Profile List via Signed EuiccPackage listProfileInfo

- Spec section: SGP.32 PSMO `listProfileInfo` (`ProfileInfoListRequest`, tag
  `BF2D`); ESipa `getEimPackage` delivery of `euiccPackageRequest` (`BF51`) vs
  `ipaEuiccDataRequest` (`BF52`); SGP.32 v1.3 section 5.9.14
  `ProfileInfoListRequest.tagList` defaults.
- Ambiguity: Whether fleet profile inventory should be fetched with
  `IpaEuiccDataRequest.tagList` (BF52) or a signed eUICC Package PSMO
  `listProfileInfo` operation (BF51).
- Chosen reading: Profile list belongs exclusively on the signed euicc-package
  path. OpenIoTRSP maps `POST /v1/devices/{eid}/profiles/list` to PSMO
  `listProfileInfo` inside `EuiccPackageRequest`. `IpaEuiccDataRequest`
  (`DefaultTagList` in `ipadata/request.go`) is for device data such as certs,
  `eUICCInfo`, and notifications—not profile inventory. When both BF52 and BF51
  operations are pending, `getEimPackage` prefers the earliest pending
  euicc-package so profile-list work is not blocked behind a stuck ipa-euicc-data
  op. `ProfileInfoListRequest.tagList` uses SGP.32 section 5.9.14 defaults
  (`DefaultProfileInfoListTagList` in `euiccpkg/constructors.go`); production IPA
  on a real card served profile list only after the eIM delivered BF51
  listProfileInfo, not BF52.
- Rationale: Production debugging showed ipa-euicc-data ops queued ahead of
  profile-list euicc-packages blocked delivery; the IPA rejected BF52 on the
  profile-list workflow. The prior minimal four-tag list (`5A 9F70 9F26`)
  omitted spec-default fields and production IPA tags.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 EuiccPackageResult.seqNumber vs eIM operations.sequence_number

- Spec section: SGP.32 `EuiccPackageResultDataSigned.seqNumber`; eIM local
  operation queue `operations.sequence_number` / `EimAcknowledgements`.
- Ambiguity: Whether `seqNumber` in a signed EPR is the same counter as the eIM
  operation sequence used for `GetOperationBySequence`.
- Chosen reading: They are different counters. Match signed EPR completion to
  pending `euicc-package` operations by `(eid, eimTransactionId)` (with eimId /
  counter as additional correlation). Use eUICC `seqNumber` only in
  `EimAcknowledgements` for IPA/card-side notification and package-result
  deletion. Do not treat `seqNumber` as `operations.sequence_number`.
- Rationale: Production silicon reports card notification/package-result
  sequences (e.g. 13/14) while eIM operation sequences advance independently
  (e.g. 18/19). Matching by `seqNumber` attached results to the wrong pending
  op or returned `ErrNotFound`.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.


- Spec section: SGP.32 `EuiccPackageResult` CHOICE under `BF51` with AUTOMATIC
  TAGS arms `euiccPackageResultSigned [0]`, `euiccPackageErrorSigned [1]`,
  `euiccPackageErrorUnsigned [2]`.
- Ambiguity: Whether the selected arm under `BF51` is a bare UNIVERSAL 16
  SEQUENCE (or vendor bare INTEGER for unsigned error) or the context-specific
  constructed CHOICE tag `A0`/`A1`/`A2` whose children are the SEQUENCE fields.
- Chosen reading: Accept both forms on decode. Unwrap `A0`/`A1`/`A2` to a
  synthetic SEQUENCE over the arm's children before signed/unsigned SEQUENCE
  parsers run. Encode path continues to emit bare SEQUENCE children under
  `BF51` for fixtures/mocks.
- Child shapes: `[0]` and `[1]` are SEQUENCE `{ data, signature (5F37) }`;
  `[2]` is the unsigned SEQUENCE (no signature). Production silicon sends
  signed OK results as `BF51 { A0 { data SEQUENCE, 5F37 } }`.
- Rationale: Strict `expectTag(SEQUENCE)` rejected production IPA provideResult
  and handleNotification payloads with HTTP 400
  (`got [0], want [UNIVERSAL 16]`) and left operations stuck pending.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.22 ProfileInfoListResponse CHOICE under BF2D

- Spec section: SGP.22 / SGP.32 `ProfileInfoListResponse ::= [45] CHOICE {
  profileInfoListOk SEQUENCE OF ProfileInfo, profileInfoListError
  ProfileInfoListError }` with AUTOMATIC TAGS (tag `BF2D`).
- Ambiguity: Whether success under `BF2D` is a bare UNIVERSAL 16 SEQUENCE of
  `ProfileInfo` (mockIPA / fixtures) or CONTEXT CONSTRUCTED `[0]` whose children
  are the `ProfileInfo` values directly (IMPLICIT AUTOMATIC TAGS). Whether the
  error arm is a bare INTEGER or CONTEXT `[1]`.
- Chosen reading: Accept both success forms on decode. Unwrap `[0]` to a
  synthetic SEQUENCE over its children before the existing `ProfileInfo` loop.
  Accept bare INTEGER, CONTEXT PRIMITIVE `[1]`, and CONTEXT CONSTRUCTED `[1]`
  wrapping a single INTEGER for the error arm. Encode path continues to emit
  `BF2D → SEQUENCE → ProfileInfo*` / bare INTEGER for fixtures/mocks.
- Rationale: Production IPAd nested `listProfileInfo` results inside signed EPR
  as `BF2D { A0 { E3… } }`. Strict `expectTag(SEQUENCE)` failed apply of
  provide/handleNotification with `got [0], want [UNIVERSAL 16]` after the
  BF51 CHOICE unwrap (same class of bug). Dual-accept decode avoids requiring
  enterprise eIM TLV rewriting.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 IpaEuiccDataResponse CHOICE under BF52

- Spec section: SGP.32 `IpaEuiccDataResponse ::= [82] CHOICE {
  ipaEuiccData IpaEuiccData, ipaEuiccDataResponseError
  IpaEuiccDataResponseError }` with AUTOMATIC TAGS (tag `BF52`).
- Ambiguity: Whether success under `BF52` places `IpaEuiccData` fields directly
  under `BF52` (mockIPA / fixtures) or wraps them in CONTEXT CONSTRUCTED `[0]`
  (IMPLICIT AUTOMATIC TAGS). Whether error is a bare INTEGER under `BF52` or
  CONTEXT CONSTRUCTED `[1]`.
- Chosen reading: Accept both forms on decode. Unwrap success `[0]` to a
  synthetic `BF52` over the arm's children before `IpaEuiccData` field decode.
  Unwrap error `[1]` similarly before `IpaEuiccDataResponseError` decode. A sole
  CONTEXT `[0]` whose children are only PendingNotification TLVs (no nested
  notificationsList `A0` and no other `IpaEuiccData` fields) remains bare
  `notificationsList`, not a CHOICE arm. Encode path continues to emit bare
  data objects / bare error fields for fixtures/mocks.
- Rationale: Production IPAd `provideEimPackageResult` payloads arrive as
  `BF52 { A0 { A0…, BF20…, A5…, A6… } }`. Without unwrap, the sole `[0]` is
  misread as `notificationsList` and decode fails on `BF20`
  (`unknown PendingNotification tag [32]`). Same AUTOMATIC TAGS CHOICE class as
  BF51 / BF2D.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 IpaEuiccData Certificate under A5/A6

- Spec section: SGP.32 `IpaEuiccData` fields `eumCertificate [5] Certificate`
  and `euiccCertificate [6] Certificate` (PKIX `Certificate` SEQUENCE) with
  AUTOMATIC TAGS / IMPLICIT context tagging.
- Ambiguity: Whether A5/A6 carry one UNIVERSAL 16 `Certificate` SEQUENCE child
  (fixtures/mocks that nest a full Certificate DER) or the three Certificate
  fields as siblings under the context tag (TBS SEQUENCE, AlgorithmIdentifier
  SEQUENCE, BIT STRING signature) after IMPLICIT replacement of the outer
  SEQUENCE tag.
- Chosen reading: Accept both on decode via `CertificateDERFromTagged`. One
  SEQUENCE child is returned as-is; three sibling fields are re-wrapped as
  `SEQUENCE {…}` before `x509.ParseCertificate` / EID extraction.
- Rationale: Production silicon emits the IMPLICIT three-sibling shape under
  A6. Taking only `Children[0].MarshalBinary()` yields TBS alone and fails with
  `x509: malformed tbs certificate`, blocking EID recovery when GSMA JSON omits
  `eidValue`.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## GSMA JSON provide without eidValue for BF52 IpaEuiccDataResponse

- Spec section: SGP.32 `ProvideEimPackageResult` (`eidValue` OPTIONAL) and
  `IpaEuiccData` (no EID field; eUICC certificate at tag A6).
- Ambiguity: How the eIM associates a GSMA JSON `provideEimPackageResult` that
  carries only `eimPackageResult` (bare BF52) and omits `eidValue`.
- Chosen reading: Before wrapping/handling, recover EID from the payload:
  prefer Application 26 EID inside `ipaEuiccData` when present, else the eUICC
  certificate subject `serialNumber` (32-digit hex). Walk data objects after
  BF52 CHOICE unwrap without requiring every `IpaEuiccData` field to decode.
  Fall back to matching `eimTransactionId` against pending operations. Document
  that IPAs must send `eidValue` when neither embedded EID nor eUICC certificate
  is present.
- Rationale: Default BF52 `tagList` requests A5/A6 certificates and excludes
  EID (`5A`); production provides often omit JSON `eidValue`. Without recovery
  the result cannot be keyed to a device Store row. CHOICE / A6 Certificate
  shape bugs must be fixed in OpenIoTRSP decode, not papered over in the host
  eIM.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## eUICC Package Result signature encoding (euiccSignEPR / euiccSignEPE)

- Spec section: SGP.32 `EuiccPackageResultSigned.euiccSignEPR` and
  `EuiccPackageErrorSigned.euiccSignEPE` (both `[APPLICATION 55]` OCTET STRING,
  tag `5F37`); related SGP.22 eUICC ECDSA signature conventions.
- Ambiguity: The ASN.1 module types the signature as an opaque OCTET STRING and
  does not state whether the bytes are ASN.1 DER ECDSA (`SEQUENCE` of INTEGER
  `r`, `s`) or BSI TR-03111 fixed-width `r||s` (64 octets on P-256).
- Chosen reading: Verify SHA-256(raw signed data) against either encoding: try
  ASN.1 DER first (`ecdsa.VerifyASN1`), then TR-03111
  (`pki.VerifyECDSATR03111`) when DER fails. Reject only if both fail.
- Rationale: Lab and production eUICC Package Results commonly emit TR-03111
  `r||s` under `5F37`. Accepting only DER rejects valid silicon results while
  ASN.1 DER remains useful for software fixtures and interoperability tests.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## eUICC Package Result signature input (associationToken)

- Spec section: SGP.32 §2.11.1.2 — `euiccSignEPR` / `euiccSignEPE` SHALL apply
  on the concatenated data objects `euiccPackageResultDataSigned` (or
  `euiccPackageErrorDataSigned`) and `associationToken`. If no association
  token is configured for the eIM, the token data object SHALL be used with
  value zero (`84 01 00`). Same concatenation rule as `eimSignature` over
  `euiccPackageSigned` (§2.11.1.1).
- Ambiguity: Whether AUTOMATIC TAGS BF51 CHOICE `[0]` changes which TLV bytes
  are hashed (outer `A0`, full `BF51`, SEQUENCE value only, or children
  concat).
- Chosen reading: Hash the wire encoding of the signed data object SEQUENCE
  (first child under bare SEQUENCE or under CHOICE `[0]`/`[1]`), concatenated
  with `associationToken` `[4] INTEGER`. Do not include `BF51`, `A0`/`A1`, or
  `5F37`. Nil / missing configured token means zero. Use CERT.EUICC
  (`PK.EUICC.ECDSA`) for verify.
- Rationale: Production silicon TR-03111 `euiccSignEPR` over BF51/`A0` fails
  ECDSA verify when only `euiccPackageResultDataSigned` is hashed, and succeeds
  when `|| 84 01 00` (or the configured token TLV) is appended. Confirmed with
  a lab IPA handleNotification / provideEimPackageResult capture (BF51 CHOICE
  `[0]` + CERT.EUICC from BF52 A6) and covered by
  `TestEuiccSignEPRRequiresAssociationTokenBinding`.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No (prose in SGP.32
  is explicit).

## SGP.32 ESipa X-Admin-Protocol Default Version

- Spec section: SGP.32 v1.3 section 6.1 ("X-Admin-Protocol" header field SHALL
  be set to highest version of SGP.32 [This document] supported by the sender),
  amended from SGP.32 v1.2 section 6.1 ("SHALL be set to v2.1.0 in both HTTP
  request and HTTP response. NOTE: this value provides interoperability with
  previous versions of SGP.22") by CR13009R01; SGP.22 v2.7 section 6.2, from
  which the `gsma/rsp/v<x.y.z>` syntax is inherited.
- Ambiguity: v1.3 keeps the `gsma/rsp/v<x.y.z>` syntax, whose version namespace
  has always been SGP.22, while redefining the value as an SGP.32 version. It
  does not say whether an eIM should therefore advertise `gsma/rsp/v1.3.0`, nor
  what to send when the requester offers no version at all.
- Chosen reading: Echo the requester's value whenever it names a `gsma/rsp/`
  protocol, and fall back to `gsma/rsp/v2.1.0` otherwise, on both the ASN.1 and
  the JSON binding. Do not emit an SGP.32 version number in a `gsma/rsp/`
  header.
- Rationale: Echoing means a conformant v1.3 IPA is answered with exactly the
  version it negotiated, so the v1.3 rule is satisfied wherever it is
  observable. The fallback only applies to requesters that sent nothing, and
  `v2.1.0` is the one value SGP.32 ever named explicitly and the value deployed
  IPAs put on the wire. The previous default, `gsma/rsp/v2.4.0`, matched no
  specification text and risked rejection by a strict IPAe.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 ESipa HTTP Connection Reuse

- Spec section: SGP.32 v1.3 sections 6.1 and 6.1.1; SGP.22 v2.7 section 6.2,
  which SGP.32 section 6.1 adopts by reference.
- Ambiguity: Neither specification states whether an ESipa response may keep
  the HTTP connection open. Both list the mandatory header fields and allow
  additional ones without constraining `Connection`.
- Chosen reading: Do not set `Connection: close`. Leave connection lifetime to
  the HTTP server and to the client's own `Connection` request header.
- Rationale: A normal exchange is getEimPackage, provideEimPackageResult, then
  getEimPackage again. Forcing close costs a full TLS handshake per message,
  which is a real power and latency penalty on a constrained NB-IoT device, and
  IPAs request `keep-alive`. Nothing in the mandated message flow depends on a
  fresh connection.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 EuiccResultData Base Type Arm

- Spec section: SGP.32 v1.3 ASN.1 module, `EuiccResultData` CHOICE and
  `EuiccPackageResultDataSigned.euiccResult`; SGP.32 v1.3 section 5.9.4
  (eUICC Package processing and result reporting).
- Ambiguity: The module defines each result alternative under its own tag, and
  says nothing about a result whose alternative tag is absent or unknown to the
  receiver. A Kigen eUICC answered a `disable` PSMO with `euiccResult` of
  `30 03 02 01 02`: the arm carries the `EuiccResultData` base type identifier
  (UNIVERSAL INTEGER) instead of `disableResult` `[4]` (`84 01 02`). Nothing
  states whether a receiver must reject such a result, and rejecting it
  discards the enclosing message, including the `eimTransactionId` that is a
  provide result's only routing key when `eidValue` is omitted.
- Chosen reading: Three layers. Decode preserves any alternative tag verbatim,
  so an unrecognised arm degrades to an unrecognised result and never to an
  undecodable `EuiccPackageResult`. A single-operation package whose sole arm
  carries the base type identifier as an INTEGER has that integer read as the
  result code of the operation the request names, for operations whose
  alternative is an INTEGER. Anything still unmatched yields
  `euiccpkg.ErrResultNotFound`, which the ESipa handler records as a failed
  operation with the raw result payload attached, not as a rejected message.
- Rationale: A malformed result is strictly worse than a malformed request. By
  the time a result is sent the eUICC has executed the operation and advanced
  its counter; refusing to decode cannot undo that and only prevents the eIM
  from reaching a terminal state, which in practice wedged one operation and put
  the IPAe into a retry loop against a card that had already answered.
  Correlation is unambiguous because the eIM matches the result to exactly one
  outstanding request by `eimId`, `counterValue`, and `eimTransactionId`, and
  that request names exactly one operation. The signature is verified before any
  arm is read, so tolerance here never weakens authentication. Covered by
  `TestEuiccPackageResultBaseTypeArmDecodes`,
  `TestParseOperationResultBaseTypeIntegerArm`, and
  `TestDefaultHandlerResolvesAndTerminatesBaseTypeResultArm`.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 ListEimResult CHOICE under listEimResult [11]

- Spec section: SGP.32 v1.3 `ListEimResult ::= CHOICE { eimIdList SEQUENCE OF
  EimIdInfo, listEimError INTEGER { undefinedError(127) } }` with AUTOMATIC
  TAGS, selected as `EuiccResultData.listEimResult [11]`.
- Ambiguity: Whether success under `[11]` is a bare UNIVERSAL 16 SEQUENCE of
  `EimIdInfo` (mockIPA / fixtures) or CONTEXT CONSTRUCTED `[0]` whose children
  are the `EimIdInfo` values directly (IMPLICIT AUTOMATIC TAGS). Whether the
  error arm is a bare INTEGER or CONTEXT `[1]`.
- Chosen reading: Accept both success forms on decode of the single child of
  `[11]`. Unwrap `[0]` to a synthetic SEQUENCE over its children before the
  existing `EimIdInfo` loop. Accept bare INTEGER, CONTEXT PRIMITIVE `[1]`, and
  CONTEXT CONSTRUCTED `[1]` wrapping a single INTEGER for the error arm.
  Encode continues to emit bare SEQUENCE / bare INTEGER for fixtures and
  mockIPA.
- Rationale: A production Kigen eUICC returned listEim success as `[11] { [0]
  { EimIdInfo } }`. Strict `expectTag(SEQUENCE)` failed apply with
  `got [0], want [UNIVERSAL 16]`, left the operation pending, and dropped the
  result before EID recovery. Same AUTOMATIC TAGS CHOICE class as BF2D / BF52.
  Dual-accept decode avoids an enterprise eIM TLV rewrite.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 eIM ctxParams1 and compact ESipa before ES9+

- Spec section: SGP.32 v1.3 `InitiateAuthenticationOkEsipa`, `IpaCapabilities`
  bits `eimDownloadDataHandling` (2), `eimCtxParams1Generation` (3), and
  `minimizeEsipaBytes` (5); `CompactEuiccSigned1`, `CompactEuiccSigned2`,
  `CompactProfileInstallationResult`. SGP.22 `CtxParams1`, `EuiccSigned1`,
  `EUICCSigned2`, `ProfileInstallationResultData`.
- Ambiguity: `InitiateAuthenticationOkEsipa` mixes explicitly tagged members
  with an untagged `matchingId` under `AUTOMATIC TAGS`. `ctxParams1` is a
  CHOICE under an explicit tag. Compact forms omit bytes the eUICC already
  signed, carrying only bytes 14 and 15 of the ISD-P AID, and they do
  not carry `profileManagementOperation`. SGP.32 §5.14.1 also says the eIM
  shall not send `transactionId` and shall truncate `euiccCiPKIdentifierToBeUsed`
  when `minimizeEsipaBytes` is set.
- Chosen reading: `matchingId` on the OK stays a universal UTF8String (`0C`)
  and is appended after `serverCertificate` when bit 2 is set.
  `ctxParams1 [2]` is explicit around the CHOICE: `A2 { A0 { 80 matchingId,
  A1 deviceInfo } }`. `deviceInfo` is the stored IpaEuiccData `A9` retagged as
  `[1]`; the SEQUENCE contents are unchanged. If bit 3 is set and `DeviceInfo`
  is missing, the eIM returns BF39 `undefinedError(127)` and does not forward
  the SM-DP+ OK. When `minimizeEsipaBytes` is set, the ESipa OK omits
  `transactionId [0]` and sends `euiccCiPKIdentifierToBeUsed` truncated against
  `EUICCInfo1.euiccCiPKIdListForSigning` (zero-length OCTET STRING when that
  list has one entry). The relay still remembers the full identifier and the
  transaction id taken from `serverSigned1`. Without that capability both
  fields are forwarded as the SM-DP+ sent them. Per SM-DP+ transaction id the
  relay remembers `serverSigned1`'s transaction id, server address, and server
  challenge, plus the generated CtxParams1 CHOICE (`A0`, not the `A2`
  wrapper) and the full CI public-key identifier. Compact BF38, BF21, and
  `compactProfileInstallationResult` are rebuilt into the SGP.22 structures
  before ES9+. `euiccSigned1` uses stored
  EUICCInfo2 with `extCardResource` replaced by the compact value, and
  `ctxParams1` from the IPA when present, otherwise the remembered value.
  Certificates come from the IPA or stored `A6`/`A5`. A compact install
  result restores `notificationInstall` as a one-bit BIT STRING, the
  notification address from `serverSigned1.serverAddress`, ICCID and the full
  ISD-P AID from the download context (a tag `4F` from AuthenticateClient
  profile metadata or cleartext BF36 when one is present, otherwise the
  SGP.02 layout filled from `compactAid`), the nine-byte success
  `simaResponse` when the compact form omits it, and the activation-code
  SM-DP+ OID when one was present. The two-byte `compactAid` is bytes 14 and
  15 of that AID.
- Rationale: An IPAe that sets `eimCtxParams1Generation` does not build
  `ctxParams1` and cannot call ES10b.AuthenticateServer until the eIM returns
  it. The same class of IPA sends compact ES10b results; the SM-DP+ verifies
  the eUICC signature over the full SGP.22 structure, so the rebuilt bytes
  have to be the bytes that were signed.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 eIM profile metadata verification

- Spec section: SGP.32 v1.3 §5.14.2 `GetBoundProfilePackage`, §5.14.3
  `AuthenticateClient`, IPA capability `eimProfileMetadataVerification`.
  SGP.22 §3.1.3 steps 7a, 7b, 7c, and 8, and §2.9.2.1 Profile Policy
  Authorisation Rules. §2.9.2.3 is void; §2.9.2.4 is the LPA check that
  replaced it.
- Ambiguity: Step 7a rejects PPRs when the LPAd refuses them on a removable
  eUICC. Step 8 also asks the end user for consent when the RAT says
  `consentRequired`. The eIM has no end-user prompt. `profileClass` is
  optional on `ProfileInfo`, while `StoreMetadataRequest` defaults an absent
  class to operational. The bound-package `StoreMetadata` is MAC-protected in
  `88` segments and is not a cleartext field of `BoundProfilePackage`.
- Chosen reading: The eIM does not apply step 7a. It allows a PPR when a PPAR
  lists that PPR and an allowed operator matches the metadata `profileOwner`
  (MCC/MNC nibble `E` and empty gid are wildcards; an omitted gid matches only
  an omitted gid). `consentRequired` does not reject the download. PPR1 is
  refused when a stored profile has `profileClass` operational(2). A missing
  class is not treated as operational, so a bootstrap profile that omits tag
  `95` does not block PPR1. No RAT, or no matching PPAR, is
  `pprNotAllowed(50)`. The BPP check concatenates each `88` value without its
  last eight MAC bytes and requires those bytes to equal the
  `StoreMetadataRequest` from AuthenticateClient. A mismatch is
  `metadataMismatch(50)`. The verified `getRATResult` (tag `A6`) is stored on
  the eUICC record and is kept when a later `IpaEuiccData` refresh does not
  carry a RAT.
- Rationale: SGP.32 requires the eIM to perform the LPA's PPR check and to
  withhold `profileMetadata`. Treating every class-less profile as operational
  would refuse PPR1 next to a provisioning profile. The `88` segment layout is
  the only place SGP.22 puts an unencrypted StoreMetadata command.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 minimized ESipa responses keep the SM-DP+ encoding

- Spec section: SGP.32 v1.3 §5.14.1 `InitiateAuthentication`, §5.14.2
  `GetBoundProfilePackage`, §5.14.3 `AuthenticateClient`, IPA capability
  `minimizeEsipaBytes`. SGP.22 `BoundProfilePackage` and the MAC over each
  `87`/`88`/`86` segment.
- Ambiguity: The eIM omits `transactionId` and, for InitiateAuthentication,
  replaces `euiccCiPKIdentifierToBeUsed`. The text does not say whether the
  elements that stay are re-encoded. BER length octets are not unique, and
  the shortest form is not necessarily the form the SM-DP+ sent.
- Chosen reading: Edit the original bytes. Copy every field that stays as a
  raw slice, including BF36 `BoundProfilePackage`, `smdpSigned2`,
  `smdpSignature2`, `serverSigned1`, `serverSignature1`, and
  `serverCertificate`. Write new length octets only on the function tag
  (BF39, BF3B, or BF3A) and its A0 success SEQUENCE, and only when a direct
  field was removed or the CI identifier was replaced. An error INTEGER is
  forwarded unchanged. An IPA without `minimizeEsipaBytes` receives the
  SM-DP+ payload unchanged when no field is removed. Removing
  `profileMetadata` after verification still copies `smdpSigned2` and
  `smdpSignature2`. `matchingId` and `ctxParams1` are still appended
  when those capability bits are set.
- Rationale: A production GetBoundProfilePackage used long-form lengths
  inside BF36. Re-encoding the parsed tree dropped those octets. The card
  fetched every block, sent no installation result, and started the download
  again, because the eUICC MAC covers the original segment encoding.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 compact installation result restores the full ISD-P AID

- Spec section: SGP.32 v1.3 `CompactSuccessResult.compactAid` ("Byte 14 and 15 of ISD-P AID"), §5.14.7, and `SuccessResult.aid`. SGP.22 v2.7 Annex D, §2.5.4 `BoundProfilePackage`, §5.5.2 `ConfigureISDP`, §5.5.3 `StoreMetadataRequest`. SGP.02 AID coding.
- Ambiguity: The eUICC assigns the ISD-P AID while processing ConfigureISDP, and that command is an encrypted tag `87`. `StoreMetadataRequest` has no `isdpAid`. AuthenticateClient `profileMetadata` is the same structure and, for a profile such as Telit's, carries no tag `4F`. The compact result then contains only two AID bytes. Those bytes are numbered 14 and 15 of the 16-byte SGP.02 ISD-P AID, whose other bytes are fixed, and not the final two octets.
- Chosen reading: Keep a tag `4F` from AuthenticateClient metadata when it is present. Otherwise, when GetBoundProfilePackage is handled, store the first cleartext tag `4F` of 5 to 16 bytes in that success. Do not search encrypted tag `86` or `87` values. A tag `88` segment is MAC-only, so search its command bytes and stop before the eight-byte MAC. When a full AID is stored, `compactAid` must equal bytes 14 and 15 of it and `SuccessResult.aid` is that stored value. When no full AID is stored, build `A0000005591010FFFFFFFF8900 || compactAid || 00`, put that value in `SuccessResult.aid`, and keep it on the in-memory download session. A missing `simaResponse` stays `30 07 A0 05 30 03 80 01 00`. A mismatch against a stored AID is `undefinedError` and ES9+ is not called. A compact `errorResult` is cloned as received. The search reads the parsed tree and does not change any byte of BF36.
- Rationale: SGP.32 §5.14.7 restores a compact notification from information the eIM already has. The SGP.02 layout fixes bytes 1–13 and byte 16; the eUICC chooses bytes 14 and 15, which is `compactAid`. Comparing those two bytes with the AID suffix rejects a real success (`0014` against an AID ending `1400`). A stored tag `4F` is still preferred, because that is the AID the download actually carried.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 ProvideEimPackageResult eimPackageError while verification is on

- Spec section: SGP.32 `ProvideEimPackageResult` / `EimPackageResult`
  `eimPackageError` (`EimPackageResultResponseError`). The IPA sends this
  unsigned; it is not an eUICC signature over a package result.
- Ambiguity: Whether that error is a terminal result for the eIM operation
  it names, including when `eimTransactionId` is absent or names an
  operation that is already done.
- Chosen reading: With eUICC result verification enabled, record the
  exchange as empty and leave the operation queue unchanged. Do not fail
  the first pending euicc-package when the error has no transaction ID, and
  do not match the error to a completed operation. The package stays
  pending so the next `getEimPackage` can retry it. A signed eUICC package
  result remains the only input that completes or rolls back eIM state.
  The unverified-result escape hatch may still fail a pending operation,
  and only a pending one. Neither store moves an operation out of `done`.
- Rationale: The same caller who can submit `ProvideEimPackageResult` can
  otherwise close a pending operation without an eUICC signature, or move a
  completed operation to failed and then replay an old signed result so its
  side effects apply again. An IPA error means the card result was not
  delivered, so the command is still outstanding.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 indirect notification delivery to the SM-DP+

- Spec section: SGP.32 v1.3 §3.7 step 2b, §5.7.4 ES9+'.HandleNotification, §5.14.6 `ProvideEimPackageResult` notificationList, §5.14.7 `HandleNotification`. SGP.22 `HandleNotification` is a BF3D SEQUENCE of one `PendingNotification`; SGP.32 `HandleNotificationEsipa` is a BF3D CHOICE whose `pendingNotification` arm is context `[0]`.
- Ambiguity: §5.14.6 says the eIM returns sequence numbers of notifications that were forwarded, while the §3.7 diagram acknowledges the IPA before ES9+'.HandleNotification. §5.14.7 also says a compact notification is restored before that call. The spec does not say what to do when `notificationAddress` is this eIM, or how to recover a delivery the SM-DP+ did not accept.
- Chosen reading: Store every received pending notification, then acknowledge the IPA (empty 204 for `HandleNotification`, or the transfer acknowledgement for `ProvideEimPackageResult`). When `notificationAddress` is present and is not this eIM's configured id, send ES9+ `HandleNotification` as BF3D containing the stored pending notification, not the ESipa `[0]` arm. Do not wait for that call before answering the IPA. Record acceptance by EID and sequence number and do not send it again. For one EID and ICCID, send in sequence-number order. Do not send a sequence lower than one already accepted for that profile, including an installation result relayed on the synchronous path. The ICCID is SGP.22 `Iccid` inside `NotificationMetadata`; a notification with no ICCID is ordered only among notifications that also have none. Retry a failed delivery with backoff at most eight times. Treat a DNS failure or an HTTP 4xx as permanent and log it. Do not send rows that were already stored when the process gained this behavior, and do not send them because the process restarted or the IPA repeated the same sequence. An operator may ask for one stored sequence. A notification addressed to this eIM is stored only. Profile installation results that belong to an in-progress indirect download stay on the existing synchronous relay, which rebuilds a compact installation result before ES9+ and then records BF54. That accepted result is also stored so its sequence counts. A compact `OtherSignedNotification` (CHOICE `[1]`) is expanded to SGP.22 `OtherSignedNotification` before ES9+: `BF2F` and `5F37` are copied byte for byte, `eidValue` and `euiccCiPKIdentifierToBeUsed` are omitted, and the eUICC and EUM certificates come from the IPA message when it carries them, otherwise from stored eUICC state. The stored payload stays compact. Missing certificates are not sent; the error is recorded and `forwardedAt` stays empty. A full `OtherSignedNotification` is forwarded without rewriting its signed fields. HTTP 204 is recorded only after that body is posted. The CHOICE tag is recorded in the following entry.
- Rationale: §3.7 makes the eIM the IPA's only path to the notification receiver in indirect mode, and its diagram puts the IPA acknowledgement before ES9+'. Holding that acknowledgement until the SM-DP+ answers drops deletes when the SM-DP+ is down, which leaves the profile installed on the SM-DP+ side. The EID and sequence number are the eUICC's own idempotency key. Sequence numbers are per eUICC, so the profile boundary is the ICCID in the metadata. Replaying a delete older than an install the SM-DP+ already accepted would release a profile that is still on the card. Forwarding a notification to this eIM would loop. An address that does not resolve must not be retried without a bound.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.22 PendingNotification otherSignedNotification tag

- Spec section: SGP.22 v2.7 §5.7.10 and Annex H `PendingNotification ::= CHOICE { profileInstallationResult [55] ProfileInstallationResult, otherSignedNotification OtherSignedNotification }` inside `HandleNotification` (tag `BF3D`), which §6.6.2.4 carries on the ES9+ ASN.1 binding. The module is `AUTOMATIC TAGS`. `OtherSignedNotification` is an untagged SEQUENCE of `NotificationMetadata` (`BF2F`), `euiccNotificationSignature` (`5F37`), `euiccCertificate`, and `eumCertificate`. ITU-T X.680 (02/2021) §29.2 selects automatic tagging for a CHOICE only when no alternative is textually tagged.
- Ambiguity: Whether the ES9+ arm is a universal SEQUENCE (`30`), or context `[1]` (`A1`) whose value is the four components with no inner `30`. v0.2.34 chose `A1`.
- Chosen reading: Encode the expanded arm as a universal SEQUENCE. `BF3D` contains `30 { BF2F, 5F37, euiccCertificate, eumCertificate }`. `BF2F` and `5F37` stay the bytes the eUICC signed. The SGP.32 compact arm `A1` is accepted only as ESipa input.
- Rationale: `profileInstallationResult` is textually tagged `[55]`, so X.680 (02/2021) §29.2 does not apply automatic tagging and `otherSignedNotification` keeps the universal SEQUENCE tag. `A1` is not a valid encoding of this CHOICE. The v0.2.33 result (HTTP 204, MatchingID left bound) came from the SM-DP+ binding, not the tag: on a Telit SM-DP+, `30` notifications posted on the ES9+ ASN.1 binding returned 204 and were not applied, and so did `A1` notifications from v0.2.34. The same `30` notification posted on the ES9+ JSON binding (`/gsma/rsp2/es9plus/handleNotification`) released the MatchingID, and the next download to another EID authenticated and completed installation.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## ES9+' HandleNotification binding

- Spec section: SGP.22 v2.7 §6 (the LPA uses either the JSON binding of §6.5 or the ASN.1 binding of §6.6), §6.6.1 `RemoteProfileProvisioningRequest` (includes `handleNotification`, tag `BF3D`), §6.3 (HTTP 204 is normal execution of a notification function). SGP.32 v1.3 §6: for ES9+' the eIM plays the LPA role, and the SM-DP+ SHOULD support both bindings on ES9+.
- Ambiguity: Which binding the eIM uses for ES9+' HandleNotification, given that ASN.1 support on the SM-DP+ is SHOULD and HandleNotification has no response that would show whether the notification was applied.
- Chosen reading: ASN.1 by default, the same binding as the rest of the relay. The embedding application may select the JSON binding per stored notification through `esipa.Handler.NotificationBinding`. JSON posts the PendingNotification TLV from inside BF3D, base64 encoded, as `pendingNotification`. An empty HTTP 204 is acceptance. Any other 2xx is also acceptance when its body is empty or its `functionExecutionStatus` is absent, `Executed-Success`, or `Executed-WithWarning`. Every reply that is not an empty 204, on either binding, is logged as non-compliant with `delivered`, the HTTP status, and any execution status and codes: accepted 2xx replies, error replies (4xx, 5xx, `Failed`, `Expired`, or a 2xx body that cannot be parsed), and installation results relayed during an indirect download. SGP.22 §6.3 binds the server and gives the client no instruction for other replies, and §5.6.4 gives HandleNotification no output data, so resending a processed notification would only duplicate it. Installation results relayed synchronously during an indirect download stay on ASN.1.
- Rationale: A Telit SM-DP+ returned HTTP 204 for delete notifications posted on the ASN.1 binding and left the MatchingID bound, while the same notification posted on the JSON binding released it. The ASN.1 binding is valid, so it stays the default and the choice is left to the operator per notification.
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.

## SGP.32 IpaCapabilities RSP server path

- Spec section: SGP.32 v1.3 `IpaFeatures ::= BIT STRING { directRspServerCommunication(0), indirectRspServerCommunication(1), eimDownloadDataHandling(2), eimCtxParams1Generation(3), eimProfileMetadataVerification(4), minimizeEsipaBytes(5) }`.
- Ambiguity: Whether the API should expose the IPA's RSP server path, and what to report when `IpaCapabilities` is absent or malformed.
- Chosen reading: `GET /v1/devices/{eid}/euicc-data` reports bits 0 and 1 as `ipaFeatures.directRspServerCommunication` and `ipaFeatures.indirectRspServerCommunication`. A missing or undecodable `IpaCapabilities`, or a value whose tag is not `A8`, omits `ipaFeatures`. A missing `ipaFeatures` BIT STRING inside a valid `IpaCapabilities` reports both as false.
- Rationale: In indirect mode the eIM is the IPA's path to the SM-DP+ for notifications, so an operator choice about ES9+' delivery applies only to such devices. Omitting the object keeps "unknown" distinct from "not supported".
- Whether `spec/SGP.33-1-IoT-eUICC-v1.2.docx` settled it: No.
