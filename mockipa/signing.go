package mockipa

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"

	protocolasn1 "github.com/openiotrsp/openiotrsp/asn1"
	"github.com/openiotrsp/openiotrsp/euiccpkg"
	"github.com/openiotrsp/openiotrsp/pki"
)

// SignedEUICCPackageResult builds a verifiable SGP.32 EuiccPackageResult using the
// SGP.26 test eUICC signing key. SGP.32 package results use DER ECDSA signatures.
func SignedEUICCPackageResult(fixture *SGP26Fixture, device *DeviceState, request *protocolasn1.EuiccPackageRequest, sequenceNumber int64) (*protocolasn1.EuiccPackageResult, string, error) {
	if fixture == nil || fixture.EUICCKey == nil {
		return nil, "", fmt.Errorf("mockipa: missing SGP.26 eUICC signing key")
	}
	if request == nil {
		return nil, "", fmt.Errorf("mockipa: missing eUICC package request")
	}
	pkg := request.EuiccPackageSigned.EuiccPackage
	resultData, operation, err := successfulResultData(pkg, request.EuiccPackageSigned.EimID, device)
	if err != nil {
		return nil, "", err
	}
	signed := protocolasn1.EuiccPackageResultDataSigned{
		EimID:            request.EuiccPackageSigned.EimID,
		CounterValue:     request.EuiccPackageSigned.CounterValue,
		EimTransactionID: cloneBytes(request.EuiccPackageSigned.EimTransactionID),
		SeqNumber:        sequenceNumber,
		Results:          []protocolasn1.EuiccResultData{resultData},
	}
	signature, err := signSGP32Marshaler(fixture.EUICCKey, &signed, device.associationToken(request.EuiccPackageSigned.EimID))
	if err != nil {
		return nil, "", err
	}
	return &protocolasn1.EuiccPackageResult{
		Kind: protocolasn1.EuiccPackageResultOK,
		Signed: &protocolasn1.EuiccPackageResultSigned{
			Data:         signed,
			EuiccSignEPR: signature,
		},
	}, operation, nil
}

func signSGP32Marshaler(key *ecdsa.PrivateKey, value protocolasn1.Marshaler, associationToken *int64) ([]byte, error) {
	tlv, err := value.MarshalBERTLV()
	if err != nil {
		return nil, err
	}
	payload, err := tlv.MarshalBinary()
	if err != nil {
		return nil, err
	}
	signatureInput, err := euiccpkg.SignatureInput(payload, associationToken)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(signatureInput)
	return ecdsa.SignASN1(rand.Reader, key, digest[:])
}

func unsignedAssociationTokenError(fixture *SGP26Fixture, device *DeviceState, request *protocolasn1.EuiccPackageRequest) (*protocolasn1.EuiccPackageResult, bool, error) {
	if fixture == nil || request == nil || len(fixture.EIMCertificate) == 0 {
		return nil, false, nil
	}
	ok, err := verifyEIMPackageSignature(fixture, device, request)
	if err != nil {
		return nil, false, err
	}
	if ok {
		return nil, false, nil
	}
	unsigned := &protocolasn1.EuiccPackageErrorUnsigned{
		EimID:            request.EuiccPackageSigned.EimID,
		EimTransactionID: cloneBytes(request.EuiccPackageSigned.EimTransactionID),
	}
	if token := device.associationToken(request.EuiccPackageSigned.EimID); token != nil {
		unsigned.AssociationToken = token
	}
	return &protocolasn1.EuiccPackageResult{
		Kind:          protocolasn1.EuiccPackageResultErrorUnsigned,
		ErrorUnsigned: unsigned,
	}, true, nil
}

func verifyEIMPackageSignature(fixture *SGP26Fixture, device *DeviceState, request *protocolasn1.EuiccPackageRequest) (bool, error) {
	cert, err := x509.ParseCertificate(fixture.EIMCertificate)
	if err != nil {
		return false, fmt.Errorf("mockipa: parse eIM certificate: %w", err)
	}
	publicKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return false, fmt.Errorf("mockipa: eIM certificate public key is %T", cert.PublicKey)
	}
	signedDER, err := protocolasn1.Encode(&request.EuiccPackageSigned)
	if err != nil {
		return false, err
	}
	signatureInput, err := euiccpkg.SignatureInput(signedDER, device.associationToken(request.EuiccPackageSigned.EimID))
	if err != nil {
		return false, err
	}
	digest := sha256.Sum256(signatureInput)
	if ecdsa.VerifyASN1(publicKey, digest[:], request.EimSignature) {
		return true, nil
	}
	valid, err := pki.VerifyECDSATR03111(publicKey, digest[:], request.EimSignature)
	if err != nil {
		return false, nil
	}
	return valid, nil
}
