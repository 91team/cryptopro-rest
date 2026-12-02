package csp

import "fmt"

// Error is a CryptoAPI error code (GetLastError / HRESULT).
type Error uint32

var errorText = map[Error]string{
	0x80004005: "unspecified error",                        // E_FAIL
	0x80070057: "invalid argument",                         // E_INVALIDARG
	0x8007000E: "out of memory",                            // E_OUTOFMEMORY
	0x80090006: "invalid signature",                        // NTE_BAD_SIGNATURE
	0x80090008: "invalid algorithm",                        // NTE_BAD_ALGID
	0x80090016: "key container does not exist",             // NTE_BAD_KEYSET
	0x80091004: "invalid cryptographic message type",       // CRYPT_E_INVALID_MSG_TYPE
	0x80091007: "hash value is not correct",                // CRYPT_E_HASH_VALUE
	0x8009100E: "signer not found",                         // CRYPT_E_SIGNER_NOT_FOUND
	0x80092002: "error during encode or decode operation",  // CRYPT_E_BAD_ENCODE
	0x80092004: "object or property not found",             // CRYPT_E_NOT_FOUND
	0x8009200D: "bad message",                              // CRYPT_E_BAD_MSG
	0x8009200E: "message has no signer",                    // CRYPT_E_NO_SIGNER
	0x80092010: "certificate is revoked",                   // CRYPT_E_REVOKED
	0x80092012: "revocation check is not possible",         // CRYPT_E_NO_REVOCATION_CHECK
	0x80092013: "revocation server is offline",             // CRYPT_E_REVOCATION_OFFLINE
	0x8009310B: "ASN.1 bad tag value",                      // CRYPT_E_ASN1_BADTAG
	0x800B0101: "certificate is expired",                   // CERT_E_EXPIRED
	0x800B0109: "certificate chain ends in untrusted root", // CERT_E_UNTRUSTEDROOT
	0x800B010A: "certificate chain could not be built",     // CERT_E_CHAINING
	0x800B0111: "certificate is explicitly distrusted",     // TRUST_E_EXPLICIT_DISTRUST
	0x8010006B: "wrong PIN",                                // SCARD_W_WRONG_CHV
}

func (e Error) Error() string {
	return fmt.Sprintf("%s (%s)", e.Text(), e.Code())
}

// Code is the error code in hex, e.g. "0x8010006B".
func (e Error) Code() string {
	return fmt.Sprintf("0x%08X", uint32(e))
}

// Text is a human-readable description of the error.
func (e Error) Text() string {
	if text, ok := errorText[e]; ok {
		return text
	}
	return "CryptoAPI error"
}
