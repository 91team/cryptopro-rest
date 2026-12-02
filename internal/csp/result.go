package csp

// VerifyResult describes a detached signature check.
type VerifyResult struct {
	Valid bool
	// Warning is set when the signature is valid, but the full CAdES-BES
	// check failed (e.g. the certificate chain is not trusted).
	Warning string
	Err     error
}
