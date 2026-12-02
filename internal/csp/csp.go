// Package csp signs, verifies and hashes data with CryptoPro CSP
// (CryptoAPI and CAdES SDK) via cgo.
//
// The package keeps a single set of global handles opened by Init,
// so every call is serialized.
package csp

/*
#cgo CFLAGS: -DUNIX -DHAVE_LIMITS_H -DSIZEOF_VOID_P=8 -I/opt/cprocsp/include -I/opt/cprocsp/include/cpcsp -I/opt/cprocsp/include/pki
#cgo linux,amd64 LDFLAGS: -L/opt/cprocsp/lib/amd64 -Wl,-rpath,/opt/cprocsp/lib/amd64
#cgo linux,arm64 LDFLAGS: -L/opt/cprocsp/lib/aarch64 -Wl,-rpath,/opt/cprocsp/lib/aarch64
#cgo LDFLAGS: -lcades -lcapi20 -lcapi10 -lrdrsup
#include <stdlib.h>
#include "csp.h"
*/
import "C"

import (
	"crypto/sha1"
	"encoding/hex"
	"sync"
	"time"
	"unsafe"
)

var mu sync.Mutex

func toError(code C.uint32_t) error {
	if code == 0 {
		return nil
	}
	return Error(code)
}

// cBytes returns a pointer to the slice data for the duration of a C call.
func cBytes(b []byte) (*C.uint8_t, C.uint32_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.uint32_t(len(b))
}

// CertInfo describes a certificate in the "My" store.
type CertInfo struct {
	Thumbprint string // SHA-1, lowercase hex
	Subject    string
	NotBefore  time.Time
	NotAfter   time.Time
}

// ListCerts returns certificates of the current user's "My" store.
// It does not require Init.
func ListCerts() ([]CertInfo, error) {
	const maxCerts = 256
	infos := make([]C.csp_cert_info, maxCerts)
	var count C.uint32_t
	mu.Lock()
	err := toError(C.csp_list_certs(&infos[0], maxCerts, &count))
	mu.Unlock()
	if err != nil {
		return nil, err
	}
	certs := make([]CertInfo, 0, min(int(count), maxCerts))
	for _, info := range infos[:min(int(count), maxCerts)] {
		certs = append(certs, CertInfo{
			Thumbprint: hex.EncodeToString(C.GoBytes(unsafe.Pointer(&info.sha1[0]), 20)),
			Subject:    C.GoString(&info.subject[0]),
			NotBefore:  fromFiletime(info.not_before),
			NotAfter:   fromFiletime(info.not_after),
		})
	}
	return certs, nil
}

func fromFiletime(t C.int64_t) time.Time {
	return time.Unix(0, int64(t)*100).UTC()
}

// Signer uses the certificate and keys opened by Init.
type Signer struct {
	keyBits int
}

// Init opens the signing certificate by SHA-1 thumbprint and its private key.
// container is the key container for raw (ESIA) signatures; if empty,
// the key of the certificate is used. Must be called once.
func Init(thumbprint, pin, container string) (*Signer, error) {
	cThumb := C.CString(thumbprint)
	cPin := C.CString(pin)
	cCont := C.CString(container)
	defer C.free(unsafe.Pointer(cThumb))
	defer C.free(unsafe.Pointer(cPin))
	defer C.free(unsafe.Pointer(cCont))

	var bits C.int
	mu.Lock()
	defer mu.Unlock()
	if err := toError(C.csp_init(cThumb, cPin, cCont, &bits)); err != nil {
		return nil, err
	}
	return &Signer{keyBits: int(bits)}, nil
}

// KeyBits is the GOST R 34.10-2012 key size of the certificate (256 or 512).
// Signatures use the GOST R 34.11-2012 hash of the same size.
func (s *Signer) KeyBits() int { return s.keyBits }

// DigestSize is the size in bytes of a hash accepted by the Sign* methods.
func (s *Signer) DigestSize() int { return s.keyBits / 8 }

// Thumbprint is the SHA-1 hash of the certificate (lowercase hex).
func (s *Signer) Thumbprint() string {
	sum := sha1.Sum(s.Cert())
	return hex.EncodeToString(sum[:])
}

// Cert returns the DER-encoded signing certificate.
func (s *Signer) Cert() []byte {
	var buf C.csp_buf
	mu.Lock()
	defer mu.Unlock()
	C.csp_cert(&buf)
	return C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))
}

// Validity returns the validity period of the signing certificate (UTC).
func (s *Signer) Validity() (notBefore, notAfter time.Time) {
	var nb, na C.int64_t
	mu.Lock()
	defer mu.Unlock()
	C.csp_cert_validity(&nb, &na)
	return fromFiletime(nb), fromFiletime(na)
}

// SignCAdES creates a detached CAdES-BES signature (DER) of the input.
// If isDigest is set, input is the GOST R 34.11-2012 hash of the content
// (DigestSize bytes, as returned by Hash).
func (s *Signer) SignCAdES(input []byte, isDigest bool) ([]byte, error) {
	ptr, n := cBytes(input)
	var out C.csp_buf
	mu.Lock()
	defer mu.Unlock()
	if err := toError(C.csp_sign_detached(ptr, n, cBool(isDigest), &out)); err != nil {
		return nil, err
	}
	defer C.csp_free(&out)
	return C.GoBytes(unsafe.Pointer(out.data), C.int(out.len)), nil
}

// VerifyDetached checks a detached signature (DER) against data.
// Validity means the signature matches the data and the certificate in the
// message; the certificate chain is not required (like "cryptcp -nochain").
func (s *Signer) VerifyDetached(data, signature []byte) VerifyResult {
	dataPtr, dataLen := cBytes(data)
	sigPtr, sigLen := cBytes(signature)
	var cadesErr, status C.uint32_t
	mu.Lock()
	code := C.csp_verify_detached(dataPtr, dataLen, sigPtr, sigLen, &cadesErr, &status)
	mu.Unlock()

	switch {
	case code != 0:
		return VerifyResult{Err: Error(code)}
	case cadesErr != 0:
		return VerifyResult{Valid: true, Warning: "CAdES check: " + Error(cadesErr).Error()}
	case C.csp_verify_status_success(status) == 0:
		return VerifyResult{Valid: true, Warning: "CAdES check: " + C.GoString(C.csp_verify_status_text(status))}
	}
	return VerifyResult{Valid: true}
}

// Hash computes GOST R 34.11-2012 hash (bits = 256 or 512).
func (s *Signer) Hash(bits int, data []byte) ([]byte, error) {
	ptr, n := cBytes(data)
	out := make([]byte, 64)
	outLen := C.uint32_t(len(out))
	mu.Lock()
	defer mu.Unlock()
	if err := toError(C.csp_hash(C.int(bits), ptr, n, (*C.uint8_t)(unsafe.Pointer(&out[0])), &outLen)); err != nil {
		return nil, err
	}
	return out[:outLen], nil
}

// SignRaw creates a raw GOST R 34.10-2012 signature (no CMS) of the input
// with the raw signature key, in big-endian byte order as defined by the standard.
// If isDigest is set, input is the hash of the content.
func (s *Signer) SignRaw(input []byte, isDigest bool) ([]byte, error) {
	ptr, n := cBytes(input)
	out := make([]byte, 128)
	outLen := C.uint32_t(len(out))
	mu.Lock()
	defer mu.Unlock()
	if err := toError(C.csp_sign_raw(ptr, n, cBool(isDigest), (*C.uint8_t)(unsafe.Pointer(&out[0])), &outLen)); err != nil {
		return nil, err
	}
	return out[:outLen], nil
}

func cBool(b bool) C.int {
	if b {
		return 1
	}
	return 0
}
