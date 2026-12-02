#ifndef SIGNER_CSP_H
#define SIGNER_CSP_H

#include <stdint.h>

// Thin C layer over CryptoPro CSP (CryptoAPI) and CAdES SDK (libcades).
// Every function returns 0 on success or a Windows-style error code
// (GetLastError() / HRESULT) on failure.
// Functions are not thread-safe: callers must serialize access.

typedef struct {
    uint8_t *data;
    uint32_t len;
} csp_buf;

// Finds the signing certificate by SHA1 thumbprint (hex) in the current
// user's "My" store, opens its private key and sets the PIN.
// If container is not empty, the raw (ESIA) signature key is taken from
// that container (exchange key), otherwise from the certificate key.
// key_bits receives 256 or 512 (GOST R 34.10-2012 key size).
uint32_t csp_init(const char *thumbprint_hex, const char *pin,
                  const char *container, int *key_bits);

typedef struct {
    uint8_t sha1[20];
    char subject[256];
    int64_t not_before; // 100-ns intervals since the Unix epoch (UTC)
    int64_t not_after;
} csp_cert_info;

// Lists certificates of the current user's "My" store. Fills up to cap
// entries of out; count receives the total number of certificates.
// Can be called before csp_init.
uint32_t csp_list_certs(csp_cert_info *out, uint32_t cap, uint32_t *count);

// DER-encoded signing certificate. Memory is owned by the library.
void csp_cert(csp_buf *out);

// Validity period of the signing certificate, in 100-ns intervals since
// the Unix epoch (UTC).
void csp_cert_validity(int64_t *not_before, int64_t *not_after);

// CAdES-BES detached signature (DER) with the certificate key.
// If is_hash is set, data is a GOST R 34.11-2012 hash (as returned by csp_hash)
// of the content instead of the content itself.
// out must be released with csp_free.
uint32_t csp_sign_detached(const uint8_t *data, uint32_t len, int is_hash, csp_buf *out);

// Verifies detached CMS/CAdES-BES signature (DER).
// Returns non-zero if the signature itself is invalid (checked with the
// certificate from the message, without the certificate chain).
// If the signature is valid, cades_err/status receive the result of the
// full CAdES-BES check (chain, signing certificate attribute).
uint32_t csp_verify_detached(const uint8_t *data, uint32_t len,
                             const uint8_t *sig, uint32_t sig_len,
                             uint32_t *cades_err, uint32_t *status);

// Human-readable name of a CADES_VERIFY_* status.
const char *csp_verify_status_text(uint32_t status);
int csp_verify_status_success(uint32_t status);

// GOST R 34.11-2012 hash (bits = 256 or 512). out must hold 64 bytes.
uint32_t csp_hash(int bits, const uint8_t *data, uint32_t len,
                  uint8_t *out, uint32_t *out_len);

// Raw GOST R 34.10-2012 signature (CryptSignHash) with the raw signature key,
// in big-endian byte order as defined by the standard.
// If is_hash is set, data is the hash instead of the content.
// out must hold 128 bytes.
uint32_t csp_sign_raw(const uint8_t *data, uint32_t len, int is_hash,
                      uint8_t *out, uint32_t *out_len);

void csp_free(csp_buf *buf);

#endif
