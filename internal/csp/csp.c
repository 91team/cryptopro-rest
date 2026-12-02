#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "cades.h"
#include "WinCryptEx.h"

#include "csp.h"

#define ENCODING (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)

static HCERTSTORE g_store = NULL;
static PCCERT_CONTEXT g_cert = NULL;
static LPSTR g_hash_oid = NULL;
static ALG_ID g_hash_alg = 0;
static DWORD g_hash_len = 0;

// Key for raw (ESIA) signatures.
static HCRYPTPROV g_raw_prov = 0;
static DWORD g_raw_key_spec = 0;

// Verify-only contexts for hashing.
static HCRYPTPROV g_hash_prov_256 = 0;
static HCRYPTPROV g_hash_prov_512 = 0;

static uint32_t last_error(void) {
    DWORD err = GetLastError();
    return err ? (uint32_t)err : (uint32_t)E_FAIL;
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static uint32_t set_pin(HCRYPTPROV prov, DWORD key_spec, const char *pin) {
    DWORD param = key_spec == AT_SIGNATURE ? PP_SIGNATURE_PIN : PP_KEYEXCHANGE_PIN;
    if (!pin || !*pin) return 0;
    if (!CryptSetProvParam(prov, param, (const BYTE *)pin, 0)) return last_error();
    return 0;
}

uint32_t csp_init(const char *thumbprint_hex, const char *pin,
                  const char *container, int *key_bits) {
    BYTE thumbprint[20];
    CRYPT_HASH_BLOB hash_blob;
    const char *key_oid;
    DWORD prov_type;
    HCRYPTPROV cert_prov = 0;
    DWORD cert_key_spec = 0;
    BOOL must_free = FALSE;
    uint32_t err;
    int i;

    if (!thumbprint_hex || strlen(thumbprint_hex) != 40) return (uint32_t)E_INVALIDARG;
    for (i = 0; i < 20; i++) {
        int hi = hex_value(thumbprint_hex[2 * i]);
        int lo = hex_value(thumbprint_hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return (uint32_t)E_INVALIDARG;
        thumbprint[i] = (BYTE)(hi << 4 | lo);
    }

    if (!CryptAcquireContextA(&g_hash_prov_256, NULL, NULL, PROV_GOST_2012_256, CRYPT_VERIFYCONTEXT))
        return last_error();
    if (!CryptAcquireContextA(&g_hash_prov_512, NULL, NULL, PROV_GOST_2012_512, CRYPT_VERIFYCONTEXT))
        return last_error();

    g_store = CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0,
                            CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG, "MY");
    if (!g_store) return last_error();

    hash_blob.cbData = sizeof(thumbprint);
    hash_blob.pbData = thumbprint;
    g_cert = CertFindCertificateInStore(g_store, ENCODING, 0, CERT_FIND_SHA1_HASH, &hash_blob, NULL);
    if (!g_cert) return last_error();

    key_oid = g_cert->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId;
    if (strcmp(key_oid, szOID_CP_GOST_R3410_12_256) == 0) {
        *key_bits = 256;
        g_hash_oid = szOID_CP_GOST_R3411_12_256;
        g_hash_alg = CALG_GR3411_2012_256;
        g_hash_len = 32;
        prov_type = PROV_GOST_2012_256;
    } else if (strcmp(key_oid, szOID_CP_GOST_R3410_12_512) == 0) {
        *key_bits = 512;
        g_hash_oid = szOID_CP_GOST_R3411_12_512;
        g_hash_alg = CALG_GR3411_2012_512;
        g_hash_len = 64;
        prov_type = PROV_GOST_2012_512;
    } else {
        return (uint32_t)NTE_BAD_ALGID;
    }

    // CRYPT_ACQUIRE_CACHE_FLAG keeps the key handle (and the PIN set on it)
    // in the certificate context, so CadesSignMessage reuses it.
    if (!CryptAcquireCertificatePrivateKey(g_cert, CRYPT_ACQUIRE_CACHE_FLAG, NULL,
                                           &cert_prov, &cert_key_spec, &must_free))
        return last_error();
    if ((err = set_pin(cert_prov, cert_key_spec, pin)) != 0) return err;

    if (container && *container) {
        if (!CryptAcquireContextA(&g_raw_prov, container, NULL, prov_type, 0)) return last_error();
        g_raw_key_spec = AT_KEYEXCHANGE;
        if ((err = set_pin(g_raw_prov, g_raw_key_spec, pin)) != 0) return err;
    } else {
        g_raw_prov = cert_prov;
        g_raw_key_spec = cert_key_spec;
    }
    return 0;
}

void csp_cert(csp_buf *out) {
    out->data = g_cert ? g_cert->pbCertEncoded : NULL;
    out->len = g_cert ? g_cert->cbCertEncoded : 0;
}

static int64_t filetime_100ns(FILETIME ft) {
    // 100-ns intervals since 1601-01-01 -> since 1970-01-01.
    return (int64_t)(((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000LL;
}

uint32_t csp_list_certs(csp_cert_info *out, uint32_t cap, uint32_t *count) {
    HCERTSTORE store;
    PCCERT_CONTEXT cert = NULL;
    uint32_t n = 0;

    *count = 0;
    store = CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0,
                          CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG, "MY");
    if (!store) return last_error();

    while ((cert = CertEnumCertificatesInStore(store, cert)) != NULL) {
        if (n < cap) {
            csp_cert_info *info = &out[n];
            DWORD len = sizeof(info->sha1);
            memset(info, 0, sizeof(*info));
            CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, info->sha1, &len);
            CertGetNameStringA(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL,
                               info->subject, sizeof(info->subject));
            info->not_before = filetime_100ns(cert->pCertInfo->NotBefore);
            info->not_after = filetime_100ns(cert->pCertInfo->NotAfter);
        }
        n++;
    }
    CertCloseStore(store, 0);
    *count = n;
    return 0;
}

void csp_cert_validity(int64_t *not_before, int64_t *not_after) {
    *not_before = g_cert ? filetime_100ns(g_cert->pCertInfo->NotBefore) : 0;
    *not_after = g_cert ? filetime_100ns(g_cert->pCertInfo->NotAfter) : 0;
}

uint32_t csp_sign_detached(const uint8_t *data, uint32_t len, int is_hash, csp_buf *out) {
    CRYPT_SIGN_MESSAGE_PARA sign_para;
    CADES_SIGN_PARA cades_para;
    CADES_SIGN_MESSAGE_PARA para;
    PCRYPT_DATA_BLOB signed_blob = NULL;
    const BYTE *to_be_signed[1];
    DWORD to_be_signed_len[1];
    CRYPT_ATTRIBUTE signing_time_attr;
    CRYPT_ATTR_BLOB signing_time_blob;
    BYTE signing_time[64];
    DWORD signing_time_len = sizeof(signing_time);
    FILETIME now;

    out->data = NULL;
    out->len = 0;
    if (is_hash && len != g_hash_len) return (uint32_t)E_INVALIDARG;

    // signingTime authenticated attribute, like cryptcp adds.
    GetSystemTimeAsFileTime(&now);
    if (!CryptEncodeObject(ENCODING, szOID_RSA_signingTime, &now, signing_time, &signing_time_len))
        return last_error();
    signing_time_blob.cbData = signing_time_len;
    signing_time_blob.pbData = signing_time;
    signing_time_attr.pszObjId = szOID_RSA_signingTime;
    signing_time_attr.cValue = 1;
    signing_time_attr.rgValue = &signing_time_blob;

    memset(&sign_para, 0, sizeof(sign_para));
    sign_para.cbSize = sizeof(sign_para);
    sign_para.dwMsgEncodingType = ENCODING;
    sign_para.pSigningCert = g_cert;
    sign_para.HashAlgorithm.pszObjId = g_hash_oid;
    sign_para.cMsgCert = 1;
    sign_para.rgpMsgCert = &g_cert;
    sign_para.cAuthAttr = 1;
    sign_para.rgAuthAttr = &signing_time_attr;

    memset(&cades_para, 0, sizeof(cades_para));
    cades_para.dwSize = sizeof(cades_para);
    cades_para.dwCadesType = CADES_BES;

    memset(&para, 0, sizeof(para));
    para.dwSize = sizeof(para);
    para.pSignMessagePara = &sign_para;
    para.pCadesSignPara = &cades_para;

    to_be_signed[0] = data;
    to_be_signed_len[0] = len;

    if (is_hash) {
        if (!CadesSignHash(&para, data, len, szOID_RSA_data, &signed_blob)) return last_error();
    } else if (!CadesSignMessage(&para, TRUE, 1, to_be_signed, to_be_signed_len, &signed_blob)) {
        return last_error();
    }

    out->data = (uint8_t *)malloc(signed_blob->cbData);
    if (!out->data) {
        CadesFreeBlob(signed_blob);
        return (uint32_t)E_OUTOFMEMORY;
    }
    memcpy(out->data, signed_blob->pbData, signed_blob->cbData);
    out->len = signed_blob->cbData;
    CadesFreeBlob(signed_blob);
    return 0;
}

uint32_t csp_verify_detached(const uint8_t *data, uint32_t len,
                             const uint8_t *sig, uint32_t sig_len,
                             uint32_t *cades_err, uint32_t *status) {
    CRYPT_VERIFY_MESSAGE_PARA verify_para;
    CADES_VERIFICATION_PARA cades_para;
    CADES_VERIFY_MESSAGE_PARA para;
    PCADES_VERIFICATION_INFO info = NULL;
    const BYTE *to_be_signed[1];
    DWORD to_be_signed_len[1];

    *cades_err = 0;
    *status = (uint32_t)-1;

    memset(&verify_para, 0, sizeof(verify_para));
    verify_para.cbSize = sizeof(verify_para);
    verify_para.dwMsgAndCertEncodingType = ENCODING;

    memset(&cades_para, 0, sizeof(cades_para));
    cades_para.dwSize = sizeof(cades_para);
    cades_para.dwCadesType = CADES_BES;

    memset(&para, 0, sizeof(para));
    para.dwSize = sizeof(para);
    para.pVerifyMessagePara = &verify_para;
    para.pCadesVerifyPara = &cades_para;

    to_be_signed[0] = data;
    to_be_signed_len[0] = len;

    // 1. The signature itself, using the certificate from the message,
    //    without building the certificate chain (like "cryptcp -nochain").
    if (!CryptVerifyDetachedMessageSignature(&verify_para, 0, sig, sig_len, 1,
                                             to_be_signed, to_be_signed_len, NULL))
        return last_error();

    // 2. Full CAdES-BES check (certificate chain, signing certificate attribute).
    //    Its result is informational.
    if (!CadesVerifyDetachedMessage(&para, 0, sig, sig_len, 1, to_be_signed, to_be_signed_len, &info))
        *cades_err = last_error();
    *status = info ? info->dwStatus : (uint32_t)-1;
    if (info) CadesFreeVerificationInfo(info);
    return 0;
}

const char *csp_verify_status_text(uint32_t status) {
    switch (status) {
    case CADES_VERIFY_SUCCESS: return "success";
    case CADES_VERIFY_INVALID_REFS_AND_VALUES: return "invalid refs and values";
    case CADES_VERIFY_SIGNER_NOT_FOUND: return "signer certificate not found";
    case CADES_VERIFY_NO_VALID_SIGNATURE_TIMESTAMP: return "no valid signature timestamp";
    case CADES_VERIFY_REFS_AND_VALUES_NO_MATCH: return "refs and values do not match";
    case CADES_VERIFY_NO_CHAIN: return "certificate chain is not verified";
    case CADES_VERIFY_END_CERT_REVOCATION: return "signer certificate revocation status is unknown or revoked";
    case CADES_VERIFY_CHAIN_CERT_REVOCATION: return "chain certificate revocation status is unknown or revoked";
    case CADES_VERIFY_BAD_SIGNATURE: return "invalid signature";
    case CADES_VERIFY_NO_VALID_CADES_C_TIMESTAMP: return "no valid CAdES-C timestamp";
    case CADES_VERIFY_BAD_POLICY: return "bad signature policy";
    case CADES_VERIFY_UNSUPPORTED_ATTRIBUTE: return "unsupported attribute";
    case CADES_VERIFY_FAILED_POLICY: return "signature policy check failed";
    case CADES_VERIFY_ECONTENTTYPE_NO_MATCH: return "content type does not match";
    case CADES_VERIFY_NO_VALID_ARCHIVE_TIMESTAMP: return "no valid archive timestamp";
    }
    return "unknown verification status";
}

int csp_verify_status_success(uint32_t status) {
    return status == CADES_VERIFY_SUCCESS;
}

static uint32_t hash_with(HCRYPTPROV prov, ALG_ID alg, const uint8_t *data, uint32_t len,
                          HCRYPTHASH *hash) {
    if (!CryptCreateHash(prov, alg, 0, 0, hash)) return last_error();
    if (!CryptHashData(*hash, data, len, 0)) {
        uint32_t err = last_error();
        CryptDestroyHash(*hash);
        return err;
    }
    return 0;
}

uint32_t csp_hash(int bits, const uint8_t *data, uint32_t len,
                  uint8_t *out, uint32_t *out_len) {
    HCRYPTHASH hash = 0;
    HCRYPTPROV prov = bits == 512 ? g_hash_prov_512 : g_hash_prov_256;
    ALG_ID alg = bits == 512 ? CALG_GR3411_2012_512 : CALG_GR3411_2012_256;
    DWORD n = *out_len;
    uint32_t err;

    if ((err = hash_with(prov, alg, data, len, &hash)) != 0) return err;
    if (!CryptGetHashParam(hash, HP_HASHVAL, out, &n, 0)) err = last_error();
    CryptDestroyHash(hash);
    *out_len = n;
    return err;
}

uint32_t csp_sign_raw(const uint8_t *data, uint32_t len, int is_hash,
                      uint8_t *out, uint32_t *out_len) {
    HCRYPTHASH hash = 0;
    DWORD n = *out_len;
    uint32_t err;
    DWORD i;

    if (is_hash && len != g_hash_len) return (uint32_t)E_INVALIDARG;
    if (is_hash) {
        if (!CryptCreateHash(g_raw_prov, g_hash_alg, 0, 0, &hash)) return last_error();
        if (!CryptSetHashParam(hash, HP_HASHVAL, data, 0)) {
            err = last_error();
            CryptDestroyHash(hash);
            return err;
        }
    } else if ((err = hash_with(g_raw_prov, g_hash_alg, data, len, &hash)) != 0) {
        return err;
    }
    if (!CryptSignHashA(hash, g_raw_key_spec, NULL, 0, out, &n)) err = last_error();
    CryptDestroyHash(hash);
    if (err) return err;

    // CryptoAPI returns the signature little-endian; GOST R 34.10 is big-endian.
    for (i = 0; i < n / 2; i++) {
        uint8_t t = out[i];
        out[i] = out[n - 1 - i];
        out[n - 1 - i] = t;
    }
    *out_len = n;
    return 0;
}

void csp_free(csp_buf *buf) {
    free(buf->data);
    buf->data = NULL;
    buf->len = 0;
}
