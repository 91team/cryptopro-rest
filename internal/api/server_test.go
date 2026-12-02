package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/91team/cryptopro-rest/internal/csp"
)

const testKey = "secret"

type call struct {
	op       string
	input    []byte
	isDigest bool
	bits     int
}

type fakeSigner struct {
	last   call
	result csp.VerifyResult
	err    error
}

func (f *fakeSigner) KeyBits() int       { return 256 }
func (f *fakeSigner) DigestSize() int    { return 32 }
func (f *fakeSigner) Thumbprint() string { return "abcd" }
func (f *fakeSigner) Cert() []byte       { return []byte{0x30, 0x01} }
func (f *fakeSigner) Validity() (time.Time, time.Time) {
	return time.Date(2026, 11, 30, 12, 50, 47, 0, time.UTC), time.Date(2030, 11, 1, 12, 50, 47, 0, time.UTC)
}

func (f *fakeSigner) Hash(bits int, data []byte) ([]byte, error) {
	f.last = call{op: "hash", input: data, bits: bits}
	return []byte{0xab, 0xcd}, f.err
}

func (f *fakeSigner) SignCAdES(input []byte, isDigest bool) ([]byte, error) {
	f.last = call{op: "cades", input: input, isDigest: isDigest}
	return []byte{1}, f.err
}

func (f *fakeSigner) SignRaw(input []byte, isDigest bool) ([]byte, error) {
	f.last = call{op: "raw", input: input, isDigest: isDigest}
	return []byte{2}, f.err
}

func (f *fakeSigner) VerifyDetached(data, signature []byte) csp.VerifyResult {
	f.last = call{op: "verify", input: append(append([]byte{}, data...), signature...)}
	return f.result
}

func do(t *testing.T, s Signer, method, path, body string, auth bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth {
		req.Header.Set("Authorization", "Bearer "+testKey)
	}
	rec := httptest.NewRecorder()
	New(s, testKey).Handler().ServeHTTP(rec, req)
	return rec
}

func decodeBody[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type %q, body %q", ct, rec.Body.String())
	}
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return v
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	return decodeBody[errorResponse](t, rec).Error.Code
}

func TestPublicEndpoints(t *testing.T) {
	if rec := do(t, &fakeSigner{}, http.MethodGet, "/health", "", false); rec.Code != http.StatusOK {
		t.Errorf("health: %d", rec.Code)
	}
	rec := do(t, &fakeSigner{}, http.MethodGet, "/docs/openapi.yaml", "", false)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), "openapi: 3") {
		t.Errorf("spec: %d", rec.Code)
	}
	rec = do(t, &fakeSigner{}, http.MethodGet, "/docs/", "", false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/docs/openapi.yaml") {
		t.Errorf("docs: %d %q", rec.Code, rec.Body.String())
	}
}

func TestRoutingErrors(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		auth         bool
		status       int
		code         string
	}{
		{http.MethodPost, "/v1/sign", false, 401, "unauthorized"},
		{http.MethodGet, "/v1/certificate", false, 401, "unauthorized"},
		{http.MethodGet, "/v1/sign", true, 405, "method_not_allowed"},
		{http.MethodPost, "/v1/certificate", true, 405, "method_not_allowed"},
		{http.MethodPost, "/api/sign", true, 404, "not_found"},
	} {
		rec := do(t, &fakeSigner{}, tc.method, tc.path, "{}", tc.auth)
		if rec.Code != tc.status || errorCode(t, rec) != tc.code {
			t.Errorf("%s %s: %d %q", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestCertificate(t *testing.T) {
	rec := do(t, &fakeSigner{}, http.MethodGet, "/v1/certificate", "", true)
	if rec.Body.String() != `{"certificate":"MAE=","thumbprint":"abcd","key_bits":256,`+
		`"valid_from":"2026-11-30T12:50:47Z","valid_to":"2030-11-01T12:50:47Z"}`+"\n" {
		t.Fatalf("got %q", rec.Body.String())
	}
}

func TestHash(t *testing.T) {
	f := &fakeSigner{}
	rec := do(t, f, http.MethodPost, "/v1/hash", `{"data":"ZGF0YQ==","algorithm":"GR3411_2012_512"}`, true)
	if decodeBody[hashResponse](t, rec).Hash == nil || f.last.bits != 512 || string(f.last.input) != "data" {
		t.Fatalf("got %q %+v", rec.Body.String(), f.last)
	}
	if rec.Body.String() != `{"hash":"q80="}`+"\n" {
		t.Fatalf("got %q", rec.Body.String())
	}
	// Empty data is allowed.
	if rec := do(t, f, http.MethodPost, "/v1/hash", `{"data":"","algorithm":"GR3411_2012_256"}`, true); rec.Code != 200 {
		t.Fatalf("empty data: %d", rec.Code)
	}
}

func TestSign(t *testing.T) {
	digest := `"` + strings.Repeat("A", 43) + `="` // 32 zero bytes
	for _, tc := range []struct {
		body string
		want call
	}{
		{`{"data":"ZGF0YQ==","format":"cades-bes"}`, call{op: "cades", input: []byte("data")}},
		{`{"data":"ZGF0YQ==","format":"raw"}`, call{op: "raw", input: []byte("data")}},
		{`{"digest":` + digest + `,"format":"cades-bes"}`, call{op: "cades", input: make([]byte, 32), isDigest: true}},
		{`{"digest":` + digest + `,"format":"raw"}`, call{op: "raw", input: make([]byte, 32), isDigest: true}},
	} {
		f := &fakeSigner{}
		rec := do(t, f, http.MethodPost, "/v1/sign", tc.body, true)
		if rec.Code != 200 || f.last.op != tc.want.op || f.last.isDigest != tc.want.isDigest || !bytes.Equal(f.last.input, tc.want.input) {
			t.Errorf("%s: %d %q %+v", tc.body, rec.Code, rec.Body.String(), f.last)
		}
	}
}

func TestSignCryptoError(t *testing.T) {
	rec := do(t, &fakeSigner{err: csp.Error(0x8010006B)}, http.MethodPost, "/v1/sign", `{"data":"","format":"raw"}`, true)
	e := decodeBody[errorResponse](t, rec).Error
	if rec.Code != 500 || e.Code != "0x8010006B" || e.Message != "wrong PIN" {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
}

func TestVerify(t *testing.T) {
	f := &fakeSigner{result: csp.VerifyResult{Valid: true, Warning: "w"}}
	rec := do(t, f, http.MethodPost, "/v1/verify", `{"data":"ZGF0YQ==","signature":"AQID"}`, true)
	resp := decodeBody[verifyResponse](t, rec)
	if !resp.Valid || resp.Warning != "w" || resp.Error != nil || string(f.last.input) != "data\x01\x02\x03" {
		t.Fatalf("got %q %+v", rec.Body.String(), f.last)
	}

	f = &fakeSigner{result: csp.VerifyResult{Err: csp.Error(0x80090006)}}
	rec = do(t, f, http.MethodPost, "/v1/verify", `{"data":"","signature":"AQID"}`, true)
	if rec.Code != 200 || rec.Body.String() != `{"valid":false,"error":{"code":"0x80090006","message":"invalid signature"}}`+"\n" {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}

	f = &fakeSigner{result: csp.VerifyResult{Err: errors.New("boom")}}
	rec = do(t, f, http.MethodPost, "/v1/verify", `{"data":"","signature":"AQID"}`, true)
	if resp := decodeBody[verifyResponse](t, rec); resp.Error == nil || resp.Error.Code != "internal_error" {
		t.Fatalf("got %q", rec.Body.String())
	}
}

func TestInvalidRequests(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{"/v1/hash", `not json`},
		{"/v1/hash", `{"data":"ZGF0YQ=="}`},
		{"/v1/hash", `{"algorithm":"GR3411_2012_256"}`},
		{"/v1/hash", `{"data":"ZGF0YQ==","algorithm":"md5"}`},
		{"/v1/hash", `{"data":"%%","algorithm":"GR3411_2012_256"}`},
		{"/v1/sign", `{"data":"ZGF0YQ==","format":"pdf"}`},
		{"/v1/sign", `{"data":"ZGF0YQ=="}`},
		{"/v1/sign", `{"format":"raw"}`},
		{"/v1/sign", `{"data":"ZGF0YQ==","digest":"ZGF0YQ==","format":"raw"}`},
		{"/v1/sign", `{"digest":"ZGF0YQ==","format":"raw"}`},
		{"/v1/sign", `{"data":"ZGF0YQ==","format":"raw","extra":1}`},
		{"/v1/verify", `{"data":"ZGF0YQ=="}`},
		{"/v1/verify", `{"signature":"AQID"}`},
	} {
		rec := do(t, &fakeSigner{}, http.MethodPost, tc.path, tc.body, true)
		if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "invalid_request" {
			t.Errorf("%s %s: %d %q", tc.path, tc.body, rec.Code, rec.Body.String())
		}
	}
}
