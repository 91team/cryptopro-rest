// Package api implements the HTTP API of the signing service.
package api

import (
	_ "embed"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/swaggest/swgui/v5emb"

	"github.com/91team/cryptopro-rest/internal/csp"
)

//go:embed openapi.yaml
var openAPISpec []byte

// Signer is the cryptographic backend (implemented by *csp.Signer).
type Signer interface {
	KeyBits() int
	DigestSize() int
	Thumbprint() string
	Cert() []byte
	Validity() (notBefore, notAfter time.Time)
	Hash(bits int, data []byte) ([]byte, error)
	SignCAdES(input []byte, isDigest bool) ([]byte, error)
	SignRaw(input []byte, isDigest bool) ([]byte, error)
	VerifyDetached(data, signature []byte) csp.VerifyResult
}

type Server struct {
	signer Signer
	apiKey string
}

func New(signer Signer, apiKey string) *Server {
	return &Server{signer: signer, apiKey: apiKey}
}

// Handler returns the HTTP routes of the service.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", method(http.MethodGet, s.health))
	mux.HandleFunc("/docs/openapi.yaml", method(http.MethodGet, serveSpec))
	mux.Handle("/docs/", v5emb.New("CryptoPro REST", "/docs/openapi.yaml", "/docs/"))

	mux.HandleFunc("/v1/certificate", method(http.MethodGet, s.auth(s.certificate)))
	mux.HandleFunc("/v1/hash", method(http.MethodPost, s.auth(s.hash)))
	mux.HandleFunc("/v1/sign", method(http.MethodPost, s.auth(s.sign)))
	mux.HandleFunc("/v1/verify", method(http.MethodPost, s.auth(s.verify)))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "no such endpoint")
	})
	return mux
}

func serveSpec(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	w.Write(openAPISpec)
}

func method(m string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != m {
			w.Header().Set("Allow", m)
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "use "+m)
			return
		}
		next(w, r)
	}
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+s.apiKey {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing API key")
			return
		}
		next(w, r)
	}
}

// Error is the body of every error response.
type Error struct {
	// Code is a CryptoAPI error code ("0x8010006B") for CryptoPro errors,
	// otherwise one of: invalid_request, unauthorized, not_found, method_not_allowed.
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errorResponse struct {
	Error Error `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorResponse{Error{Code: code, Message: message}})
}

func badRequest(w http.ResponseWriter, message string) {
	writeError(w, http.StatusBadRequest, "invalid_request", message)
}

// toError converts a CryptoPro error into the API error.
func toError(err error) Error {
	var cspErr csp.Error
	if errors.As(err, &cspErr) {
		return Error{Code: cspErr.Code(), Message: cspErr.Text()}
	}
	return Error{Code: "internal_error", Message: err.Error()}
}

func cryptoError(w http.ResponseWriter, op string, err error) {
	log.Printf("%s failed: %v", op, err)
	writeJSON(w, http.StatusInternalServerError, errorResponse{toError(err)})
}

// decode reads a JSON request body. Binary fields are []byte (base64 in JSON).
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		badRequest(w, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}
