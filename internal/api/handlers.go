package api

import (
	"fmt"
	"log"
	"net/http"
	"time"
)

// Hash algorithms (GOST R 34.11-2012).
var hashAlgBits = map[string]int{
	"GR3411_2012_256": 256,
	"GR3411_2012_512": 512,
}

// Signature formats.
const (
	formatCAdESBES = "cades-bes" // detached CAdES-BES (CMS, DER)
	formatRaw      = "raw"       // raw GOST R 34.10-2012 signature, big-endian
)

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type certificateResponse struct {
	Certificate []byte    `json:"certificate"`
	Thumbprint  string    `json:"thumbprint"`
	KeyBits     int       `json:"key_bits"`
	ValidFrom   time.Time `json:"valid_from"`
	ValidTo     time.Time `json:"valid_to"`
}

func (s *Server) certificate(w http.ResponseWriter, r *http.Request) {
	validFrom, validTo := s.signer.Validity()
	writeJSON(w, http.StatusOK, certificateResponse{
		Certificate: s.signer.Cert(),
		Thumbprint:  s.signer.Thumbprint(),
		KeyBits:     s.signer.KeyBits(),
		ValidFrom:   validFrom,
		ValidTo:     validTo,
	})
}

type hashRequest struct {
	Data      []byte `json:"data"`
	Algorithm string `json:"algorithm"`
}

type hashResponse struct {
	Hash []byte `json:"hash"`
}

func (s *Server) hash(w http.ResponseWriter, r *http.Request) {
	var req hashRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Data == nil {
		badRequest(w, "data is required")
		return
	}
	bits, ok := hashAlgBits[req.Algorithm]
	if !ok {
		badRequest(w, "algorithm must be GR3411_2012_256 or GR3411_2012_512")
		return
	}
	hash, err := s.signer.Hash(bits, req.Data)
	if err != nil {
		cryptoError(w, "hash", err)
		return
	}
	writeJSON(w, http.StatusOK, hashResponse{Hash: hash})
}

type signRequest struct {
	Data   []byte `json:"data"`
	Digest []byte `json:"digest"`
	Format string `json:"format"`
}

type signResponse struct {
	Signature []byte `json:"signature"`
}

func (s *Server) sign(w http.ResponseWriter, r *http.Request) {
	var req signRequest
	if !decode(w, r, &req) {
		return
	}
	if (req.Data == nil) == (req.Digest == nil) {
		badRequest(w, "exactly one of data or digest is required")
		return
	}
	input, isDigest := req.Data, false
	if req.Digest != nil {
		input, isDigest = req.Digest, true
		if len(input) != s.signer.DigestSize() {
			badRequest(w, fmt.Sprintf("digest must be a GR3411_2012_%d hash (%d bytes), got %d bytes",
				s.signer.KeyBits(), s.signer.DigestSize(), len(input)))
			return
		}
	}

	var signature []byte
	var err error
	switch req.Format {
	case formatCAdESBES:
		signature, err = s.signer.SignCAdES(input, isDigest)
	case formatRaw:
		signature, err = s.signer.SignRaw(input, isDigest)
	default:
		badRequest(w, "format must be cades-bes or raw")
		return
	}
	if err != nil {
		cryptoError(w, "sign", err)
		return
	}
	writeJSON(w, http.StatusOK, signResponse{Signature: signature})
}

type verifyRequest struct {
	Data      []byte `json:"data"`
	Signature []byte `json:"signature"`
}

type verifyResponse struct {
	Valid   bool   `json:"valid"`
	Warning string `json:"warning,omitempty"`
	Error   *Error `json:"error,omitempty"`
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	var req verifyRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Data == nil {
		badRequest(w, "data is required")
		return
	}
	if len(req.Signature) == 0 {
		badRequest(w, "signature is required")
		return
	}
	result := s.signer.VerifyDetached(req.Data, req.Signature)
	resp := verifyResponse{Valid: result.Valid, Warning: result.Warning}
	if result.Err != nil {
		log.Printf("Signature verification failed: %v", result.Err)
		e := toError(result.Err)
		resp.Error = &e
	}
	writeJSON(w, http.StatusOK, resp)
}
