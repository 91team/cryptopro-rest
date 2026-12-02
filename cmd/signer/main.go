// Command signer is an HTTP service for signing, verifying and hashing data
// with CryptoPro CSP.
package main

import (
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/91team/cryptopro-rest/internal/api"
	"github.com/91team/cryptopro-rest/internal/config"
	"github.com/91team/cryptopro-rest/internal/csp"
)

func main() {
	cfg := config.FromEnv()

	// Before opening the key, so the list helps to pick KEY_THUMBPRINT
	// when it is wrong.
	printCerts(cfg.KeyThumbprint)

	signer, err := csp.Init(cfg.KeyThumbprint, cfg.KeyPassword, cfg.Container)
	if err != nil {
		log.Fatalf("CryptoPro init failed (KEY_THUMBPRINT=%q): %v", cfg.KeyThumbprint, err)
	}
	// Fail fast on a wrong PIN or broken key instead of on the first request.
	if _, err := signer.SignCAdES([]byte("self-check"), false); err != nil {
		log.Fatalf("CryptoPro self-check CAdES signing failed: %v", err)
	}
	if _, err := signer.SignRaw([]byte("self-check"), false); err != nil {
		log.Fatalf("CryptoPro self-check raw signing failed (CONTAINER=%q): %v", cfg.Container, err)
	}
	if certHash, err := signer.Hash(signer.KeyBits(), signer.Cert()); err == nil {
		log.Printf("Certificate hash(GR3411_2012_%d): %s", signer.KeyBits(), strings.ToUpper(hex.EncodeToString(certHash)))
	}

	log.Printf("Signer server started on port: %v", cfg.Port)
	log.Fatal(http.ListenAndServe(":"+cfg.Port, api.New(signer, cfg.APIKey).Handler()))
}

// printCerts writes the certificates of the "My" store to stdout.
func printCerts(keyThumbprint string) {
	certs, err := csp.ListCerts()
	if err != nil {
		log.Printf("Listing certificates failed: %v", err)
		return
	}
	fmt.Printf("Certificates in the \"My\" store: %d\n", len(certs))
	now := time.Now()
	for _, c := range certs {
		var marks []string
		if strings.EqualFold(c.Thumbprint, keyThumbprint) {
			marks = append(marks, "KEY_THUMBPRINT")
		}
		if now.After(c.NotAfter) {
			marks = append(marks, "EXPIRED")
		} else if now.Before(c.NotBefore) {
			marks = append(marks, "NOT YET VALID")
		}
		line := fmt.Sprintf("  %s  %s .. %s  %s", c.Thumbprint,
			c.NotBefore.Format(time.RFC3339), c.NotAfter.Format(time.RFC3339), c.Subject)
		if len(marks) > 0 {
			line += "  [" + strings.Join(marks, ", ") + "]"
		}
		fmt.Println(line)
	}
}
