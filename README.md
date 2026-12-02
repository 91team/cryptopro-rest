Signing, verification and hashing are done in-process through CryptoPro CSP
CryptoAPI and CAdES SDK (`libcades`) via cgo — no `cryptcp`/`csptest` calls and no temporary files.

## Build

Put CryptoPro CSP 5.0 distributions into `dist/` (not stored in git):
`dist/linux-amd64_deb.tgz` and/or `dist/linux-arm64_deb.tgz`.
The image is based on `debian:bookworm-slim`; CSP is installed from the archive matching the target architecture.

`docker build -t registry.91.team/cryptopro/rest:latest .`

`docker build --platform linux/amd64 -t registry.91.team/cryptopro/rest:latest .` (from an arm64 machine)

The service itself builds only inside the image (it needs CryptoPro headers and libraries);
the image build also runs `go vet` and `go test`.

## Project layout

- `cmd/signer` — entry point: reads the config, opens the key, starts the HTTP server
- `internal/config` — settings from environment variables
- `internal/csp` — CryptoPro CSP / CAdES SDK bindings (cgo, `csp.c`)
- `internal/api` — HTTP handlers and OpenAPI spec (`openapi.yaml`)

API handler tests use a fake signer and run without CryptoPro:

`CGO_ENABLED=0 go test ./internal/api`

## Run

```
docker run --rm -it -p "3001:3000" -v "$(pwd)/keys:/var/opt/cprocsp/keys/root" \
    -e "KEY_PASSWORD=12345678" \
    -e "KEY_THUMBPRINT=05067bc2dafbc8fdd0e729567bbdfb140096281f" \
    -e CONTAINER="\\.\HDIMAGE\1027810256355" \
    -e "LICENSE_KEY=40406-A0000-0219M-Q778D-1Y222" \
    -e "API_KEY=c042ee2fa0f5bd5a3bceeae6f5cd8de066d6d9b9fd7" \
    registry.91.team/cryptopro/rest:latest
```

- CONTROL_KEY_TIME_VALIDITY=0 disables the CryptoPro check of the key and certificate validity period
  (`ControlKeyTimeValidity`), so expired test keys can still sign. Do not set it in production
- CONTAINER must be ASCII: the service cannot open a container by a Cyrillic name. Use the unique name
  from `certmgr -list` ("Container" row, e.g. `HDIMAGE\\kf\6F77`) instead
- KEY_THUMBPRINT can be obtained from `certmgr -list` command output("SHA1 Hash" row)
- CONTAINER can be obtained from `csptest -keys -enum_cont -fqcn` command. It is used for `raw` signatures
  in `/v1/sign` (ESIA, exchange key); if not set, the key of the KEY_THUMBPRINT certificate is used
- On start the certificates from key containers are installed into the "My" store and listed in stdout
  (thumbprint, validity period, subject), then the service opens
  the KEY_THUMBPRINT certificate and checks the key and password. A wrong thumbprint or password stops the service
  with an error.
## Push to registry

`docker push registry.91.team/cryptopro/rest:latest`

`helm package ./chart`

## API

Interactive documentation (Swagger UI): `http://localhost:3001/docs/`, OpenAPI spec: `/docs/openapi.yaml`.

All binary values are base64 in JSON. `/v1/*` endpoints require `Authorization: Bearer <API_KEY>`.

| Endpoint | |
|---|---|
| `GET /v1/certificate` | signing certificate, thumbprint, key size and validity period (`valid_from`, `valid_to`) |
| `POST /v1/hash` | `{"data", "algorithm": "GR3411_2012_256" \| "GR3411_2012_512"}` → `{"hash"}` |
| `POST /v1/sign` | `{"data" \| "digest", "format": "cades-bes" \| "raw"}` → `{"signature"}` |
| `POST /v1/verify` | `{"data", "signature"}` → `{"valid", "warning"?, "error"?}` |
| `GET /health` | health check, no auth |

```
curl -H 'Authorization: Bearer c042ee2fa0f5bd5a3bceeae6f5cd8de066d6d9b9fd7' \
    -d '{"data": "ZGF0YSBmb3Igc2lnbmluZw==", "format": "cades-bes"}' http://localhost:3001/v1/sign
```

- `cades-bes` — detached CAdES-BES signature (DER).
- `raw` — raw GOST R 34.10-2012 signature in the standard (big-endian) byte order; for ESIA encode it
  as base64url.
- `digest` instead of `data` signs a hash from `/v1/hash` (the hash size must match the key, see
  `/v1/certificate`), so large documents need not be sent.
- `/v1/verify` returns `{"valid": true}` when the signature matches the data and the certificate inside it.
  If the full CAdES-BES check fails (e.g. the CA is not in the trusted roots), `warning` explains why.
  A non-matching signature is `{"valid": false, "error": {...}}` with HTTP 200.
- Errors: `{"error": {"code": "...", "message": "..."}}` — `code` is a CryptoAPI code (`0x8010006B`) for
  CryptoPro errors (HTTP 500), otherwise `invalid_request` (400), `unauthorized` (401), `not_found` (404),
  `method_not_allowed` (405).

## Kubernetes deployment

`kubectl create ns csp`
`kubectl apply -f secret.yaml -n csp`
`kubectl apply -f deployment.yaml -n csp`
