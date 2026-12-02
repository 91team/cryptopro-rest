# syntax=docker/dockerfile:1

# CryptoPro CSP distribution for the target architecture:
# dist/linux-amd64_deb.tgz or dist/linux-arm64_deb.tgz
FROM debian:bookworm-slim AS dist
ARG TARGETARCH
COPY dist/linux-${TARGETARCH}_deb.tgz /tmp/csp.tgz
RUN mkdir /dist && tar -xzf /tmp/csp.tgz -C /dist --strip-components=1


# Debian + CryptoPro CSP + CAdES SDK runtime (libcades).
FROM debian:bookworm-slim AS cryptopro
RUN --mount=type=bind,from=dist,source=/dist,target=/dist,rw \
  cd /dist && \
  ./install.sh && \
  dpkg -i cprocsp-pki-cades-64_*.deb && \
  for f in /opt/cprocsp/bin/*/* /opt/cprocsp/sbin/*/*; do ln -s "$f" /usr/local/bin/; done


FROM cryptopro AS builder
COPY --from=golang:1.23-bookworm /usr/local/go /usr/local/go
RUN apt-get update -qq && \
  apt-get install -y --no-install-recommends ca-certificates gcc libc6-dev && \
  rm -rf /var/lib/apt/lists/*
# CryptoAPI headers
RUN --mount=type=bind,from=dist,source=/dist,target=/dist \
  dpkg -i /dist/lsb-cprocsp-devel_*.deb
WORKDIR /src
COPY go.mod go.sum ./
RUN /usr/local/go/bin/go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN /usr/local/go/bin/go vet ./... && \
  /usr/local/go/bin/go test ./... && \
  /usr/local/go/bin/go build -o /signer ./cmd/signer


FROM cryptopro
WORKDIR /opt/app
COPY entrypoint.sh /entrypoint.sh
COPY --from=builder /signer ./
VOLUME /var/opt/cprocsp/keys
EXPOSE 3000
ENTRYPOINT ["/entrypoint.sh"]
CMD ["./signer"]
