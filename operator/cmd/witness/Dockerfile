# Build with operator/ as the context.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS build
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN GOWORK=off go mod download
COPY . ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH GOWORK=off \
    go build -trimpath -ldflags '-s -w -buildid=' -o /out/sekvyr-witness ./cmd/witness
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/sekvyr-witness /sekvyr-witness
USER 65532:65532
ENTRYPOINT ["/sekvyr-witness"]
LABEL org.opencontainers.image.title="Sekvyr witness development profile" \
      org.opencontainers.image.description="Explicit development filesystem journal; not WORM or production-ready" \
      org.opencontainers.image.source="https://github.com/mihsergeev/Sekvyr" \
      org.opencontainers.image.licenses="AGPL-3.0"
