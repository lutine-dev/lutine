# Cross-compiles on the build machine, so multi-arch builds need no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder

WORKDIR /src

ARG VERSION=0.1.0-dev
ARG TARGETOS
ARG TARGETARCH

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/lutine ./cmd/lutine

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

LABEL org.opencontainers.image.title="lutine" \
      org.opencontainers.image.description="Runner-agnostic OpenTofu/Terraform Plan Review & Risk CLI" \
      org.opencontainers.image.source="https://github.com/lutine-dev/lutine" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/lutine /lutine

USER nonroot:nonroot

ENTRYPOINT ["/lutine"]
