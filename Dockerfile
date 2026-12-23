# Cross-compiles on the build machine, so multi-arch builds need no emulation.
FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS builder

WORKDIR /src

ARG VERSION=0.1.0-dev
ARG TARGETOS
ARG TARGETARCH

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Releases pass the tag name; drop its "v" so the image and the archives print the same version.
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION#v}" \
    -o /out/lutine ./cmd/lutine

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

LABEL org.opencontainers.image.title="lutine" \
      org.opencontainers.image.description="Runner-agnostic OpenTofu/Terraform Plan Review & Risk CLI" \
      org.opencontainers.image.source="https://github.com/lutine-dev/lutine" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/lutine /lutine

USER nonroot:nonroot

ENTRYPOINT ["/lutine"]
