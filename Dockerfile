# syntax=docker/dockerfile:1

FROM golang:1.25-alpine AS builder

WORKDIR /src

ARG VERSION=0.1.0-dev
ARG TARGETOS=linux
ARG TARGETARCH=amd64

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/lutine ./cmd/lutine

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="lutine" \
      org.opencontainers.image.description="Runner-agnostic OpenTofu/Terraform Plan Review & Risk CLI" \
      org.opencontainers.image.source="https://github.com/lutine-dev/lutine" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/lutine /lutine

USER nonroot:nonroot

ENTRYPOINT ["/lutine"]
