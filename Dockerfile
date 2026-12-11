# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ldap-radius ./cmd/ldap-radius

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/ldap-radius /usr/local/bin/ldap-radius
# config.yaml in the working directory is picked up automatically (optional).
WORKDIR /etc/ldap-radius
EXPOSE 1812/udp 9812/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/ldap-radius", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/ldap-radius"]
