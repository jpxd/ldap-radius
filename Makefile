VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
IMAGE   ?= ghcr.io/jpxd/ldap-radius
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test lint vuln docker integration clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o ldap-radius ./cmd/ldap-radius

test:
	go test -race ./...

lint:
	go vet ./...
	golangci-lint run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

docker:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .

integration:
	test/integration/run.sh

clean:
	rm -rf ldap-radius dist coverage.out
