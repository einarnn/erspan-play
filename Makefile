GO      ?= go
BIN     := bin/erspan
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet integration clean

build:
	$(GO) build -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/erspan

vet:
	$(GO) vet ./...

test: vet
	$(GO) test ./...

integration:
	./test/integration/run-linux.sh

clean:
	rm -rf bin dist
