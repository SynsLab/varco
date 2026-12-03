.PHONY: build test fmt vet clean docker-build

BIN_DIR ?= bin
GO ?= go

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/varco ./cmd/varco
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/varco-relay ./cmd/varco-relay

test:
	$(GO) test -v ./...

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

clean:
	rm -rf $(BIN_DIR)

docker-build:
	docker build -f deploy/docker/Dockerfile -t varco:dev .
