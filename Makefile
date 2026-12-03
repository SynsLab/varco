.PHONY: build test test-cover test-race fmt vet clean docker-build

BIN_DIR ?= bin
GO ?= go

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/varco ./cmd/varco
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/varco-relay ./cmd/varco-relay

test:
	$(GO) test -v ./...

test-cover:
	$(GO) test -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -n 1
	@rm -f coverage.out

test-race:
	CGO_ENABLED=1 $(GO) test -race -v ./...

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

clean:
	rm -rf $(BIN_DIR)

docker-build:
	docker build -f deploy/docker/Dockerfile -t varco:dev .
