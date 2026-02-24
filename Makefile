VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_DATE ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
IMAGE_NAME ?= filastudio/laravel-vigil-scanner

LDFLAGS := -w -s \
	-X github.com/filastudio/laravel-vigil-scanner/cmd.Version=$(VERSION) \
	-X github.com/filastudio/laravel-vigil-scanner/cmd.Commit=$(COMMIT) \
	-X github.com/filastudio/laravel-vigil-scanner/cmd.BuildDate=$(BUILD_DATE)

.PHONY: all build install clean test docker-build docker-push docker-run

## Build the binary
build:
	go build -ldflags="$(LDFLAGS)" -o vigil .

## Install to GOPATH/bin
install:
	go install -ldflags="$(LDFLAGS)" .

## Run tests
test:
	go test ./...

## Clean build artifacts
clean:
	rm -f vigil vigil-report.* reports/

## Build Docker image
docker-build:
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		-t $(IMAGE_NAME):$(VERSION) \
		-t $(IMAGE_NAME):latest \
		.

## Push Docker image to DockerHub
docker-push: docker-build
	docker push $(IMAGE_NAME):$(VERSION)
	docker push $(IMAGE_NAME):latest

## Run a scan using Docker (set PROJECT_PATH to your Laravel project)
docker-run:
	docker run --rm \
		-v "$(PROJECT_PATH):/app:ro" \
		$(IMAGE_NAME):latest \
		scan . $(ARGS)

## Build multi-platform Docker image and push
docker-buildx:
	docker buildx build \
		--platform linux/amd64,linux/arm64 \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		-t $(IMAGE_NAME):$(VERSION) \
		-t $(IMAGE_NAME):latest \
		--push \
		.

## Show help
help:
	@echo "Laravel Vigil — Makefile targets:"
	@echo ""
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## /  /'
	@echo ""
	@echo "Variables:"
	@echo "  VERSION     = $(VERSION)"
	@echo "  IMAGE_NAME  = $(IMAGE_NAME)"
