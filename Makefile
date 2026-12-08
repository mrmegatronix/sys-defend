APP     := sys-defend
PKG     := ./cmd/sys-defend
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.2.0)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X github.com/mrmegatronix/sys-defend/internal/engine.ToolVersion=$(VERSION) \
	-X github.com/mrmegatronix/sys-defend/internal/engine.Commit=$(COMMIT) \
	-X github.com/mrmegatronix/sys-defend/internal/engine.BuildDate=$(DATE)

.PHONY: build build-all test vet clean auto-commit

auto-commit:
	bash scripts/auto-commit.sh

build:
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o dist/$(APP) $(PKG)

build-all:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o dist/$(APP)-linux-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o dist/$(APP)-linux-arm64 $(PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o dist/$(APP)-windows-amd64.exe $(PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o dist/$(APP)-windows-arm64.exe $(PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-H=windowsgui $(LDFLAGS)" -o dist/$(APP)-app-windows-amd64.exe $(PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="-H=windowsgui $(LDFLAGS)" -o dist/$(APP)-app-windows-arm64.exe $(PKG)

test:
	go test -race -cover ./...

vet:
	go vet ./...

clean:
	rm -rf dist
