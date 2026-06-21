BINARY=probe-go
VERSION=$(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS=-ldflags "-X main.Version=$(VERSION) -s -w"

# Default: build for local platform
.PHONY: build build-all install clean release

build:
	go build $(LDFLAGS) -o $(BINARY) ./cmd/domain-probe

build-all:
	@mkdir -p dist
	@echo "Building for all platforms..."
	GOOS=linux   GOARCH=amd64 go build $(LDFLAGS) -o dist/$(BINARY)-linux-amd64      ./cmd/domain-probe
	GOOS=linux   GOARCH=arm64 go build $(LDFLAGS) -o dist/$(BINARY)-linux-arm64      ./cmd/domain-probe
	GOOS=darwin  GOARCH=amd64 go build $(LDFLAGS) -o dist/$(BINARY)-darwin-amd64     ./cmd/domain-probe
	GOOS=darwin  GOARCH=arm64 go build $(LDFLAGS) -o dist/$(BINARY)-darwin-arm64     ./cmd/domain-probe
	GOOS=windows GOARCH=amd64 go build $(LDFLAGS) -o dist/$(BINARY)-windows-amd64.exe ./cmd/domain-probe
	@echo "\nCreating checksums..."
	@cd dist && sha256sum * > checksums.txt 2>/dev/null || cd dist && shasum -a 256 * > checksums.txt
	@echo "Done. Binaries in ./dist/:"
	@ls -lh dist/

install: build
	mv $(BINARY) ~/.local/bin/

clean:
	go clean
	rm -rf dist/
	rm -f $(BINARY)

release: build-all
	@echo "\nRelease files ready in ./dist/"
	@echo "Tag: $(VERSION)"
