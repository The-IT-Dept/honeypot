export GOFLAGS ?= -p=4
VERSION       ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GOLANGCI_LINT ?= go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
PKGS          ?= ./...
FUZZTIME      ?= 10s
.PHONY: build test lint fuzz run image

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '-s -w -X main.version=$(VERSION)' -o bin/honeypot ./cmd/honeypot

# The dashboard's terminal is JavaScript; its tests need node 22 or later.
test:
	go test -race -timeout 20m $(PKGS)
	go test -run 'TestRepeatedTokens|TestMatchesUbuntu' ./internal/cmds/core ./test/conformance
	node --test internal/admin/static/term.test.mjs

lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
	$(GOLANGCI_LINT) run ./...

# Every fuzz target there is, one after another.
fuzz:
	@grep -rlE '^func Fuzz' --include='*_test.go' . | while read -r f; do \
	  for t in $$(sed -nE 's/^func (Fuzz[A-Za-z0-9_]*).*/\1/p' "$$f"); do \
	    echo "$$(dirname "$$f") $$t"; \
	    go test -run '^$$' -fuzz "^$$t\$$" -fuzztime $(FUZZTIME) "./$$(dirname "$$f")" || exit 1; \
	  done; \
	done

# On high ports of this machine only, with its state in ./state.
run: build
	mkdir -p state
	bin/honeypot run -config deploy/try.yaml

image:
	docker buildx build --build-arg VERSION=$(VERSION) -t honeypot:dev --load .
