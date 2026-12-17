BIN     := bin/jitterbug
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test lint demo docker clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/jitterbug

test:
	go test -race ./...

lint:
	golangci-lint run ./...

demo: build
	$(BIN) serve -demo

docker:
	docker build --build-arg VERSION=$(VERSION) -t jitterbug:$(VERSION) .

clean:
	rm -rf bin dist
