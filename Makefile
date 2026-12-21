.PHONY: build test lint vuln fuzz fixtures demo-gif format clean

BINARY_NAME=saysno
FUZZTIME ?= 10s

build:
	CGO_ENABLED=0 go build -o $(BINARY_NAME) .

test:
	go test -race -cover ./...

lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
	golangci-lint run ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# One short run per fuzz target, as CI does.
fuzz:
	go test -run='^$$' -fuzz='^FuzzDecode$$' -fuzztime=$(FUZZTIME) ./internal/token
	go test -run='^$$' -fuzz='^FuzzParse$$' -fuzztime=$(FUZZTIME) ./internal/awspolicy
	go test -run='^$$' -fuzz='^FuzzParseExpression$$' -fuzztime=$(FUZZTIME) ./internal/azurefic
	go test -run='^$$' -fuzz='^FuzzMatch$$' -fuzztime=$(FUZZTIME) ./internal/glob
	go test -run='^$$' -fuzz='^FuzzClassify$$' -fuzztime=$(FUZZTIME) ./internal/preflight

# Regenerates testdata/tokens, testdata/jwks.json and testdata/golden.
fixtures:
	go test ./internal/cli -run 'TestFixtureFiles|TestGolden' -update

# Re-renders demo/demo-dark.gif and demo/demo-light.gif for the README.
# Needs vhs v0.12.1; see demo/render.sh.
demo-gif:
	demo/render.sh

format:
	gofmt -w .
	go mod tidy

clean:
	go clean
	rm -f $(BINARY_NAME)
