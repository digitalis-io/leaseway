.PHONY: ui build test bdd clean

# Build the web app, then the binary with it embedded.
ui:
	cd web && pnpm install --frozen-lockfile && pnpm build

build: ui
	go build -tags ui -o bin/leaseway ./cmd/leaseway

test:
	go test -race ./...

bdd:
	go test -race -count=1 -tags bdd ./tests/bdd/...

clean:
	rm -rf bin web/dist
