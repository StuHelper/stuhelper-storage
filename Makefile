export GOWORK := off

.PHONY: setup generate check-generated check-sdk require-test-dsns check test build
setup:
	LEFTHOOK=0 pnpm install --frozen-lockfile
generate:
	node scripts/generate.mjs
check-generated:
	node scripts/generate.mjs --check
check-sdk:
	pnpm exec tsc --noEmit --strict --target ES2022 --module ESNext --moduleResolution bundler --lib ES2022,DOM sdk/custody-browser.ts media/sdk/upload-request.test.ts contribution/sdk/browser.ts
	pnpm exec tsc --noEmit --strict --noUncheckedIndexedAccess --target ES2022 --module ESNext --moduleResolution bundler --lib ES2022,DOM sdk/capacity.ts
	node --test sdk/custody-browser.test.ts sdk/capacity.test.ts
	node --experimental-transform-types --test contribution/sdk/request-boundary.test.mjs
	node --test contribution/sdk/browser.test.mts
require-test-dsns:
	@: "$${STUHELPER_STORAGE_TEST_DSN:?Set STUHELPER_STORAGE_TEST_DSN to an isolated PostgreSQL test server}"
	@: "$${STUHELPER_MEDIA_TEST_DSN:?Set STUHELPER_MEDIA_TEST_DSN to an isolated PostgreSQL test server}"
	@: "$${STUHELPER_CONTRIBUTION_TEST_DSN:?Set STUHELPER_CONTRIBUTION_TEST_DSN to an isolated PostgreSQL test server}"
check: require-test-dsns check-generated check-sdk
	pnpm exec stuhelper-check repository
	node scripts/check-module.mjs
	pnpm exec stuhelper-check docs
	pnpm exec stuhelper-check standards --gates=go-pgxpool,go-sqlc,go-outbox,go-etag --require-l3-cache --require-outbox
	test -z "$$(gofmt -l .)"
	go vet ./...
	go test -race ./...
	go build ./...
	pnpm exec stuhelper-check workflows
test: require-test-dsns
	go test -race -count=1 ./...
build:
	go build ./...
