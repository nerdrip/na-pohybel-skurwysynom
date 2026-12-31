SHELL := /bin/sh
GOFLAGS ?= -buildvcs=false
export GOFLAGS
.PHONY: build demo test verify package-plesk package-linux test-plesk race
build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o bin/ ./cmd/...
demo: build
	python3 tools/demo.py
test: build
	go test ./...
	python3 -m unittest discover -s tests -v
	python3 tools/check_replay.py --binary ./bin/npsctl
	./bin/npsctl policy check <fixtures/reviewed.json
package-plesk:
	python3 tools/package_plesk.py
test-plesk: package-plesk demo
	python3 tests/plesk.py --demo build/demo/summary.json
	python3 tests/connector.py
	python3 tests/vm-acceptance.py --self-test
	python3 -I -B tests/idle-budget.py --self-test
	go test -count=1 -run TestBuiltZIP ./internal/update
package-linux: build
	python3 tools/notices.py --check
	python3 tools/packages.py
race:
	go test -race -count=1 ./...
.PHONY: matrix-inputs
matrix-inputs: package-linux
	python3 tools/packages.py --previous
	CGO_ENABLED=0 go build -trimpath -o build/capture ./tests/capture
verify: test test-plesk package-linux race
	go mod verify
	$(MAKE) -C sensors/ebpf test
	go vet ./...
	python3 tools/backlog.py --check
	python3 tests/release_test.py
	python3 tools/scan.py
	python3 tools/release.py --require-packages
	sha256sum -c dist/SHA256SUMS
