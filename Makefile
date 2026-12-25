# Developer shortcuts; CI runs the same commands (.github/workflows).
export CGO_ENABLED := 1

.PHONY: all build test lint coredet heightlow deps lint-negative tools adapter tracegen headerscan chainfetch sim sim-full sim-profiles faults replay devnet

all: build test lint

build:
	go build ./...
	go -C tools build ./...

test:
	go vet ./...
	go test ./...
	go -C tools vet ./...
	go -C tools test ./...

lint: coredet heightlow deps
	golangci-lint run ./...
	cd tools && golangci-lint run ./...

bin/coredet: $(wildcard tools/lint/coredet/*.go tools/lint/coredet/cmd/coredet/*.go)
	go -C tools build -o ../bin/coredet ./lint/coredet/cmd/coredet

coredet: bin/coredet
	bin/coredet ./...

bin/heightlow: $(wildcard tools/lint/heightlow/*.go tools/lint/heightlow/cmd/heightlow/*.go)
	go -C tools build -o ../bin/heightlow ./lint/heightlow/cmd/heightlow

# The site labels of 64-bit truncation that must each be annotated at least
# once (scripts/heightlow-rows.txt).
heightlow: bin/heightlow
	bin/heightlow -require "$$(tr -d ' ' < scripts/heightlow-rows.txt | paste -sd, -)" ./...

deps:
	scripts/check-deps.sh

lint-negative:
	scripts/lint-negative.sh

adapter:
	go build -o bin/wbft-vector-adapter ./cmd/wbft-vector-adapter

tracegen:
	go -C tools build -o ../bin/tracegen ./tracegen

# Verifies testnet headers over JSON-RPC (bin/headerscan -h).
headerscan:
	go -C tools build -o ../bin/headerscan ./headerscan

# Downloads raw blocks and receipts over JSON-RPC (bin/chainfetch -h).
chainfetch:
	go -C tools build -o ../bin/chainfetch ./chainfetch

# Simulation: the scenario bundle with WBFT_SIM_SEEDS seeds per scenario
# (sim-full: 10000), and crashes at every fault point.
sim:
	go test -count=1 ./conformance/...

sim-full:
	WBFT_SIM_SEEDS=10000 go test -count=1 -timeout 0 -run TestBundle -v ./conformance/sim/

# The scenarios without a faulty validator with the improvements enabled on
# all nodes and on half of them.
sim-profiles:
	WBFT_SIM_SEEDS=10000 go test -count=1 -timeout 0 -run '^TestProfiles$$' -v ./conformance/sim/

faults:
	go test -count=1 -tags wbft_faults -run TestCrashAtFaultPoints -v ./conformance/sim/

replay:
	go build -o bin/wbft-replay ./cmd/wbft-replay
	go build -o bin/wbft-journal ./cmd/wbft-journal

# The kvstore example as a local network of separate processes.
devnet:
	scripts/kvstore-devnet.sh 4
