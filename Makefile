VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
LDFLAGS := -s -w -X github.com/aperryman99/opnrmm/internal/version.Version=$(VERSION)
GOFLAGS := -trimpath
DIST := dist

AGENT_TARGETS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
SERVER_TARGETS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: all web server agent agents servers release dev test clean

all: web server agent

web:
	cd web && npm ci && npm run build && touch dist/.gitkeep

# Server for this machine (embeds the built web UI).
server:
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/opnrmm-server ./server/cmd/opnrmm-server

# Agent for this machine.
agent:
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/opnrmm-agent ./agent/cmd/opnrmm-agent

# Agent binaries for every OS/arch; the server serves these from <data>/agents.
agents:
	@mkdir -p $(DIST)/agents
	@for t in $(AGENT_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "agent $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/agents/opnrmm-agent-$$os-$$arch$$ext ./agent/cmd/opnrmm-agent || exit 1; \
	done

servers:
	@mkdir -p $(DIST)/servers
	@for t in $(SERVER_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "server $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/servers/opnrmm-server-$$os-$$arch$$ext ./server/cmd/opnrmm-server || exit 1; \
	done

release: web agents servers

# Run a local dev server with agents available for download, data in ./data.
dev: web agents server
	OPNRMM_ADMIN_PASSWORD=$${OPNRMM_ADMIN_PASSWORD:-admin12345} $(DIST)/opnrmm-server run --data ./data --agents-dir $(DIST)/agents

test:
	go vet ./...
	go test ./...

clean:
	rm -rf $(DIST) data
