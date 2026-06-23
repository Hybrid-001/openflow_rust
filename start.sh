#!/usr/bin/env bash
#
# start.sh — Build and run the OpenFlow project.
#
# Usage:
#   ./start.sh                 # standalone mode (controller + switch + API)
#   ./start.sh controller       # controller only (SDN server)
#   ./start.sh switch           # mock switch only
#   ./start.sh standalone       # explicit standalone
#
# Environment variables:
#   OF_API_PORT   REST API port           (default: 18653)
#   OF_PORT       OpenFlow TCP port       (default: 6653)
#   OF_CTRL_ADDR  controller address      (default: 127.0.0.1)
#   OF_DPID       mock switch datapath_id (default: 1)
#   OF_VERSION    OF version: 4 or 6      (default: 4)
#   RUST_LOG      log level               (default: info)
#
set -euo pipefail

# ---------------------------------------------------------------------------
# Colors for terminal output
# ---------------------------------------------------------------------------
if [ -t 1 ]; then
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    CYAN='\033[0;36m'
    RED='\033[0;31m'
    BOLD='\033[1m'
    NC='\033[0m'
else
    GREEN=''
    YELLOW=''
    CYAN=''
    RED=''
    BOLD=''
    NC=''
fi

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
API_PORT="${OF_API_PORT:-18653}"
OF_PORT_V="${OF_PORT:-6653}"
CTRL_ADDR="${OF_CTRL_ADDR:-127.0.0.1}"
DPID="${OF_DPID:-1}"
OF_VER="${OF_VERSION:-4}"
export RUST_LOG="${RUST_LOG:-info}"

MODE="${1:-standalone}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

print_banner() {
    echo -e "${CYAN}${BOLD}"
    echo "  ╔══════════════════════════════════════════════════╗"
    echo "  ║       OpenFlow — 1.3/1.5 Controller + Switch     ║"
    echo "  ║         Rust SDN library + REST demo             ║"
    echo "  ╚══════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

build() {
    echo -e "${YELLOW}[*] Building project (release mode)...${NC}"
    cargo build --release 2>&1
    echo -e "${GREEN}[✓] Build successful.${NC}"
    echo ""
}

print_urls() {
    echo ""
    echo -e "${GREEN}${BOLD}═══════════════════════════════════════════════════${NC}"
    echo -e "${GREEN} openflow_proj is running!${NC}"
    echo -e "${GREEN}═══════════════════════════════════════════════════${NC}"
    echo ""
    echo -e "${BOLD}Mode:${NC}              $MODE"
    echo -e "${BOLD}OpenFlow TCP port:${NC} $OF_PORT_V"
    echo -e "${BOLD}REST API port:${NC}     $API_PORT"
    echo -e "${BOLD}OF version:${NC}        $OF_VER"
    echo ""
    echo -e "${CYAN}${BOLD}Web Interface:${NC}"
    echo -e "  Swagger UI:   ${CYAN}http://localhost:${API_PORT}/swagger-ui/${NC}"
    echo -e "  OpenAPI spec: ${CYAN}http://localhost:${API_PORT}/api-docs/openapi.json${NC}"
    echo ""
    echo -e "${CYAN}${BOLD}Quick checks:${NC}"
    echo -e "  ${CYAN}curl http://localhost:${API_PORT}/api/v1/status${NC}"
    echo -e "  ${CYAN}curl http://localhost:${API_PORT}/api/v1/controller/switches${NC}"
    echo ""
    if [ "$MODE" = "standalone" ]; then
        echo -e "${CYAN}${BOLD}Install a flow via REST:${NC}"
        echo -e "  ${CYAN}curl -X POST http://localhost:${API_PORT}/api/v1/controller/flows \\${NC}"
        echo -e "    ${CYAN}-H 'Content-Type: application/json' \\${NC}"
        echo -e "    ${CYAN}-d '{\"dpid\":${DPID},\"priority\":100,\"match\":{\"in_port\":1,\"eth_type\":2048,\"ipv4_dst\":\"10.0.0.1\"},\"actions\":[{\"output\":2}],\"idle_timeout\":60}'${NC}"
        echo ""
    fi
    echo -e "${YELLOW}Press Ctrl+C to stop.${NC}"
    echo ""
}

run() {
    case "$MODE" in
        standalone)
            cargo run --release -- standalone \
                --api-port "$API_PORT" \
                --of-port "$OF_PORT_V" \
                --controller-addr "$CTRL_ADDR" \
                --datapath-id "$DPID" \
                --openflow-version "$OF_VER"
            ;;
        controller)
            cargo run --release -- controller \
                --api-port "$API_PORT" \
                --listen-port "$OF_PORT_V" \
                --openflow-version "$OF_VER"
            ;;
        switch)
            cargo run --release -- switch \
                --api-port "$API_PORT" \
                --controller-addr "$CTRL_ADDR" \
                --controller-port "$OF_PORT_V" \
                --datapath-id "$DPID" \
                --openflow-version "$OF_VER"
            ;;
        *)
            echo -e "${RED}Unknown mode: $MODE${NC}"
            echo "Usage: $0 [standalone|controller|switch]"
            exit 1
            ;;
    esac
}

print_banner
build
print_urls
run
