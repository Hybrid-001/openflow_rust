# openflow_proj

Rust implementation of the **OpenFlow** protocol (1.3 / `0x04` and 1.5 / `0x06`)
plus a small SDN demo: an in-process controller, a mock OpenFlow switch, and a
REST API + Swagger UI so you can drive everything from your browser or `curl`.

## Architecture

- `src/proto.rs` — OpenFlow header + message encode/decode for both versions
  (Hello, EchoRequest/Reply, FeaturesRequest/Reply, FlowMod, PacketIn,
  PacketOut, MultipartRequest/Reply, BarrierRequest/Reply, Error).
- `src/oxm.rs` — OXM (OpenFlow eXtensible Match) TLV encode/decode for the
  common match fields (in_port, eth_*, ipv4_*, ip_proto, tcp_*, udp_*).
- `src/flow_table.rs` — in-memory flow table for the mock switch.
- `src/controller.rs` — OpenFlow controller (SDN server, listens on 6653).
- `src/switch.rs` — Mock OpenFlow switch (TCP client; emits a synthetic
  PacketIn every ~5 s).
- `src/api.rs` — axum REST API + hand-served Swagger UI.
- `src/main.rs` — CLI with `controller`, `switch`, `standalone` subcommands.

## Key design decisions

- Negotiated version follows OF §6.3.1 (`min(local, peer)` of the supported
  set {0x04, 0x06}).
- Each FlowMod is encoded version-aware: the `importance` field is only
  present for 1.5 (replacing the 1.3 trailing pad).
- Controller↔REST reply correlation: each multipart query allocates a new
  `xid`, registers a `oneshot::Sender` in `pending_replies`, sends the
  request, and awaits the matching reply with a 3 s timeout.
- All integers are big-endian on the wire. Error type is `std::io::Error`
  throughout the codec.

## REST API endpoints

| Method | Path                                          | Purpose                                      |
|--------|-----------------------------------------------|----------------------------------------------|
| GET    | `/api/v1/health`                              | liveness                                     |
| GET    | `/api/v1/status`                              | controller running? switch connected? version |
| GET    | `/api/v1/controller/switches`                 | list connected switches                       |
| GET    | `/api/v1/controller/packet-ins`               | recent PacketIn records                       |
| POST   | `/api/v1/controller/flows`                    | install a flow on the named switch            |
| DELETE | `/api/v1/controller/flows`                    | delete matching flow entries                  |
| GET    | `/api/v1/controller/switches/{dpid}/flows`    | MultipartRequest::FlowStats round-trip        |
| GET    | `/api/v1/controller/switches/{dpid}/ports`    | MultipartRequest::PortStats round-trip        |
| GET    | `/api/v1/switch/flow-table`                   | direct read of the mock switch's flow table   |
| GET    | `/swagger-ui/`                                | Swagger UI                                    |
| GET    | `/api-docs/openapi.json`                      | OpenAPI 3.0 spec                              |

## Run

```sh
cargo run -- standalone --api-port 18653
# or with sensible defaults / colored banner:
./start.sh
```

Open <http://localhost:18653/swagger-ui/> to drive the controller from your
browser.

### Install a flow from `curl`

```sh
curl -X POST http://127.0.0.1:18653/api/v1/controller/flows \
     -H 'content-type: application/json' \
     -d '{"dpid":1,"table_id":0,"priority":100,
          "match":{"in_port":1,"eth_type":2048,"ipv4_dst":"10.0.0.1"},
          "actions":[{"output":2}],"idle_timeout":60}'
```

Then verify on both sides:

```sh
curl http://127.0.0.1:18653/api/v1/switch/flow-table
curl http://127.0.0.1:18653/api/v1/controller/switches/1/flows
```

## Tests

```sh
cargo test
```

The proto/oxm round-trip tests cover both `0x04` and `0x06` header variants.
# openflow_rust
