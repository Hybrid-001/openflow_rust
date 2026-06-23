//! REST API for openflow_proj — hand-rolled axum + Swagger UI.
//!
//! Exposes:
//!   * `/api/v1/health`, `/api/v1/status`
//!   * `/api/v1/controller/switches` (list)
//!   * `/api/v1/controller/packet-ins` (recent records)
//!   * POST/DELETE `/api/v1/controller/flows` (install / remove)
//!   * `/api/v1/controller/switches/{dpid}/flows` (multipart FlowStats)
//!   * `/api/v1/controller/switches/{dpid}/ports` (multipart PortStats)
//!   * `/api/v1/switch/flow-table` (direct mock-switch flow-table)
//!   * `/swagger-ui/` and `/api-docs/openapi.json`

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use tracing::{error, info};

use crate::controller::ControllerHandle;
use crate::oxm::OxmField;
use crate::proto::{Action, FlowMod, FlowModCommand, Instruction, Match};
use crate::switch::MockSwitch;

/// Shared API state.  Components are optional so the same router serves all
/// three modes (controller-only, switch-only, standalone).
#[derive(Clone, Default)]
pub struct ApiState {
    pub controller: Option<ControllerHandle>,
    pub switch: Option<MockSwitch>,
}

impl ApiState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_controller(mut self, c: ControllerHandle) -> Self {
        self.controller = Some(c);
        self
    }

    pub fn with_switch(mut self, s: MockSwitch) -> Self {
        self.switch = Some(s);
        self
    }
}

// ---------------------------------------------------------------------------
// Response / request types
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct StatusResponse {
    pub controller_running: bool,
    pub switch_connected: bool,
    pub switch_status: String,
    pub negotiated_version: Option<u8>,
    pub connected_switches: usize,
}

#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Deserialize)]
pub struct MatchSpec {
    #[serde(default)]
    pub in_port: Option<u32>,
    #[serde(default)]
    pub eth_src: Option<String>,
    #[serde(default)]
    pub eth_dst: Option<String>,
    #[serde(default)]
    pub eth_type: Option<u16>,
    #[serde(default)]
    pub ip_proto: Option<u8>,
    #[serde(default)]
    pub ipv4_src: Option<String>,
    #[serde(default)]
    pub ipv4_dst: Option<String>,
    #[serde(default)]
    pub tcp_src: Option<u16>,
    #[serde(default)]
    pub tcp_dst: Option<u16>,
    #[serde(default)]
    pub udp_src: Option<u16>,
    #[serde(default)]
    pub udp_dst: Option<u16>,
}

impl MatchSpec {
    pub fn to_oxm(&self) -> Result<Vec<OxmField>, String> {
        let mut out = Vec::new();
        if let Some(p) = self.in_port {
            out.push(OxmField::InPort(p));
        }
        if let Some(s) = &self.eth_src {
            out.push(OxmField::EthSrc(parse_mac(s)?));
        }
        if let Some(s) = &self.eth_dst {
            out.push(OxmField::EthDst(parse_mac(s)?));
        }
        if let Some(t) = self.eth_type {
            out.push(OxmField::EthType(t));
        }
        if let Some(p) = self.ip_proto {
            out.push(OxmField::IpProto(p));
        }
        if let Some(s) = &self.ipv4_src {
            out.push(OxmField::Ipv4Src(parse_ipv4(s)?));
        }
        if let Some(s) = &self.ipv4_dst {
            out.push(OxmField::Ipv4Dst(parse_ipv4(s)?));
        }
        if let Some(p) = self.tcp_src {
            out.push(OxmField::TcpSrc(p));
        }
        if let Some(p) = self.tcp_dst {
            out.push(OxmField::TcpDst(p));
        }
        if let Some(p) = self.udp_src {
            out.push(OxmField::UdpSrc(p));
        }
        if let Some(p) = self.udp_dst {
            out.push(OxmField::UdpDst(p));
        }
        Ok(out)
    }
}

#[derive(Deserialize)]
pub struct ActionSpec {
    #[serde(default)]
    pub output: Option<u32>,
    #[serde(default)]
    pub set_ipv4_dst: Option<String>,
}

impl ActionSpec {
    pub fn to_action(&self) -> Result<Action, String> {
        if let Some(port) = self.output {
            return Ok(Action::Output {
                port,
                max_len: 0xffff,
            });
        }
        if let Some(ip) = &self.set_ipv4_dst {
            return Ok(Action::SetField(OxmField::Ipv4Dst(parse_ipv4(ip)?)));
        }
        Err("action requires 'output' or 'set_ipv4_dst'".to_string())
    }
}

#[derive(Deserialize)]
pub struct InstallFlowRequest {
    pub dpid: u64,
    #[serde(default)]
    pub table_id: u8,
    #[serde(default = "default_priority")]
    pub priority: u16,
    #[serde(default)]
    pub idle_timeout: u16,
    #[serde(default)]
    pub hard_timeout: u16,
    #[serde(default)]
    pub cookie: u64,
    #[serde(default)]
    pub r#match: MatchSpec,
    #[serde(default)]
    pub actions: Vec<ActionSpec>,
}

fn default_priority() -> u16 {
    100
}

impl Default for MatchSpec {
    fn default() -> Self {
        Self {
            in_port: None,
            eth_src: None,
            eth_dst: None,
            eth_type: None,
            ip_proto: None,
            ipv4_src: None,
            ipv4_dst: None,
            tcp_src: None,
            tcp_dst: None,
            udp_src: None,
            udp_dst: None,
        }
    }
}

#[derive(Deserialize)]
pub struct DeleteFlowRequest {
    pub dpid: u64,
    #[serde(default)]
    pub r#match: MatchSpec,
}

#[derive(Serialize)]
pub struct InstallFlowResponse {
    pub status: String,
    pub xid: u32,
}

#[derive(Serialize)]
pub struct DeleteFlowResponse {
    pub status: String,
    pub xid: u32,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

pub async fn health() -> &'static str {
    "ok"
}

pub async fn get_status(State(st): State<ApiState>) -> Json<StatusResponse> {
    let controller_running = st
        .controller
        .as_ref()
        .map_or(false, |c| *c.state.is_running.lock());
    let connected = st
        .controller
        .as_ref()
        .map_or(0, |c| c.state.connected_switches.lock().len());
    let (switch_connected, switch_status, version) = match &st.switch {
        Some(s) => {
            let status = s.state.get_status();
            (
                status.starts_with("CONNECTED"),
                status,
                Some(s.state.get_negotiated_version()),
            )
        }
        None => (false, "not configured".to_string(), None),
    };
    Json(StatusResponse {
        controller_running,
        switch_connected,
        switch_status,
        negotiated_version: version,
        connected_switches: connected,
    })
}

pub async fn get_switches(State(st): State<ApiState>) -> impl IntoResponse {
    match &st.controller {
        Some(c) => Json(c.state.list_switches()).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "controller not running".into(),
            }),
        )
            .into_response(),
    }
}

pub async fn get_packet_ins(State(st): State<ApiState>) -> impl IntoResponse {
    match &st.controller {
        Some(c) => Json(c.state.list_packet_ins(50)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "controller not running".into(),
            }),
        )
            .into_response(),
    }
}

pub async fn post_flow(
    State(st): State<ApiState>,
    Json(req): Json<InstallFlowRequest>,
) -> impl IntoResponse {
    let controller = match &st.controller {
        Some(c) => c,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "controller not running".into(),
                }),
            )
                .into_response();
        }
    };

    let fields = match req.r#match.to_oxm() {
        Ok(f) => f,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("invalid match: {e}"),
                }),
            )
                .into_response();
        }
    };

    let mut actions = Vec::with_capacity(req.actions.len());
    for a in &req.actions {
        match a.to_action() {
            Ok(act) => actions.push(act),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: format!("invalid action: {e}"),
                    }),
                )
                    .into_response();
            }
        }
    }

    let fm = FlowMod {
        cookie: req.cookie,
        cookie_mask: 0,
        table_id: req.table_id,
        command: FlowModCommand::Add,
        idle_timeout: req.idle_timeout,
        hard_timeout: req.hard_timeout,
        priority: req.priority,
        buffer_id: 0xffff_ffff,
        out_port: 0xffff_ffff,
        out_group: 0xffff_ffff,
        flags: 0,
        importance: 0,
        match_: Match { fields },
        instructions: vec![Instruction::ApplyActions(actions)],
    };

    match controller.send_flow_mod(req.dpid, fm).await {
        Ok(xid) => Json(InstallFlowResponse {
            status: "installed".into(),
            xid,
        })
        .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse { error: e }),
        )
            .into_response(),
    }
}

pub async fn delete_flow(
    State(st): State<ApiState>,
    Json(req): Json<DeleteFlowRequest>,
) -> impl IntoResponse {
    let controller = match &st.controller {
        Some(c) => c,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "controller not running".into(),
                }),
            )
                .into_response();
        }
    };

    let fields = match req.r#match.to_oxm() {
        Ok(f) => f,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("invalid match: {e}"),
                }),
            )
                .into_response();
        }
    };

    let fm = FlowMod {
        cookie: 0,
        cookie_mask: 0,
        table_id: 0,
        command: FlowModCommand::Delete,
        idle_timeout: 0,
        hard_timeout: 0,
        priority: 0,
        buffer_id: 0xffff_ffff,
        out_port: 0xffff_ffff,
        out_group: 0xffff_ffff,
        flags: 0,
        importance: 0,
        match_: Match { fields },
        instructions: vec![],
    };

    match controller.send_flow_mod(req.dpid, fm).await {
        Ok(xid) => Json(DeleteFlowResponse {
            status: "deleted".into(),
            xid,
        })
        .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse { error: e }),
        )
            .into_response(),
    }
}

pub async fn get_switch_flows(
    State(st): State<ApiState>,
    Path(dpid): Path<u64>,
) -> impl IntoResponse {
    let controller = match &st.controller {
        Some(c) => c,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "controller not running".into(),
                }),
            )
                .into_response();
        }
    };
    match controller.query_flow_stats(dpid).await {
        Ok(entries) => Json(entries).into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse { error: e }),
        )
            .into_response(),
    }
}

pub async fn get_switch_ports(
    State(st): State<ApiState>,
    Path(dpid): Path<u64>,
) -> impl IntoResponse {
    let controller = match &st.controller {
        Some(c) => c,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "controller not running".into(),
                }),
            )
                .into_response();
        }
    };
    match controller.query_port_stats(dpid, 0xffff_ffff).await {
        Ok(entries) => Json(entries).into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse { error: e }),
        )
            .into_response(),
    }
}

pub async fn get_switch_flow_table(State(st): State<ApiState>) -> impl IntoResponse {
    match &st.switch {
        Some(s) => Json(s.state.flow_table.snapshot()).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "switch not running".into(),
            }),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Helpers — IP/MAC parsing.
// ---------------------------------------------------------------------------

fn parse_ipv4(s: &str) -> Result<u32, String> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return Err(format!("invalid IPv4 '{s}'"));
    }
    let mut bytes = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        bytes[i] = p.parse().map_err(|e| format!("invalid octet '{p}': {e}"))?;
    }
    Ok(u32::from_be_bytes(bytes))
}

fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = s.split(|c| c == ':' || c == '-').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC '{s}'"));
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).map_err(|e| format!("invalid hex '{p}': {e}"))?;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Swagger UI & OpenAPI spec
// ---------------------------------------------------------------------------

pub async fn openapi_spec() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "openapi": "3.0.3",
        "info": {
            "title": "OpenFlow REST API",
            "description": "REST API for the OpenFlow 1.3/1.5 controller + mock switch.\n\nUse `POST /controller/flows` to install a flow rule on the mock switch.",
            "version": "0.1.0",
            "license": { "name": "MIT" }
        },
        "servers": [
            { "url": "/api/v1", "description": "OpenFlow API v1" }
        ],
        "paths": {
            "/health": {
                "get": {
                    "tags": ["system"],
                    "summary": "Health check",
                    "responses": { "200": { "description": "ok", "content": { "text/plain": { "schema": { "type": "string" } } } } }
                }
            },
            "/status": {
                "get": {
                    "tags": ["system"],
                    "summary": "Get overall system status",
                    "responses": {
                        "200": {
                            "description": "System status",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/StatusResponse" } } }
                        }
                    }
                }
            },
            "/controller/switches": {
                "get": {
                    "tags": ["controller"],
                    "summary": "List connected switches",
                    "responses": {
                        "200": { "description": "List of switches",
                            "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/SwitchInfo" } } } } },
                        "404": { "description": "Controller not running" }
                    }
                }
            },
            "/controller/packet-ins": {
                "get": {
                    "tags": ["controller"],
                    "summary": "Recent PacketIn records",
                    "responses": {
                        "200": { "description": "List of recent PacketIn events",
                            "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/PacketInRecord" } } } } }
                    }
                }
            },
            "/controller/flows": {
                "post": {
                    "tags": ["controller"],
                    "summary": "Install a flow rule on a switch",
                    "description": "Builds a FlowMod (Add) from the JSON body and sends it to the switch identified by `dpid`.",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/InstallFlowRequest" } } }
                    },
                    "responses": {
                        "200": { "description": "Flow installed",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/InstallFlowResponse" } } } },
                        "400": { "description": "Bad request" },
                        "503": { "description": "Switch not connected" }
                    }
                },
                "delete": {
                    "tags": ["controller"],
                    "summary": "Delete matching flow entries",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/DeleteFlowRequest" } } }
                    },
                    "responses": {
                        "200": { "description": "Flow delete sent",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/DeleteFlowResponse" } } } }
                    }
                }
            },
            "/controller/switches/{dpid}/flows": {
                "get": {
                    "tags": ["controller"],
                    "summary": "Multipart FlowStats query",
                    "parameters": [
                        { "name": "dpid", "in": "path", "required": true, "schema": { "type": "integer", "format": "int64" } }
                    ],
                    "responses": {
                        "200": { "description": "Flow stats from the switch",
                            "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/FlowStatsEntry" } } } } }
                    }
                }
            },
            "/controller/switches/{dpid}/ports": {
                "get": {
                    "tags": ["controller"],
                    "summary": "Multipart PortStats query",
                    "parameters": [
                        { "name": "dpid", "in": "path", "required": true, "schema": { "type": "integer", "format": "int64" } }
                    ],
                    "responses": {
                        "200": { "description": "Port stats from the switch",
                            "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/PortStatsEntry" } } } } }
                    }
                }
            },
            "/switch/flow-table": {
                "get": {
                    "tags": ["switch"],
                    "summary": "Direct read of the mock switch's flow table",
                    "responses": {
                        "200": { "description": "Flow entries",
                            "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/FlowEntry" } } } } }
                    }
                }
            }
        },
        "components": {
            "schemas": {
                "StatusResponse": {
                    "type": "object",
                    "properties": {
                        "controller_running": { "type": "boolean" },
                        "switch_connected": { "type": "boolean" },
                        "switch_status": { "type": "string" },
                        "negotiated_version": { "type": "integer", "nullable": true, "example": 4 },
                        "connected_switches": { "type": "integer" }
                    }
                },
                "SwitchInfo": {
                    "type": "object",
                    "properties": {
                        "datapath_id": { "type": "integer", "format": "int64" },
                        "peer_addr": { "type": "string" },
                        "version": { "type": "integer", "example": 4 },
                        "n_tables": { "type": "integer" },
                        "n_buffers": { "type": "integer" },
                        "capabilities": { "type": "integer" },
                        "ports": { "type": "array", "items": { "$ref": "#/components/schemas/PortDesc" } },
                        "connected_at_unix": { "type": "integer" }
                    }
                },
                "PortDesc": {
                    "type": "object",
                    "properties": {
                        "port_no": { "type": "integer" },
                        "hw_addr": { "type": "array", "items": { "type": "integer" }, "minItems": 6, "maxItems": 6 },
                        "name": { "type": "string" },
                        "state": { "type": "integer" }
                    }
                },
                "PacketInRecord": {
                    "type": "object",
                    "properties": {
                        "datapath_id": { "type": "integer", "format": "int64" },
                        "xid": { "type": "integer" },
                        "buffer_id": { "type": "integer" },
                        "total_len": { "type": "integer" },
                        "reason": { "type": "integer" },
                        "table_id": { "type": "integer" },
                        "data_hex": { "type": "string" },
                        "received_at_unix": { "type": "integer" }
                    }
                },
                "MatchSpec": {
                    "type": "object",
                    "properties": {
                        "in_port": { "type": "integer", "nullable": true },
                        "eth_src": { "type": "string", "nullable": true, "example": "aa:bb:cc:dd:ee:ff" },
                        "eth_dst": { "type": "string", "nullable": true },
                        "eth_type": { "type": "integer", "nullable": true, "example": 2048 },
                        "ip_proto": { "type": "integer", "nullable": true },
                        "ipv4_src": { "type": "string", "nullable": true, "example": "10.0.0.1" },
                        "ipv4_dst": { "type": "string", "nullable": true, "example": "10.0.0.2" },
                        "tcp_src": { "type": "integer", "nullable": true },
                        "tcp_dst": { "type": "integer", "nullable": true },
                        "udp_src": { "type": "integer", "nullable": true },
                        "udp_dst": { "type": "integer", "nullable": true }
                    }
                },
                "ActionSpec": {
                    "type": "object",
                    "properties": {
                        "output": { "type": "integer", "nullable": true, "example": 2 },
                        "set_ipv4_dst": { "type": "string", "nullable": true }
                    }
                },
                "InstallFlowRequest": {
                    "type": "object",
                    "required": ["dpid"],
                    "properties": {
                        "dpid": { "type": "integer", "format": "int64", "example": 1 },
                        "table_id": { "type": "integer", "example": 0 },
                        "priority": { "type": "integer", "example": 100 },
                        "idle_timeout": { "type": "integer", "example": 60 },
                        "hard_timeout": { "type": "integer", "example": 0 },
                        "cookie": { "type": "integer", "format": "int64" },
                        "match": { "$ref": "#/components/schemas/MatchSpec" },
                        "actions": { "type": "array", "items": { "$ref": "#/components/schemas/ActionSpec" } }
                    }
                },
                "InstallFlowResponse": {
                    "type": "object",
                    "properties": {
                        "status": { "type": "string", "example": "installed" },
                        "xid": { "type": "integer" }
                    }
                },
                "DeleteFlowRequest": {
                    "type": "object",
                    "required": ["dpid"],
                    "properties": {
                        "dpid": { "type": "integer", "format": "int64" },
                        "match": { "$ref": "#/components/schemas/MatchSpec" }
                    }
                },
                "DeleteFlowResponse": {
                    "type": "object",
                    "properties": {
                        "status": { "type": "string", "example": "deleted" },
                        "xid": { "type": "integer" }
                    }
                },
                "FlowStatsEntry": {
                    "type": "object",
                    "properties": {
                        "table_id": { "type": "integer" },
                        "duration_sec": { "type": "integer" },
                        "duration_nsec": { "type": "integer" },
                        "priority": { "type": "integer" },
                        "idle_timeout": { "type": "integer" },
                        "hard_timeout": { "type": "integer" },
                        "flags": { "type": "integer" },
                        "cookie": { "type": "integer", "format": "int64" },
                        "packet_count": { "type": "integer", "format": "int64" },
                        "byte_count": { "type": "integer", "format": "int64" }
                    }
                },
                "PortStatsEntry": {
                    "type": "object",
                    "properties": {
                        "port_no": { "type": "integer" },
                        "rx_packets": { "type": "integer", "format": "int64" },
                        "tx_packets": { "type": "integer", "format": "int64" },
                        "rx_bytes": { "type": "integer", "format": "int64" },
                        "tx_bytes": { "type": "integer", "format": "int64" }
                    }
                },
                "FlowEntry": {
                    "type": "object",
                    "properties": {
                        "table_id": { "type": "integer" },
                        "priority": { "type": "integer" },
                        "idle_timeout": { "type": "integer" },
                        "hard_timeout": { "type": "integer" },
                        "cookie": { "type": "integer", "format": "int64" },
                        "packet_count": { "type": "integer", "format": "int64" },
                        "byte_count": { "type": "integer", "format": "int64" }
                    }
                }
            }
        },
        "tags": [
            { "name": "system", "description": "Health and status" },
            { "name": "controller", "description": "OpenFlow controller (SDN server)" },
            { "name": "switch", "description": "Mock OpenFlow switch (datapath)" }
        ]
    }))
}

pub async fn swagger_ui() -> Response {
    let html = r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>OpenFlow REST API - Swagger UI</title>
    <link rel="stylesheet" type="text/css" href="https://unpkg.com/swagger-ui-dist@5.18.2/swagger-ui.css">
    <link rel="icon" type="image/png" href="https://unpkg.com/swagger-ui-dist@5.18.2/favicon-32x32.png" sizes="32x32">
    <link rel="icon" type="image/png" href="https://unpkg.com/swagger-ui-dist@5.18.2/favicon-16x16.png" sizes="16x16">
    <style>
        html { box-sizing: border-box; overflow: -moz-scrollbars-vertical; overflow-y: scroll; }
        *, *:before, *:after { box-sizing: inherit; }
        body { margin: 0; background: #fafafa; }
    </style>
</head>
<body>
    <div id="swagger-ui"></div>
    <script src="https://unpkg.com/swagger-ui-dist@5.18.2/swagger-ui-bundle.js" charset="UTF-8"></script>
    <script src="https://unpkg.com/swagger-ui-dist@5.18.2/swagger-ui-standalone-preset.js" charset="UTF-8"></script>
    <script>
        window.onload = function() {
            var baseUrl = window.location.origin;
            window.ui = SwaggerUIBundle({
                url: baseUrl + "/api-docs/openapi.json",
                dom_id: '#swagger-ui',
                deepLinking: true,
                presets: [
                    SwaggerUIBundle.presets.apis,
                    SwaggerUIStandalonePreset
                ],
                plugins: [
                    SwaggerUIBundle.plugins.DownloadUrl
                ],
                layout: "StandaloneLayout",
                defaultModelsExpandDepth: 2,
                defaultModelExpandDepth: 2,
                docExpansion: "list",
                filter: true,
                showExtensions: true,
                showCommonExtensions: true,
                tryItOutEnabled: true
            });
        };
    </script>
</body>
</html>"#;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(axum::body::Body::from(html))
        .unwrap()
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/swagger-ui", get(swagger_ui))
        .route("/swagger-ui/", get(swagger_ui))
        .route("/api-docs/openapi.json", get(openapi_spec))
        .route("/api/v1/health", get(health))
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/controller/switches", get(get_switches))
        .route("/api/v1/controller/packet-ins", get(get_packet_ins))
        .route("/api/v1/controller/flows", post(post_flow).delete(delete_flow))
        .route(
            "/api/v1/controller/switches/:dpid/flows",
            get(get_switch_flows),
        )
        .route(
            "/api/v1/controller/switches/:dpid/ports",
            get(get_switch_ports),
        )
        .route("/api/v1/switch/flow-table", get(get_switch_flow_table))
        .with_state(state)
}

pub async fn run_api(state: ApiState, port: u16, shutdown_rx: oneshot::Receiver<()>) {
    let app = build_router(state);
    let addr = format!("0.0.0.0:{port}");
    info!("REST API listening on http://{addr}");
    info!("Swagger UI:   http://{addr}/swagger-ui/");
    info!("OpenAPI spec: http://{addr}/api-docs/openapi.json");

    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            error!("failed to bind API on {addr}: {e}");
            return;
        }
    };

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
            info!("REST API shutting down");
        })
        .await
        .ok();
}

