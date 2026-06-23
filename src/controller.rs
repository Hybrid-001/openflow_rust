//! OpenFlow controller — SDN server.
//!
//! Listens on TCP 6653 (IANA), accepts connections from OF switches,
//! performs Hello handshake, queries FeaturesReply, then services
//! commands from the REST API layer and records PacketIn events.

use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{interval, Duration};
use tracing::{debug, error, info, warn};

use crate::proto::*;

#[derive(Clone)]
pub struct ControllerConfig {
    pub listen_addr: String,
    pub listen_port: u16,
    pub openflow_version: u8,
}

impl Default for ControllerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0".to_string(),
            listen_port: 6653,
            openflow_version: OFP_VERSION_1_3,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SwitchInfo {
    pub datapath_id: u64,
    pub peer_addr: String,
    pub version: u8,
    pub n_tables: u8,
    pub n_buffers: u32,
    pub capabilities: u32,
    pub ports: Vec<crate::proto::PortDesc>,
    pub connected_at_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketInRecord {
    pub datapath_id: u64,
    pub xid: u32,
    pub buffer_id: u32,
    pub total_len: u16,
    pub reason: u8,
    pub table_id: u8,
    pub data_hex: String,
    pub received_at_unix: u64,
}

#[derive(Clone)]
pub struct ControllerState {
    pub connected_switches: Arc<Mutex<HashMap<u64, SwitchInfo>>>,
    pub packet_in_log: Arc<Mutex<VecDeque<PacketInRecord>>>,
    pub pending_replies: Arc<Mutex<HashMap<u32, oneshot::Sender<OfpMessage>>>>,
    pub command_tx: Arc<Mutex<HashMap<u64, mpsc::Sender<ControllerCommand>>>>,
    pub is_running: Arc<Mutex<bool>>,
    pub max_packet_in_log: usize,
}

impl ControllerState {
    pub fn new() -> Self {
        Self {
            connected_switches: Arc::new(Mutex::new(HashMap::new())),
            packet_in_log: Arc::new(Mutex::new(VecDeque::with_capacity(256))),
            pending_replies: Arc::new(Mutex::new(HashMap::new())),
            command_tx: Arc::new(Mutex::new(HashMap::new())),
            is_running: Arc::new(Mutex::new(false)),
            max_packet_in_log: 256,
        }
    }

    pub fn list_switches(&self) -> Vec<SwitchInfo> {
        self.connected_switches.lock().values().cloned().collect()
    }

    pub fn list_packet_ins(&self, limit: usize) -> Vec<PacketInRecord> {
        let log = self.packet_in_log.lock();
        log.iter().rev().take(limit).cloned().collect()
    }

    fn record_packet_in(&self, rec: PacketInRecord) {
        let mut log = self.packet_in_log.lock();
        if log.len() >= self.max_packet_in_log {
            log.pop_front();
        }
        log.push_back(rec);
    }
}

/// Commands sent from REST handlers to the per-switch task.
#[derive(Debug)]
pub enum ControllerCommand {
    SendFlowMod {
        flow_mod: FlowMod,
        reply: oneshot::Sender<u32>,
    },
    QueryFlowStats {
        reply: oneshot::Sender<Result<Vec<FlowStatsEntry>, String>>,
    },
    QueryPortStats {
        port_no: u32,
        reply: oneshot::Sender<Result<Vec<PortStatsEntry>, String>>,
    },
}

/// Run the controller listener until shutdown.
pub async fn run_controller(
    cfg: ControllerConfig,
    state: ControllerState,
    shutdown: oneshot::Receiver<()>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(format!("{}:{}", cfg.listen_addr, cfg.listen_port)).await?;
    info!(
        "controller: listening on {}:{}",
        cfg.listen_addr, cfg.listen_port
    );
    *state.is_running.lock() = true;

    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            accept = listener.accept() => {
                match accept {
                    Ok((stream, peer)) => {
                        let st = state.clone();
                        let cfg = cfg.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_switch(stream, peer, st, cfg).await {
                                error!("controller: session error: {e}");
                            }
                        });
                    }
                    Err(e) => error!("controller: accept error: {e}"),
                }
            }
            _ = &mut shutdown => {
                info!("controller: shutting down");
                *state.is_running.lock() = false;
                break;
            }
        }
    }

    Ok(())
}

/// Handle a single switch connection.
async fn handle_switch(
    stream: TcpStream,
    peer: std::net::SocketAddr,
    state: ControllerState,
    cfg: ControllerConfig,
) -> std::io::Result<()> {
    let peer_addr = peer.to_string();
    info!("controller: switch connected from {peer_addr}");

    let mut stream = stream;
    let mut xid: u32 = 1;

    // --- Hello handshake ---
    let our_hello = OfpMessage::Hello {
        version_bitmap: Some((1u32 << OFP_VERSION_1_3) | (1u32 << OFP_VERSION_1_5)),
    };
    write_message(&mut stream, cfg.openflow_version, xid, &our_hello).await?;
    xid += 1;

    let (peer_hdr, peer_bytes) = read_message(&mut stream).await?;
    let (_, peer_msg) = parse_message(&peer_bytes)?;
    if !matches!(peer_msg, OfpMessage::Hello { .. }) {
        warn!("controller: expected Hello, got {:?}", peer_msg);
    }
    let version = negotiate_version(cfg.openflow_version, peer_hdr.version)?;
    info!(
        "controller: negotiated OpenFlow version {:#x} with {}",
        version, peer_addr
    );

    // --- FeaturesRequest / Reply ---
    write_message(
        &mut stream,
        version,
        xid,
        &OfpMessage::FeaturesRequest,
    )
    .await?;
    xid += 1;

    let (_, feat_bytes) = read_message(&mut stream).await?;
    let (_, feat_msg) = parse_message(&feat_bytes)?;
    let features = match feat_msg {
        OfpMessage::FeaturesReply(f) => f,
        other => {
            warn!("controller: expected FeaturesReply, got {:?}", other);
            return Ok(());
        }
    };

    let datapath_id = features.datapath_id;
    info!(
        "controller: switch dpid={:#x} registered (peer={peer_addr}, version={:#x})",
        datapath_id, version
    );

    let info_record = SwitchInfo {
        datapath_id,
        peer_addr: peer_addr.clone(),
        version,
        n_tables: features.n_tables,
        n_buffers: features.n_buffers,
        capabilities: features.capabilities,
        ports: features.ports.clone(),
        connected_at_unix: now_unix(),
    };
    state
        .connected_switches
        .lock()
        .insert(datapath_id, info_record);

    // Command channel for REST handlers.
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ControllerCommand>(64);
    state.command_tx.lock().insert(datapath_id, cmd_tx);

    let mut echo_timer = interval(Duration::from_secs(15));
    echo_timer.tick().await;

    loop {
        tokio::select! {
            _ = echo_timer.tick() => {
                let m = OfpMessage::EchoRequest { data: vec![0xcc; 4] };
                if let Err(e) = write_message(&mut stream, version, xid, &m).await {
                    warn!("controller: echo write failed: {e}");
                    break;
                }
                xid += 1;
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(ControllerCommand::SendFlowMod { flow_mod, reply }) => {
                        let this_xid = xid;
                        xid += 1;
                        if let Err(e) = write_message(
                            &mut stream,
                            version,
                            this_xid,
                            &OfpMessage::FlowMod(flow_mod),
                        )
                        .await
                        {
                            warn!("controller: flow_mod write failed: {e}");
                            let _ = reply.send(0);
                            break;
                        }
                        let _ = reply.send(this_xid);
                    }
                    Some(ControllerCommand::QueryFlowStats { reply }) => {
                        let this_xid = xid;
                        xid += 1;
                        let (otx, orx) = oneshot::channel();
                        state.pending_replies.lock().insert(this_xid, otx);
                        let req = OfpMessage::MultipartRequest(MultipartRequest::Flow);
                        if write_message(&mut stream, version, this_xid, &req).await.is_err() {
                            state.pending_replies.lock().remove(&this_xid);
                            let _ = reply.send(Err("write failed".to_string()));
                            break;
                        }
                        tokio::spawn(async move {
                            match tokio::time::timeout(Duration::from_secs(3), orx).await {
                                Ok(Ok(OfpMessage::MultipartReply(MultipartReply::Flow(entries)))) => {
                                    let _ = reply.send(Ok(entries));
                                }
                                Ok(Ok(_)) => {
                                    let _ = reply.send(Err("unexpected reply".to_string()));
                                }
                                Ok(Err(_)) => {
                                    let _ = reply.send(Err("reply channel closed".to_string()));
                                }
                                Err(_) => {
                                    let _ = reply.send(Err("timeout".to_string()));
                                }
                            }
                        });
                    }
                    Some(ControllerCommand::QueryPortStats { port_no, reply }) => {
                        let this_xid = xid;
                        xid += 1;
                        let (otx, orx) = oneshot::channel();
                        state.pending_replies.lock().insert(this_xid, otx);
                        let req = OfpMessage::MultipartRequest(MultipartRequest::PortStats { port_no });
                        if write_message(&mut stream, version, this_xid, &req).await.is_err() {
                            state.pending_replies.lock().remove(&this_xid);
                            let _ = reply.send(Err("write failed".to_string()));
                            break;
                        }
                        tokio::spawn(async move {
                            match tokio::time::timeout(Duration::from_secs(3), orx).await {
                                Ok(Ok(OfpMessage::MultipartReply(MultipartReply::PortStats(entries)))) => {
                                    let _ = reply.send(Ok(entries));
                                }
                                Ok(Ok(_)) => {
                                    let _ = reply.send(Err("unexpected reply".to_string()));
                                }
                                Ok(Err(_)) => {
                                    let _ = reply.send(Err("reply channel closed".to_string()));
                                }
                                Err(_) => {
                                    let _ = reply.send(Err("timeout".to_string()));
                                }
                            }
                        });
                    }
                    None => break,
                }
            }
            read_result = read_message(&mut stream) => {
                match read_result {
                    Ok((hdr, full)) => {
                        if let Err(e) = handle_incoming(
                            &mut stream,
                            version,
                            hdr,
                            &full,
                            datapath_id,
                            &state,
                        )
                        .await
                        {
                            warn!("controller: handle error: {e}");
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        info!("controller: switch dpid={:#x} disconnected", datapath_id);
                        break;
                    }
                    Err(e) => {
                        warn!("controller: read error: {e}");
                        break;
                    }
                }
            }
        }
    }

    state.connected_switches.lock().remove(&datapath_id);
    state.command_tx.lock().remove(&datapath_id);
    // Drain pending replies for this switch.
    let drained: Vec<(u32, oneshot::Sender<OfpMessage>)> = {
        let mut p = state.pending_replies.lock();
        p.drain().collect()
    };
    for (_xid, tx) in drained {
        // Send a fake Error to unblock callers (with the BAD_REQUEST/BAD_VERSION shape).
        let _ = tx.send(OfpMessage::Error(ErrorMsg {
            err_type: OFPET_BAD_REQUEST,
            err_code: OFPBRC_BAD_VERSION,
            data: b"switch disconnected".to_vec(),
        }));
    }

    Ok(())
}

async fn handle_incoming(
    stream: &mut TcpStream,
    version: u8,
    hdr: OfpHeader,
    bytes: &[u8],
    datapath_id: u64,
    state: &ControllerState,
) -> std::io::Result<()> {
    let (_, msg) = parse_message(bytes)?;
    match msg {
        OfpMessage::EchoRequest { data } => {
            write_message(stream, version, hdr.xid, &OfpMessage::EchoReply { data }).await?;
        }
        OfpMessage::EchoReply { .. } => {}
        OfpMessage::PacketIn(pi) => {
            debug!(
                "controller: PacketIn from dpid={:#x} len={} reason={}",
                datapath_id, pi.total_len, pi.reason
            );
            let hex: String = pi.data.iter().map(|b| format!("{b:02x}")).collect();
            state.record_packet_in(PacketInRecord {
                datapath_id,
                xid: hdr.xid,
                buffer_id: pi.buffer_id,
                total_len: pi.total_len,
                reason: pi.reason,
                table_id: pi.table_id,
                data_hex: hex,
                received_at_unix: now_unix(),
            });
            info!("controller: PacketIn from dpid={:#x}", datapath_id);
        }
        OfpMessage::MultipartReply(_) | OfpMessage::BarrierReply | OfpMessage::Error(_) => {
            // Try to wake any pending awaiter via xid.
            let waiter = state.pending_replies.lock().remove(&hdr.xid);
            if let Some(tx) = waiter {
                // Re-decode to hand off to the awaiter.
                let (_, msg2) = parse_message(bytes)?;
                let _ = tx.send(msg2);
            } else {
                debug!("controller: orphan reply xid={}", hdr.xid);
            }
        }
        OfpMessage::BarrierRequest => {
            write_message(stream, version, hdr.xid, &OfpMessage::BarrierReply).await?;
        }
        OfpMessage::Hello { .. } | OfpMessage::FeaturesRequest | OfpMessage::FeaturesReply(_) => {
            // Already handled during handshake, but be lenient.
        }
        OfpMessage::FlowMod(_) | OfpMessage::PacketOut(_) => {
            // Controller-bound messages from the switch are unexpected.
            warn!("controller: unexpected switch->ctrl message type={}", hdr.msg_type);
        }
        OfpMessage::MultipartRequest(_) => {
            // Switch shouldn't initiate multipart in this minimal demo.
            debug!("controller: switch sent multipart request — ignoring");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Controller handle — exposes the high-level API used by REST handlers.
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct ControllerHandle {
    pub state: ControllerState,
}

impl ControllerHandle {
    pub fn new(state: ControllerState) -> Self {
        Self { state }
    }

    /// Send a FlowMod to the named switch.  Returns the xid used.
    pub async fn send_flow_mod(&self, dpid: u64, flow_mod: FlowMod) -> Result<u32, String> {
        let tx = self
            .state
            .command_tx
            .lock()
            .get(&dpid)
            .cloned()
            .ok_or_else(|| format!("switch dpid={dpid:#x} not connected"))?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ControllerCommand::SendFlowMod {
            flow_mod,
            reply: reply_tx,
        })
        .await
        .map_err(|_| "command channel closed".to_string())?;
        let xid = reply_rx.await.map_err(|_| "no reply".to_string())?;
        if xid == 0 {
            return Err("flow_mod write failed".to_string());
        }
        Ok(xid)
    }

    pub async fn query_flow_stats(&self, dpid: u64) -> Result<Vec<FlowStatsEntry>, String> {
        let tx = self
            .state
            .command_tx
            .lock()
            .get(&dpid)
            .cloned()
            .ok_or_else(|| format!("switch dpid={dpid:#x} not connected"))?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ControllerCommand::QueryFlowStats { reply: reply_tx })
            .await
            .map_err(|_| "command channel closed".to_string())?;
        reply_rx.await.map_err(|_| "no reply".to_string())?
    }

    pub async fn query_port_stats(
        &self,
        dpid: u64,
        port_no: u32,
    ) -> Result<Vec<PortStatsEntry>, String> {
        let tx = self
            .state
            .command_tx
            .lock()
            .get(&dpid)
            .cloned()
            .ok_or_else(|| format!("switch dpid={dpid:#x} not connected"))?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(ControllerCommand::QueryPortStats {
            port_no,
            reply: reply_tx,
        })
        .await
        .map_err(|_| "command channel closed".to_string())?;
        reply_rx.await.map_err(|_| "no reply".to_string())?
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
