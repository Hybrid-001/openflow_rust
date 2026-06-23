//! Mock OpenFlow switch (acts as the OF "datapath" — TCP *client*).
//!
//! Connects to a controller on port 6653, performs the Hello handshake,
//! replies to FeaturesRequest with a fixed datapath_id and one synthetic
//! port, then services FlowMod / MultipartRequest from the controller and
//! emits a synthetic PacketIn every ~5 s.

use parking_lot::Mutex;
use serde::Serialize;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::{interval, Duration};
use tracing::{debug, error, info, warn};

use crate::flow_table::FlowTable;
use crate::oxm::OxmField;
use crate::proto::*;

#[derive(Clone)]
pub struct SwitchConfig {
    pub controller_addr: String,
    pub controller_port: u16,
    pub datapath_id: u64,
    pub openflow_version: u8,
}

impl Default for SwitchConfig {
    fn default() -> Self {
        Self {
            controller_addr: "127.0.0.1".to_string(),
            controller_port: 6653,
            datapath_id: 0x1,
            openflow_version: OFP_VERSION_1_3,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PortCounter {
    pub port_no: u32,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Clone)]
pub struct SwitchState {
    pub flow_table: FlowTable,
    pub status: Arc<Mutex<String>>,
    pub negotiated_version: Arc<Mutex<u8>>,
    pub port_counter: Arc<Mutex<PortCounter>>,
    pub packet_in_emitted: Arc<Mutex<u64>>,
}

impl SwitchState {
    pub fn new() -> Self {
        Self {
            flow_table: FlowTable::new(),
            status: Arc::new(Mutex::new("DISCONNECTED".to_string())),
            negotiated_version: Arc::new(Mutex::new(OFP_VERSION_1_3)),
            port_counter: Arc::new(Mutex::new(PortCounter {
                port_no: 1,
                rx_packets: 0,
                tx_packets: 0,
                rx_bytes: 0,
                tx_bytes: 0,
            })),
            packet_in_emitted: Arc::new(Mutex::new(0)),
        }
    }

    pub fn get_status(&self) -> String {
        self.status.lock().clone()
    }

    pub fn get_negotiated_version(&self) -> u8 {
        *self.negotiated_version.lock()
    }
}

#[derive(Clone)]
pub struct MockSwitch {
    pub config: SwitchConfig,
    pub state: SwitchState,
}

impl MockSwitch {
    pub fn new(config: SwitchConfig) -> Self {
        Self {
            config,
            state: SwitchState::new(),
        }
    }

    pub async fn run(&self, shutdown_rx: oneshot::Receiver<()>) -> std::io::Result<()> {
        let addr = format!("{}:{}", self.config.controller_addr, self.config.controller_port);
        info!("switch: connecting to controller at {addr}");
        *self.state.status.lock() = format!("CONNECTING to {addr}");

        let mut stream = match TcpStream::connect(&addr).await {
            Ok(s) => s,
            Err(e) => {
                *self.state.status.lock() = format!("CONNECT FAILED: {e}");
                error!("switch: connect failed: {e}");
                return Err(e);
            }
        };

        // --- Hello handshake (OFP §6.3.1) ---
        // Send our Hello first.
        let our_version = self.config.openflow_version;
        let hello = OfpMessage::Hello {
            version_bitmap: Some((1u32 << OFP_VERSION_1_3) | (1u32 << OFP_VERSION_1_5)),
        };
        let mut xid: u32 = 1;
        write_message(&mut stream, our_version, xid, &hello).await?;
        xid += 1;
        debug!("switch: sent Hello (version={our_version:#x})");

        // Read controller's Hello.
        let (peer_hdr, peer_bytes) = read_message(&mut stream).await?;
        let (_, peer_msg) = parse_message(&peer_bytes)?;
        if !matches!(peer_msg, OfpMessage::Hello { .. }) {
            warn!("switch: expected Hello, got {:?}", peer_msg);
        }
        let version = negotiate_version(our_version, peer_hdr.version)?;
        *self.state.negotiated_version.lock() = version;
        info!(
            "switch: negotiated OpenFlow version {:#x} with controller {}",
            version, addr
        );
        *self.state.status.lock() = format!("CONNECTED v={version:#x}");

        let mut echo_timer = interval(Duration::from_secs(15));
        echo_timer.tick().await; // skip immediate tick

        let mut pkt_in_timer = interval(Duration::from_secs(5));
        pkt_in_timer.tick().await;

        tokio::pin!(shutdown_rx);

        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    info!("switch: shutdown requested");
                    break;
                }
                _ = echo_timer.tick() => {
                    let m = OfpMessage::EchoRequest { data: vec![0xaa; 4] };
                    if let Err(e) = write_message(&mut stream, version, xid, &m).await {
                        warn!("switch: echo write failed: {e}");
                        break;
                    }
                    xid += 1;
                }
                _ = pkt_in_timer.tick() => {
                    let pi = build_synthetic_packet_in();
                    if let Err(e) = write_message(&mut stream, version, xid, &OfpMessage::PacketIn(pi)).await {
                        warn!("switch: packet_in write failed: {e}");
                        break;
                    }
                    xid += 1;
                    {
                        let mut n = self.state.packet_in_emitted.lock();
                        *n += 1;
                    }
                    {
                        let mut pc = self.state.port_counter.lock();
                        pc.rx_packets += 1;
                        pc.rx_bytes += 64;
                    }
                    self.state.flow_table.touch_counters();
                    debug!("switch: emitted synthetic PacketIn");
                }
                read_result = read_message(&mut stream) => {
                    match read_result {
                        Ok((hdr, full)) => {
                            if let Err(e) = self.handle_message(&mut stream, version, hdr, &full).await {
                                warn!("switch: handler error: {e}");
                                break;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                            info!("switch: controller disconnected");
                            break;
                        }
                        Err(e) => {
                            warn!("switch: read error: {e}");
                            break;
                        }
                    }
                }
            }
        }

        *self.state.status.lock() = "DISCONNECTED".to_string();
        Ok(())
    }

    async fn handle_message(
        &self,
        stream: &mut TcpStream,
        version: u8,
        hdr: OfpHeader,
        bytes: &[u8],
    ) -> std::io::Result<()> {
        let (_, msg) = parse_message(bytes)?;
        match msg {
            OfpMessage::Hello { .. } => {} // already handled
            OfpMessage::EchoRequest { data } => {
                debug!("switch: echo request -> reply");
                write_message(stream, version, hdr.xid, &OfpMessage::EchoReply { data }).await?;
            }
            OfpMessage::EchoReply { .. } => {
                debug!("switch: echo reply received");
            }
            OfpMessage::FeaturesRequest => {
                debug!("switch: features request -> reply");
                let reply = FeaturesReply {
                    datapath_id: self.config.datapath_id,
                    n_buffers: 256,
                    n_tables: 1,
                    auxiliary_id: 0,
                    capabilities: 0,
                    ports: vec![PortDesc {
                        port_no: 1,
                        hw_addr: [0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
                        name: "of-port-1".to_string(),
                        state: 0,
                    }],
                };
                write_message(
                    stream,
                    version,
                    hdr.xid,
                    &OfpMessage::FeaturesReply(reply),
                )
                .await?;
            }
            OfpMessage::FlowMod(fm) => {
                info!(
                    "switch: FlowMod cmd={:?} priority={} match-fields={}",
                    fm.command,
                    fm.priority,
                    fm.match_.fields.len()
                );
                self.state.flow_table.apply(&fm);
            }
            OfpMessage::PacketOut(po) => {
                debug!("switch: PacketOut in_port={} data_len={}", po.in_port, po.data.len());
                let mut pc = self.state.port_counter.lock();
                pc.tx_packets += 1;
                pc.tx_bytes += po.data.len() as u64;
            }
            OfpMessage::MultipartRequest(req) => {
                let reply = match req {
                    MultipartRequest::Flow => {
                        MultipartReply::Flow(self.state.flow_table.to_flow_stats())
                    }
                    MultipartRequest::Table => MultipartReply::Table(vec![TableStatsEntry {
                        table_id: 0,
                        active_count: self.state.flow_table.len() as u32,
                        lookup_count: 0,
                        matched_count: 0,
                    }]),
                    MultipartRequest::PortStats { .. } => {
                        let pc = self.state.port_counter.lock().clone();
                        MultipartReply::PortStats(vec![PortStatsEntry {
                            port_no: pc.port_no,
                            rx_packets: pc.rx_packets,
                            tx_packets: pc.tx_packets,
                            rx_bytes: pc.rx_bytes,
                            tx_bytes: pc.tx_bytes,
                        }])
                    }
                };
                write_message(stream, version, hdr.xid, &OfpMessage::MultipartReply(reply))
                    .await?;
            }
            OfpMessage::BarrierRequest => {
                write_message(stream, version, hdr.xid, &OfpMessage::BarrierReply).await?;
            }
            OfpMessage::BarrierReply => {}
            OfpMessage::Error(e) => {
                warn!(
                    "switch: received Error type={} code={}",
                    e.err_type, e.err_code
                );
            }
            other => {
                debug!("switch: unhandled msg {:?}", other);
            }
        }
        Ok(())
    }
}

/// Build a small synthetic PacketIn carrying an Ethernet/IPv4 sample frame
/// so the controller demo "feels alive".
pub fn build_synthetic_packet_in() -> PacketIn {
    // Ethernet (14B): dst aa:bb:cc:dd:ee:ff, src 11:22:33:44:55:66, type=0x0800
    // IPv4   (20B): ver=4 ihl=5 ... src=10.0.0.2 dst=10.0.0.1
    let frame: Vec<u8> = vec![
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // src
        0x08, 0x00, // type IPv4
        // IPv4 header (no options, total len = 20, no payload here)
        0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00,
        0x0a, 0x00, 0x00, 0x02, 0x0a, 0x00, 0x00, 0x01,
    ];
    let total_len = frame.len() as u16;
    PacketIn {
        buffer_id: 0xffff_ffff,
        total_len,
        reason: 0,
        table_id: 0,
        cookie: 0,
        match_: Match {
            fields: vec![OxmField::InPort(1)],
        },
        data: frame,
    }
}
