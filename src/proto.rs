//! OpenFlow protocol layer — minimal implementation of OpenFlow 1.3 (0x04)
//! and OpenFlow 1.5 (0x06) message types.
//!
//! Wire format follows the ONF OpenFlow Switch Specification:
//!   * v1.3.5 — ofp_header + message bodies (version byte = 0x04)
//!   * v1.5.1 — same header, extended bodies (version byte = 0x06)
//!
//! All integers are big-endian (network byte order).

use serde::Serialize;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::oxm::OxmField;

// ---------------------------------------------------------------------------
// Version codes — OFP_VERSION field (1 byte).
// ---------------------------------------------------------------------------

/// OpenFlow 1.3
pub const OFP_VERSION_1_3: u8 = 0x04;
/// OpenFlow 1.5
pub const OFP_VERSION_1_5: u8 = 0x06;

// ---------------------------------------------------------------------------
// Message types — ofp_type enum.
// ---------------------------------------------------------------------------

/// Subset of `ofp_type` we implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Hello = 0,
    Error = 1,
    EchoRequest = 2,
    EchoReply = 3,
    FeaturesRequest = 5,
    FeaturesReply = 6,
    PacketIn = 10,
    PacketOut = 13,
    FlowMod = 14,
    MultipartRequest = 18,
    MultipartReply = 19,
    BarrierRequest = 20,
    BarrierReply = 21,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Hello),
            1 => Some(Self::Error),
            2 => Some(Self::EchoRequest),
            3 => Some(Self::EchoReply),
            5 => Some(Self::FeaturesRequest),
            6 => Some(Self::FeaturesReply),
            10 => Some(Self::PacketIn),
            13 => Some(Self::PacketOut),
            14 => Some(Self::FlowMod),
            18 => Some(Self::MultipartRequest),
            19 => Some(Self::MultipartReply),
            20 => Some(Self::BarrierRequest),
            21 => Some(Self::BarrierReply),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Common 8-byte header — ofp_header.
// ---------------------------------------------------------------------------

/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |    Version    |     Type      |          Length               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                    Transaction ID (xid)                       |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy)]
pub struct OfpHeader {
    pub version: u8,
    pub msg_type: u8,
    pub length: u16,
    pub xid: u32,
}

impl OfpHeader {
    pub const SIZE: usize = 8;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0] = self.version;
        buf[1] = self.msg_type;
        buf[2..4].copy_from_slice(&self.length.to_be_bytes());
        buf[4..8].copy_from_slice(&self.xid.to_be_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> io::Result<Self> {
        if buf.len() < Self::SIZE {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "ofp header too short"));
        }
        Ok(Self {
            version: buf[0],
            msg_type: buf[1],
            length: u16::from_be_bytes([buf[2], buf[3]]),
            xid: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }
}

// ---------------------------------------------------------------------------
// Error codes — ofp_error_type / ofp_bad_request_code.
// ---------------------------------------------------------------------------

pub const OFPET_BAD_REQUEST: u16 = 1;
pub const OFPBRC_BAD_VERSION: u16 = 0;

#[derive(Debug, Clone)]
pub struct ErrorMsg {
    pub err_type: u16,
    pub err_code: u16,
    /// Original message bytes (or excerpt).
    pub data: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Port description — simplified `ofp_port` (32-byte snippet for FeaturesReply
// in 1.3; in 1.5 ports are returned via PortDesc multipart, so for our
// FeaturesReply we just keep a small synthetic vector).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct PortDesc {
    pub port_no: u32,
    pub hw_addr: [u8; 6],
    pub name: String,
    pub state: u32,
}

// ---------------------------------------------------------------------------
// FeaturesReply — ofp_switch_features.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct FeaturesReply {
    pub datapath_id: u64,
    pub n_buffers: u32,
    pub n_tables: u8,
    pub auxiliary_id: u8,
    pub capabilities: u32,
    /// Only populated for 1.3; in 1.5 we still encode an empty trailer.
    pub ports: Vec<PortDesc>,
}

// ---------------------------------------------------------------------------
// FlowMod — ofp_flow_mod (simplified).
// ---------------------------------------------------------------------------

/// `ofp_flow_mod_command` (high-nibble of `command` field in v1.0; full u8 in 1.3+).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[repr(u8)]
pub enum FlowModCommand {
    Add = 0,
    Modify = 1,
    ModifyStrict = 2,
    Delete = 3,
    DeleteStrict = 4,
}

impl FlowModCommand {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Add),
            1 => Some(Self::Modify),
            2 => Some(Self::ModifyStrict),
            3 => Some(Self::Delete),
            4 => Some(Self::DeleteStrict),
            _ => None,
        }
    }
}

/// Match (OXM TLV list).  Identical wire format in 1.3 and 1.5.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Match {
    pub fields: Vec<OxmField>,
}

impl Match {
    /// Encode the full ofp_match: type(1) + length + OXM TLVs + 8-byte alignment padding.
    pub fn encode(&self) -> Vec<u8> {
        let mut tlvs = Vec::new();
        for f in &self.fields {
            tlvs.extend_from_slice(&f.encode());
        }
        let length = 4 + tlvs.len(); // 4 = type+length header
        let mut out = Vec::with_capacity((length + 7) & !7);
        out.extend_from_slice(&1u16.to_be_bytes()); // OFPMT_OXM
        out.extend_from_slice(&(length as u16).to_be_bytes());
        out.extend_from_slice(&tlvs);
        // Pad to 8-byte boundary.
        while out.len() % 8 != 0 {
            out.push(0);
        }
        out
    }

    pub fn decode(buf: &[u8]) -> io::Result<(Self, usize)> {
        if buf.len() < 4 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "match header too short"));
        }
        let _match_type = u16::from_be_bytes([buf[0], buf[1]]);
        let length = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if length < 4 || length > buf.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "match length out of range"));
        }
        let padded = (length + 7) & !7;
        let fields = OxmField::decode_all(&buf[4..length])?;
        Ok((Self { fields }, padded))
    }
}

/// A single Action (output, set-field).  Simplified: we only encode the two
/// types the demo exercises.
#[derive(Debug, Clone, Serialize)]
pub enum Action {
    /// OFPAT_OUTPUT: port + max_len.
    Output { port: u32, max_len: u16 },
    /// OFPAT_SET_FIELD: wraps a single OXM TLV.
    SetField(OxmField),
}

impl Action {
    /// Each action is 8-byte aligned.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Output { port, max_len } => {
                // type=0 (OFPAT_OUTPUT), len=16, port:4, max_len:2, pad:6
                let mut out = Vec::with_capacity(16);
                out.extend_from_slice(&0u16.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&port.to_be_bytes());
                out.extend_from_slice(&max_len.to_be_bytes());
                out.extend_from_slice(&[0u8; 6]);
                out
            }
            Self::SetField(field) => {
                // type=25 (OFPAT_SET_FIELD), len = 4 + tlv padded to 8
                let tlv = field.encode();
                let unpadded = 4 + tlv.len();
                let padded = (unpadded + 7) & !7;
                let mut out = Vec::with_capacity(padded);
                out.extend_from_slice(&25u16.to_be_bytes());
                out.extend_from_slice(&(padded as u16).to_be_bytes());
                out.extend_from_slice(&tlv);
                while out.len() < padded {
                    out.push(0);
                }
                out
            }
        }
    }

    pub fn decode_all(buf: &[u8]) -> io::Result<Vec<Self>> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 4 <= buf.len() {
            let atype = u16::from_be_bytes([buf[i], buf[i + 1]]);
            let alen = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
            if alen < 8 || i + alen > buf.len() {
                break;
            }
            match atype {
                0 if alen >= 16 => {
                    let port = u32::from_be_bytes([
                        buf[i + 4],
                        buf[i + 5],
                        buf[i + 6],
                        buf[i + 7],
                    ]);
                    let max_len = u16::from_be_bytes([buf[i + 8], buf[i + 9]]);
                    out.push(Self::Output { port, max_len });
                }
                25 => {
                    let tlv = &buf[i + 4..i + alen];
                    let fields = OxmField::decode_all(tlv)?;
                    if let Some(field) = fields.into_iter().next() {
                        out.push(Self::SetField(field));
                    }
                }
                _ => {} // skip unknown
            }
            i += alen;
        }
        Ok(out)
    }
}

/// A single Instruction.  We only model APPLY_ACTIONS (type=4) which is the
/// one the demo needs.
#[derive(Debug, Clone, Serialize)]
pub enum Instruction {
    ApplyActions(Vec<Action>),
}

impl Instruction {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::ApplyActions(actions) => {
                let mut acts = Vec::new();
                for a in actions {
                    acts.extend_from_slice(&a.encode());
                }
                // type=4, len=8 + acts.len(), pad=4
                let total = 8 + acts.len();
                let mut out = Vec::with_capacity(total);
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&(total as u16).to_be_bytes());
                out.extend_from_slice(&[0u8; 4]);
                out.extend_from_slice(&acts);
                out
            }
        }
    }

    pub fn decode_all(buf: &[u8]) -> io::Result<Vec<Self>> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 4 <= buf.len() {
            let itype = u16::from_be_bytes([buf[i], buf[i + 1]]);
            let ilen = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
            if ilen < 8 || i + ilen > buf.len() {
                break;
            }
            if itype == 4 {
                // APPLY_ACTIONS: 4-byte pad after header, then actions.
                let actions = Action::decode_all(&buf[i + 8..i + ilen])?;
                out.push(Self::ApplyActions(actions));
            }
            i += ilen;
        }
        Ok(out)
    }
}

/// `ofp_flow_mod` body (omits the 8-byte header).
///
/// Layout (1.3): cookie(8) | cookie_mask(8) | table_id(1) | command(1) |
///   idle_timeout(2) | hard_timeout(2) | priority(2) | buffer_id(4) |
///   out_port(4) | out_group(4) | flags(2) | pad(2) | match | instructions
///
/// In 1.5 a 2-byte `importance` field replaces the second pad — encoded
/// only when `version == OFP_VERSION_1_5`.
#[derive(Debug, Clone, Serialize)]
pub struct FlowMod {
    pub cookie: u64,
    pub cookie_mask: u64,
    pub table_id: u8,
    pub command: FlowModCommand,
    pub idle_timeout: u16,
    pub hard_timeout: u16,
    pub priority: u16,
    pub buffer_id: u32,
    pub out_port: u32,
    pub out_group: u32,
    pub flags: u16,
    /// Only meaningful for v1.5 (OpenFlow 1.5 §A.3.4.1).
    pub importance: u16,
    pub match_: Match,
    pub instructions: Vec<Instruction>,
}

impl FlowMod {
    pub fn encode(&self, version: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.cookie.to_be_bytes());
        out.extend_from_slice(&self.cookie_mask.to_be_bytes());
        out.push(self.table_id);
        out.push(self.command as u8);
        out.extend_from_slice(&self.idle_timeout.to_be_bytes());
        out.extend_from_slice(&self.hard_timeout.to_be_bytes());
        out.extend_from_slice(&self.priority.to_be_bytes());
        out.extend_from_slice(&self.buffer_id.to_be_bytes());
        out.extend_from_slice(&self.out_port.to_be_bytes());
        out.extend_from_slice(&self.out_group.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        if version == OFP_VERSION_1_5 {
            out.extend_from_slice(&self.importance.to_be_bytes());
        } else {
            out.extend_from_slice(&[0u8; 2]); // pad
        }
        out.extend_from_slice(&self.match_.encode());
        for inst in &self.instructions {
            out.extend_from_slice(&inst.encode());
        }
        out
    }

    pub fn decode(buf: &[u8], version: u8) -> io::Result<Self> {
        const FIXED: usize = 40;
        if buf.len() < FIXED {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "flow_mod too short"));
        }
        let cookie = u64::from_be_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let cookie_mask = u64::from_be_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let table_id = buf[16];
        let command = FlowModCommand::from_u8(buf[17])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad command"))?;
        let idle_timeout = u16::from_be_bytes([buf[18], buf[19]]);
        let hard_timeout = u16::from_be_bytes([buf[20], buf[21]]);
        let priority = u16::from_be_bytes([buf[22], buf[23]]);
        let buffer_id = u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let out_port = u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]);
        let out_group = u32::from_be_bytes([buf[32], buf[33], buf[34], buf[35]]);
        let flags = u16::from_be_bytes([buf[36], buf[37]]);
        let importance = if version == OFP_VERSION_1_5 {
            u16::from_be_bytes([buf[38], buf[39]])
        } else {
            0
        };
        let (match_, consumed) = Match::decode(&buf[FIXED..])?;
        let inst_buf = &buf[FIXED + consumed..];
        let instructions = Instruction::decode_all(inst_buf)?;
        Ok(Self {
            cookie,
            cookie_mask,
            table_id,
            command,
            idle_timeout,
            hard_timeout,
            priority,
            buffer_id,
            out_port,
            out_group,
            flags,
            importance,
            match_,
            instructions,
        })
    }
}

// ---------------------------------------------------------------------------
// PacketIn — ofp_packet_in (simplified to the parts the demo needs).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct PacketIn {
    pub buffer_id: u32,
    pub total_len: u16,
    pub reason: u8,
    pub table_id: u8,
    pub cookie: u64,
    pub match_: Match,
    pub data: Vec<u8>,
}

impl PacketIn {
    /// Identical wire layout in 1.3 and 1.5 for the fields we emit.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + self.data.len());
        out.extend_from_slice(&self.buffer_id.to_be_bytes());
        out.extend_from_slice(&self.total_len.to_be_bytes());
        out.push(self.reason);
        out.push(self.table_id);
        out.extend_from_slice(&self.cookie.to_be_bytes());
        out.extend_from_slice(&self.match_.encode());
        // 2 bytes of pad before the data.
        out.extend_from_slice(&[0u8; 2]);
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(buf: &[u8]) -> io::Result<Self> {
        if buf.len() < 16 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "packet_in too short"));
        }
        let buffer_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let total_len = u16::from_be_bytes([buf[4], buf[5]]);
        let reason = buf[6];
        let table_id = buf[7];
        let cookie = u64::from_be_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let (match_, consumed) = Match::decode(&buf[16..])?;
        let off = 16 + consumed + 2;
        let data = if off <= buf.len() { buf[off..].to_vec() } else { Vec::new() };
        Ok(Self {
            buffer_id,
            total_len,
            reason,
            table_id,
            cookie,
            match_,
            data,
        })
    }
}

// ---------------------------------------------------------------------------
// PacketOut — ofp_packet_out (simplified).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct PacketOut {
    pub buffer_id: u32,
    pub in_port: u32,
    pub actions: Vec<Action>,
    pub data: Vec<u8>,
}

impl PacketOut {
    pub fn encode(&self) -> Vec<u8> {
        let mut acts = Vec::new();
        for a in &self.actions {
            acts.extend_from_slice(&a.encode());
        }
        let actions_len = acts.len() as u16;
        // buffer_id(4) | in_port(4) | actions_len(2) | pad(6) | actions | data
        let mut out = Vec::with_capacity(16 + acts.len() + self.data.len());
        out.extend_from_slice(&self.buffer_id.to_be_bytes());
        out.extend_from_slice(&self.in_port.to_be_bytes());
        out.extend_from_slice(&actions_len.to_be_bytes());
        out.extend_from_slice(&[0u8; 6]);
        out.extend_from_slice(&acts);
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(buf: &[u8]) -> io::Result<Self> {
        if buf.len() < 16 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "packet_out too short"));
        }
        let buffer_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let in_port = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let actions_len = u16::from_be_bytes([buf[8], buf[9]]) as usize;
        let act_start = 16;
        let act_end = act_start + actions_len;
        if act_end > buf.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "actions_len overflow"));
        }
        let actions = Action::decode_all(&buf[act_start..act_end])?;
        let data = buf[act_end..].to_vec();
        Ok(Self {
            buffer_id,
            in_port,
            actions,
            data,
        })
    }
}

// ---------------------------------------------------------------------------
// Multipart — ofp_multipart_request / reply (we model FlowStats, PortStats,
// TableStats).
// ---------------------------------------------------------------------------

pub const OFPMP_FLOW: u16 = 1;
pub const OFPMP_TABLE: u16 = 3;
pub const OFPMP_PORT_STATS: u16 = 4;

#[derive(Debug, Clone)]
pub enum MultipartRequest {
    Flow,
    Table,
    PortStats { port_no: u32 },
}

impl MultipartRequest {
    pub fn type_code(&self) -> u16 {
        match self {
            Self::Flow => OFPMP_FLOW,
            Self::Table => OFPMP_TABLE,
            Self::PortStats { .. } => OFPMP_PORT_STATS,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        // header: type(2) | flags(2) | pad(4) | body
        let mut out = Vec::new();
        out.extend_from_slice(&self.type_code().to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&[0u8; 4]);
        match self {
            Self::Flow => {
                // ofp_flow_stats_request: table_id(1) | pad(3) | out_port(4) | out_group(4)
                //                       | pad(4) | cookie(8) | cookie_mask(8) | match
                out.push(0xff); // OFPTT_ALL
                out.extend_from_slice(&[0u8; 3]);
                out.extend_from_slice(&0xffff_ffffu32.to_be_bytes()); // OFPP_ANY
                out.extend_from_slice(&0xffff_ffffu32.to_be_bytes()); // OFPG_ANY
                out.extend_from_slice(&[0u8; 4]);
                out.extend_from_slice(&0u64.to_be_bytes());
                out.extend_from_slice(&0u64.to_be_bytes());
                out.extend_from_slice(&Match::default().encode());
            }
            Self::Table => {} // empty body
            Self::PortStats { port_no } => {
                out.extend_from_slice(&port_no.to_be_bytes());
                out.extend_from_slice(&[0u8; 4]);
            }
        }
        out
    }

    pub fn decode(buf: &[u8]) -> io::Result<Self> {
        if buf.len() < 8 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "mp req too short"));
        }
        let mp_type = u16::from_be_bytes([buf[0], buf[1]]);
        let body = &buf[8..];
        match mp_type {
            OFPMP_FLOW => Ok(Self::Flow),
            OFPMP_TABLE => Ok(Self::Table),
            OFPMP_PORT_STATS => {
                if body.len() < 4 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "portstats req too short"));
                }
                let port_no = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                Ok(Self::PortStats { port_no })
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported mp type")),
        }
    }
}

/// Per-entry data for a flow-stats reply.
#[derive(Debug, Clone, Serialize)]
pub struct FlowStatsEntry {
    pub table_id: u8,
    pub duration_sec: u32,
    pub duration_nsec: u32,
    pub priority: u16,
    pub idle_timeout: u16,
    pub hard_timeout: u16,
    pub flags: u16,
    pub cookie: u64,
    pub packet_count: u64,
    pub byte_count: u64,
    pub match_: Match,
    pub instructions: Vec<Instruction>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortStatsEntry {
    pub port_no: u32,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TableStatsEntry {
    pub table_id: u8,
    pub active_count: u32,
    pub lookup_count: u64,
    pub matched_count: u64,
}

#[derive(Debug, Clone)]
pub enum MultipartReply {
    Flow(Vec<FlowStatsEntry>),
    Table(Vec<TableStatsEntry>),
    PortStats(Vec<PortStatsEntry>),
}

impl MultipartReply {
    pub fn type_code(&self) -> u16 {
        match self {
            Self::Flow(_) => OFPMP_FLOW,
            Self::Table(_) => OFPMP_TABLE,
            Self::PortStats(_) => OFPMP_PORT_STATS,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.type_code().to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&[0u8; 4]);
        match self {
            Self::Flow(entries) => {
                for e in entries {
                    let match_bytes = e.match_.encode();
                    let mut inst_bytes = Vec::new();
                    for inst in &e.instructions {
                        inst_bytes.extend_from_slice(&inst.encode());
                    }
                    // length(2) + table_id(1) + pad(1) + duration_sec(4) + duration_nsec(4)
                    //   + priority(2) + idle(2) + hard(2) + flags(2) + pad(4)
                    //   + cookie(8) + packet_count(8) + byte_count(8)
                    //   = 48 + match + insts
                    let body_len = 48 + match_bytes.len() + inst_bytes.len();
                    out.extend_from_slice(&(body_len as u16).to_be_bytes());
                    out.push(e.table_id);
                    out.push(0); // pad
                    out.extend_from_slice(&e.duration_sec.to_be_bytes());
                    out.extend_from_slice(&e.duration_nsec.to_be_bytes());
                    out.extend_from_slice(&e.priority.to_be_bytes());
                    out.extend_from_slice(&e.idle_timeout.to_be_bytes());
                    out.extend_from_slice(&e.hard_timeout.to_be_bytes());
                    out.extend_from_slice(&e.flags.to_be_bytes());
                    out.extend_from_slice(&[0u8; 4]);
                    out.extend_from_slice(&e.cookie.to_be_bytes());
                    out.extend_from_slice(&e.packet_count.to_be_bytes());
                    out.extend_from_slice(&e.byte_count.to_be_bytes());
                    out.extend_from_slice(&match_bytes);
                    out.extend_from_slice(&inst_bytes);
                }
            }
            Self::Table(entries) => {
                for e in entries {
                    out.push(e.table_id);
                    out.extend_from_slice(&[0u8; 3]);
                    out.extend_from_slice(&e.active_count.to_be_bytes());
                    out.extend_from_slice(&e.lookup_count.to_be_bytes());
                    out.extend_from_slice(&e.matched_count.to_be_bytes());
                }
            }
            Self::PortStats(entries) => {
                for e in entries {
                    out.extend_from_slice(&e.port_no.to_be_bytes());
                    out.extend_from_slice(&[0u8; 4]);
                    out.extend_from_slice(&e.rx_packets.to_be_bytes());
                    out.extend_from_slice(&e.tx_packets.to_be_bytes());
                    out.extend_from_slice(&e.rx_bytes.to_be_bytes());
                    out.extend_from_slice(&e.tx_bytes.to_be_bytes());
                    out.extend_from_slice(&[0u8; 64]); // remaining padding for full ofp_port_stats
                }
            }
        }
        out
    }

    pub fn decode(buf: &[u8], version: u8) -> io::Result<Self> {
        if buf.len() < 8 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "mp reply too short"));
        }
        let mp_type = u16::from_be_bytes([buf[0], buf[1]]);
        let body = &buf[8..];
        match mp_type {
            OFPMP_FLOW => {
                let mut entries = Vec::new();
                let mut i = 0;
                while i + 48 <= body.len() {
                    let len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
                    if len < 48 || i + len > body.len() {
                        break;
                    }
                    let table_id = body[i + 2];
                    let duration_sec = u32::from_be_bytes([
                        body[i + 4],
                        body[i + 5],
                        body[i + 6],
                        body[i + 7],
                    ]);
                    let duration_nsec = u32::from_be_bytes([
                        body[i + 8],
                        body[i + 9],
                        body[i + 10],
                        body[i + 11],
                    ]);
                    let priority = u16::from_be_bytes([body[i + 12], body[i + 13]]);
                    let idle_timeout = u16::from_be_bytes([body[i + 14], body[i + 15]]);
                    let hard_timeout = u16::from_be_bytes([body[i + 16], body[i + 17]]);
                    let flags = u16::from_be_bytes([body[i + 18], body[i + 19]]);
                    let cookie = u64::from_be_bytes([
                        body[i + 24],
                        body[i + 25],
                        body[i + 26],
                        body[i + 27],
                        body[i + 28],
                        body[i + 29],
                        body[i + 30],
                        body[i + 31],
                    ]);
                    let packet_count = u64::from_be_bytes([
                        body[i + 32],
                        body[i + 33],
                        body[i + 34],
                        body[i + 35],
                        body[i + 36],
                        body[i + 37],
                        body[i + 38],
                        body[i + 39],
                    ]);
                    let byte_count = u64::from_be_bytes([
                        body[i + 40],
                        body[i + 41],
                        body[i + 42],
                        body[i + 43],
                        body[i + 44],
                        body[i + 45],
                        body[i + 46],
                        body[i + 47],
                    ]);
                    let (match_, consumed) = Match::decode(&body[i + 48..i + len])?;
                    let inst_buf = &body[i + 48 + consumed..i + len];
                    let instructions = Instruction::decode_all(inst_buf)?;
                    entries.push(FlowStatsEntry {
                        table_id,
                        duration_sec,
                        duration_nsec,
                        priority,
                        idle_timeout,
                        hard_timeout,
                        flags,
                        cookie,
                        packet_count,
                        byte_count,
                        match_,
                        instructions,
                    });
                    i += len;
                }
                Ok(Self::Flow(entries))
            }
            OFPMP_TABLE => {
                let mut entries = Vec::new();
                let stride = 24;
                let mut i = 0;
                while i + stride <= body.len() {
                    let table_id = body[i];
                    let active_count = u32::from_be_bytes([
                        body[i + 4],
                        body[i + 5],
                        body[i + 6],
                        body[i + 7],
                    ]);
                    let lookup_count = u64::from_be_bytes([
                        body[i + 8],
                        body[i + 9],
                        body[i + 10],
                        body[i + 11],
                        body[i + 12],
                        body[i + 13],
                        body[i + 14],
                        body[i + 15],
                    ]);
                    let matched_count = u64::from_be_bytes([
                        body[i + 16],
                        body[i + 17],
                        body[i + 18],
                        body[i + 19],
                        body[i + 20],
                        body[i + 21],
                        body[i + 22],
                        body[i + 23],
                    ]);
                    entries.push(TableStatsEntry {
                        table_id,
                        active_count,
                        lookup_count,
                        matched_count,
                    });
                    i += stride;
                }
                Ok(Self::Table(entries))
            }
            OFPMP_PORT_STATS => {
                let mut entries = Vec::new();
                // simplified stride
                let stride = 104;
                let mut i = 0;
                while i + 40 <= body.len() {
                    let port_no = u32::from_be_bytes([
                        body[i],
                        body[i + 1],
                        body[i + 2],
                        body[i + 3],
                    ]);
                    let rx_packets = u64::from_be_bytes([
                        body[i + 8],
                        body[i + 9],
                        body[i + 10],
                        body[i + 11],
                        body[i + 12],
                        body[i + 13],
                        body[i + 14],
                        body[i + 15],
                    ]);
                    let tx_packets = u64::from_be_bytes([
                        body[i + 16],
                        body[i + 17],
                        body[i + 18],
                        body[i + 19],
                        body[i + 20],
                        body[i + 21],
                        body[i + 22],
                        body[i + 23],
                    ]);
                    let rx_bytes = u64::from_be_bytes([
                        body[i + 24],
                        body[i + 25],
                        body[i + 26],
                        body[i + 27],
                        body[i + 28],
                        body[i + 29],
                        body[i + 30],
                        body[i + 31],
                    ]);
                    let tx_bytes = u64::from_be_bytes([
                        body[i + 32],
                        body[i + 33],
                        body[i + 34],
                        body[i + 35],
                        body[i + 36],
                        body[i + 37],
                        body[i + 38],
                        body[i + 39],
                    ]);
                    entries.push(PortStatsEntry {
                        port_no,
                        rx_packets,
                        tx_packets,
                        rx_bytes,
                        tx_bytes,
                    });
                    if i + stride <= body.len() {
                        i += stride;
                    } else {
                        break;
                    }
                }
                let _ = version;
                Ok(Self::PortStats(entries))
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported mp reply type")),
        }
    }
}

// ---------------------------------------------------------------------------
// High-level OfpMessage enum
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum OfpMessage {
    Hello { version_bitmap: Option<u32> },
    EchoRequest { data: Vec<u8> },
    EchoReply { data: Vec<u8> },
    FeaturesRequest,
    FeaturesReply(FeaturesReply),
    FlowMod(FlowMod),
    PacketIn(PacketIn),
    PacketOut(PacketOut),
    MultipartRequest(MultipartRequest),
    MultipartReply(MultipartReply),
    BarrierRequest,
    BarrierReply,
    Error(ErrorMsg),
}

impl OfpMessage {
    pub fn msg_type_code(&self) -> u8 {
        match self {
            Self::Hello { .. } => MsgType::Hello as u8,
            Self::EchoRequest { .. } => MsgType::EchoRequest as u8,
            Self::EchoReply { .. } => MsgType::EchoReply as u8,
            Self::FeaturesRequest => MsgType::FeaturesRequest as u8,
            Self::FeaturesReply(_) => MsgType::FeaturesReply as u8,
            Self::FlowMod(_) => MsgType::FlowMod as u8,
            Self::PacketIn(_) => MsgType::PacketIn as u8,
            Self::PacketOut(_) => MsgType::PacketOut as u8,
            Self::MultipartRequest(_) => MsgType::MultipartRequest as u8,
            Self::MultipartReply(_) => MsgType::MultipartReply as u8,
            Self::BarrierRequest => MsgType::BarrierRequest as u8,
            Self::BarrierReply => MsgType::BarrierReply as u8,
            Self::Error(_) => MsgType::Error as u8,
        }
    }

    fn encode_body(&self, version: u8) -> Vec<u8> {
        match self {
            Self::Hello { version_bitmap } => {
                // Hello body: optional ofp_hello_elem_versionbitmap (type=1, len=8, bitmaps).
                if let Some(bm) = version_bitmap {
                    let mut out = Vec::with_capacity(8);
                    out.extend_from_slice(&1u16.to_be_bytes()); // type
                    out.extend_from_slice(&8u16.to_be_bytes()); // length
                    out.extend_from_slice(&bm.to_be_bytes());
                    out
                } else {
                    Vec::new()
                }
            }
            Self::EchoRequest { data } | Self::EchoReply { data } => data.clone(),
            Self::FeaturesRequest => Vec::new(),
            Self::FeaturesReply(fr) => {
                let mut out = Vec::with_capacity(32);
                out.extend_from_slice(&fr.datapath_id.to_be_bytes());
                out.extend_from_slice(&fr.n_buffers.to_be_bytes());
                out.push(fr.n_tables);
                out.push(fr.auxiliary_id);
                out.extend_from_slice(&[0u8; 2]); // pad
                out.extend_from_slice(&fr.capabilities.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes()); // reserved
                // In v1.3, ports follow as an array of `ofp_port` (64 bytes each).
                if version == OFP_VERSION_1_3 {
                    for p in &fr.ports {
                        out.extend_from_slice(&p.port_no.to_be_bytes());
                        out.extend_from_slice(&[0u8; 4]); // pad
                        out.extend_from_slice(&p.hw_addr);
                        out.extend_from_slice(&[0u8; 2]); // pad2
                        let mut name = [0u8; 16];
                        let n = p.name.as_bytes();
                        let copy = n.len().min(15);
                        name[..copy].copy_from_slice(&n[..copy]);
                        out.extend_from_slice(&name);
                        out.extend_from_slice(&0u32.to_be_bytes()); // config
                        out.extend_from_slice(&p.state.to_be_bytes());
                        // 6 * u32 features fields
                        out.extend_from_slice(&[0u8; 24]);
                    }
                }
                out
            }
            Self::FlowMod(fm) => fm.encode(version),
            Self::PacketIn(pi) => pi.encode(),
            Self::PacketOut(po) => po.encode(),
            Self::MultipartRequest(mr) => mr.encode(),
            Self::MultipartReply(mr) => mr.encode(),
            Self::BarrierRequest | Self::BarrierReply => Vec::new(),
            Self::Error(err) => {
                let mut out = Vec::with_capacity(4 + err.data.len());
                out.extend_from_slice(&err.err_type.to_be_bytes());
                out.extend_from_slice(&err.err_code.to_be_bytes());
                out.extend_from_slice(&err.data);
                out
            }
        }
    }

    pub fn encode(&self, version: u8, xid: u32) -> Vec<u8> {
        let body = self.encode_body(version);
        let length = (OfpHeader::SIZE + body.len()) as u16;
        let hdr = OfpHeader {
            version,
            msg_type: self.msg_type_code(),
            length,
            xid,
        };
        let mut out = Vec::with_capacity(length as usize);
        out.extend_from_slice(&hdr.encode());
        out.extend_from_slice(&body);
        out
    }

    pub fn decode(buf: &[u8]) -> io::Result<(OfpHeader, Self)> {
        if buf.len() < OfpHeader::SIZE {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "ofp msg too short"));
        }
        let hdr = OfpHeader::decode(buf)?;
        let body = &buf[OfpHeader::SIZE..hdr.length as usize];
        let msg = Self::decode_body(hdr.version, hdr.msg_type, body)?;
        Ok((hdr, msg))
    }

    fn decode_body(version: u8, msg_type: u8, body: &[u8]) -> io::Result<Self> {
        let mt = MsgType::from_u8(msg_type).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown ofp_type {msg_type}"),
            )
        })?;
        match mt {
            MsgType::Hello => {
                // Try to parse one versionbitmap element; ignore anything else.
                let mut bitmap = None;
                let mut i = 0;
                while i + 4 <= body.len() {
                    let etype = u16::from_be_bytes([body[i], body[i + 1]]);
                    let elen = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
                    if elen < 4 || i + elen > body.len() {
                        break;
                    }
                    if etype == 1 && elen >= 8 {
                        bitmap = Some(u32::from_be_bytes([
                            body[i + 4],
                            body[i + 5],
                            body[i + 6],
                            body[i + 7],
                        ]));
                    }
                    i += (elen + 7) & !7;
                }
                Ok(Self::Hello { version_bitmap: bitmap })
            }
            MsgType::EchoRequest => Ok(Self::EchoRequest { data: body.to_vec() }),
            MsgType::EchoReply => Ok(Self::EchoReply { data: body.to_vec() }),
            MsgType::FeaturesRequest => Ok(Self::FeaturesRequest),
            MsgType::FeaturesReply => {
                if body.len() < 24 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "features_reply short"));
                }
                let datapath_id = u64::from_be_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                let n_buffers = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
                let n_tables = body[12];
                let auxiliary_id = body[13];
                let capabilities = u32::from_be_bytes([body[16], body[17], body[18], body[19]]);
                let mut ports = Vec::new();
                if version == OFP_VERSION_1_3 {
                    let mut i = 24;
                    let port_stride = 64;
                    while i + port_stride <= body.len() {
                        let port_no = u32::from_be_bytes([
                            body[i],
                            body[i + 1],
                            body[i + 2],
                            body[i + 3],
                        ]);
                        let mut hw_addr = [0u8; 6];
                        hw_addr.copy_from_slice(&body[i + 8..i + 14]);
                        let mut name_bytes = body[i + 16..i + 32].to_vec();
                        if let Some(zero) = name_bytes.iter().position(|&b| b == 0) {
                            name_bytes.truncate(zero);
                        }
                        let name = String::from_utf8_lossy(&name_bytes).to_string();
                        let state = u32::from_be_bytes([
                            body[i + 36],
                            body[i + 37],
                            body[i + 38],
                            body[i + 39],
                        ]);
                        ports.push(PortDesc {
                            port_no,
                            hw_addr,
                            name,
                            state,
                        });
                        i += port_stride;
                    }
                }
                Ok(Self::FeaturesReply(FeaturesReply {
                    datapath_id,
                    n_buffers,
                    n_tables,
                    auxiliary_id,
                    capabilities,
                    ports,
                }))
            }
            MsgType::FlowMod => Ok(Self::FlowMod(FlowMod::decode(body, version)?)),
            MsgType::PacketIn => Ok(Self::PacketIn(PacketIn::decode(body)?)),
            MsgType::PacketOut => Ok(Self::PacketOut(PacketOut::decode(body)?)),
            MsgType::MultipartRequest => Ok(Self::MultipartRequest(MultipartRequest::decode(body)?)),
            MsgType::MultipartReply => {
                Ok(Self::MultipartReply(MultipartReply::decode(body, version)?))
            }
            MsgType::BarrierRequest => Ok(Self::BarrierRequest),
            MsgType::BarrierReply => Ok(Self::BarrierReply),
            MsgType::Error => {
                if body.len() < 4 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "error msg too short"));
                }
                let err_type = u16::from_be_bytes([body[0], body[1]]);
                let err_code = u16::from_be_bytes([body[2], body[3]]);
                Ok(Self::Error(ErrorMsg {
                    err_type,
                    err_code,
                    data: body[4..].to_vec(),
                }))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Async framing helpers.
// ---------------------------------------------------------------------------

/// Read one full OpenFlow message from an async stream.  Returns the parsed
/// header plus the raw body bytes (so the caller can decide whether to decode
/// or buffer).
pub async fn read_message<S: AsyncReadExt + Unpin>(
    stream: &mut S,
) -> io::Result<(OfpHeader, Vec<u8>)> {
    let mut hdr_buf = [0u8; OfpHeader::SIZE];
    stream.read_exact(&mut hdr_buf).await?;
    let hdr = OfpHeader::decode(&hdr_buf)?;
    let body_len = (hdr.length as usize).saturating_sub(OfpHeader::SIZE);
    let mut body_buf = vec![0u8; body_len];
    if body_len > 0 {
        stream.read_exact(&mut body_buf).await?;
    }
    let mut full = Vec::with_capacity(OfpHeader::SIZE + body_len);
    full.extend_from_slice(&hdr_buf);
    full.extend_from_slice(&body_buf);
    Ok((hdr, full))
}

/// Write one OpenFlow message to an async stream.
pub async fn write_message<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    version: u8,
    xid: u32,
    msg: &OfpMessage,
) -> io::Result<()> {
    let bytes = msg.encode(version, xid);
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

/// Decode a full message (header + body) into the high-level enum.
pub fn parse_message(bytes: &[u8]) -> io::Result<(OfpHeader, OfpMessage)> {
    OfpMessage::decode(bytes)
}

/// Negotiate version per OF §6.3.1: pick `min(local, peer)`.
pub fn negotiate_version(local: u8, peer: u8) -> io::Result<u8> {
    let v = local.min(peer);
    if v == OFP_VERSION_1_3 || v == OFP_VERSION_1_5 {
        Ok(v)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no common OF version (local={local:#x}, peer={peer:#x})"),
        ))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oxm::OxmField;

    fn roundtrip(version: u8, msg: OfpMessage) -> OfpMessage {
        let bytes = msg.encode(version, 0x4242);
        let (hdr, decoded) = OfpMessage::decode(&bytes).unwrap();
        assert_eq!(hdr.version, version);
        assert_eq!(hdr.xid, 0x4242);
        decoded
    }

    #[test]
    fn header_roundtrip() {
        let h = OfpHeader { version: 0x04, msg_type: 14, length: 80, xid: 0xDEADBEEF };
        let b = h.encode();
        let d = OfpHeader::decode(&b).unwrap();
        assert_eq!(d.version, 0x04);
        assert_eq!(d.length, 80);
        assert_eq!(d.xid, 0xDEADBEEF);
    }

    #[test]
    fn hello_roundtrip_13() {
        let msg = OfpMessage::Hello { version_bitmap: Some(1 << OFP_VERSION_1_3) };
        match roundtrip(OFP_VERSION_1_3, msg) {
            OfpMessage::Hello { version_bitmap } => {
                assert_eq!(version_bitmap, Some(1 << OFP_VERSION_1_3));
            }
            _ => panic!("expected Hello"),
        }
    }

    #[test]
    fn echo_roundtrip() {
        let msg = OfpMessage::EchoRequest { data: vec![1, 2, 3, 4] };
        match roundtrip(OFP_VERSION_1_3, msg) {
            OfpMessage::EchoRequest { data } => assert_eq!(data, vec![1, 2, 3, 4]),
            _ => panic!("expected EchoRequest"),
        }
    }

    #[test]
    fn features_reply_roundtrip_13() {
        let fr = FeaturesReply {
            datapath_id: 0xCAFE_BABE_DEAD_BEEF,
            n_buffers: 256,
            n_tables: 32,
            auxiliary_id: 0,
            capabilities: 0,
            ports: vec![PortDesc {
                port_no: 1,
                hw_addr: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
                name: "eth0".to_string(),
                state: 0,
            }],
        };
        match roundtrip(OFP_VERSION_1_3, OfpMessage::FeaturesReply(fr)) {
            OfpMessage::FeaturesReply(d) => {
                assert_eq!(d.datapath_id, 0xCAFE_BABE_DEAD_BEEF);
                assert_eq!(d.ports.len(), 1);
                assert_eq!(d.ports[0].port_no, 1);
                assert_eq!(d.ports[0].name, "eth0");
            }
            _ => panic!("expected FeaturesReply"),
        }
    }

    fn sample_flow_mod() -> FlowMod {
        FlowMod {
            cookie: 0xDEAD_BEEF,
            cookie_mask: 0,
            table_id: 0,
            command: FlowModCommand::Add,
            idle_timeout: 60,
            hard_timeout: 0,
            priority: 100,
            buffer_id: 0xffff_ffff,
            out_port: 0xffff_ffff,
            out_group: 0xffff_ffff,
            flags: 0,
            importance: 0,
            match_: Match {
                fields: vec![
                    OxmField::InPort(1),
                    OxmField::EthType(0x0800),
                    OxmField::Ipv4Dst(0x0a00_0001),
                ],
            },
            instructions: vec![Instruction::ApplyActions(vec![Action::Output {
                port: 2,
                max_len: 0xffff,
            }])],
        }
    }

    #[test]
    fn flow_mod_roundtrip_13() {
        match roundtrip(OFP_VERSION_1_3, OfpMessage::FlowMod(sample_flow_mod())) {
            OfpMessage::FlowMod(d) => {
                assert_eq!(d.priority, 100);
                assert_eq!(d.idle_timeout, 60);
                assert_eq!(d.match_.fields.len(), 3);
                assert_eq!(d.instructions.len(), 1);
            }
            _ => panic!("expected FlowMod"),
        }
    }

    #[test]
    fn flow_mod_roundtrip_15_importance() {
        let mut fm = sample_flow_mod();
        fm.importance = 7;
        match roundtrip(OFP_VERSION_1_5, OfpMessage::FlowMod(fm)) {
            OfpMessage::FlowMod(d) => {
                assert_eq!(d.importance, 7);
                assert_eq!(d.priority, 100);
            }
            _ => panic!("expected FlowMod"),
        }
    }

    #[test]
    fn packet_in_roundtrip() {
        let pi = PacketIn {
            buffer_id: 0xffff_ffff,
            total_len: 64,
            reason: 0,
            table_id: 0,
            cookie: 0,
            match_: Match {
                fields: vec![OxmField::InPort(1)],
            },
            data: vec![0xde, 0xad, 0xbe, 0xef],
        };
        match roundtrip(OFP_VERSION_1_3, OfpMessage::PacketIn(pi)) {
            OfpMessage::PacketIn(d) => {
                assert_eq!(d.total_len, 64);
                assert_eq!(d.data, vec![0xde, 0xad, 0xbe, 0xef]);
                assert_eq!(d.match_.fields.len(), 1);
            }
            _ => panic!("expected PacketIn"),
        }
    }

    #[test]
    fn multipart_flow_request_roundtrip() {
        match roundtrip(
            OFP_VERSION_1_3,
            OfpMessage::MultipartRequest(MultipartRequest::Flow),
        ) {
            OfpMessage::MultipartRequest(MultipartRequest::Flow) => {}
            other => panic!("expected MP::Flow, got {other:?}"),
        }
    }

    #[test]
    fn multipart_flow_reply_roundtrip() {
        let reply = MultipartReply::Flow(vec![FlowStatsEntry {
            table_id: 0,
            duration_sec: 12,
            duration_nsec: 0,
            priority: 100,
            idle_timeout: 60,
            hard_timeout: 0,
            flags: 0,
            cookie: 0xabcd,
            packet_count: 42,
            byte_count: 1024,
            match_: Match {
                fields: vec![OxmField::InPort(1)],
            },
            instructions: vec![Instruction::ApplyActions(vec![Action::Output {
                port: 2,
                max_len: 0xffff,
            }])],
        }]);
        match roundtrip(OFP_VERSION_1_3, OfpMessage::MultipartReply(reply)) {
            OfpMessage::MultipartReply(MultipartReply::Flow(entries)) => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].packet_count, 42);
                assert_eq!(entries[0].priority, 100);
            }
            _ => panic!("expected MP::Flow reply"),
        }
    }

    #[test]
    fn barrier_roundtrip() {
        match roundtrip(OFP_VERSION_1_3, OfpMessage::BarrierRequest) {
            OfpMessage::BarrierRequest => {}
            _ => panic!("expected BarrierRequest"),
        }
        match roundtrip(OFP_VERSION_1_5, OfpMessage::BarrierReply) {
            OfpMessage::BarrierReply => {}
            _ => panic!("expected BarrierReply"),
        }
    }

    #[test]
    fn version_negotiation() {
        assert_eq!(negotiate_version(OFP_VERSION_1_5, OFP_VERSION_1_3).unwrap(), OFP_VERSION_1_3);
        assert_eq!(negotiate_version(OFP_VERSION_1_5, OFP_VERSION_1_5).unwrap(), OFP_VERSION_1_5);
        assert!(negotiate_version(OFP_VERSION_1_5, 0x01).is_err());
    }
}
