//! OpenFlow eXtensible Match (OXM) TLV encoding/decoding.
//!
//! Each TLV: class:u16 | field:u7 | hm:u1 | length:u8 | value...
//! Class 0x8000 is OFPXMC_OPENFLOW_BASIC.

use serde::{Deserialize, Serialize};
use std::io;

pub const OFPXMC_OPENFLOW_BASIC: u16 = 0x8000;

// OXM field codes (subset of `oxm_ofb_match_fields`).
pub const OXM_OF_IN_PORT: u8 = 0;
pub const OXM_OF_ETH_DST: u8 = 3;
pub const OXM_OF_ETH_SRC: u8 = 4;
pub const OXM_OF_ETH_TYPE: u8 = 5;
pub const OXM_OF_IP_PROTO: u8 = 10;
pub const OXM_OF_IPV4_SRC: u8 = 11;
pub const OXM_OF_IPV4_DST: u8 = 12;
pub const OXM_OF_TCP_SRC: u8 = 13;
pub const OXM_OF_TCP_DST: u8 = 14;
pub const OXM_OF_UDP_SRC: u8 = 15;
pub const OXM_OF_UDP_DST: u8 = 16;

/// A decoded OXM field.  We model the few useful ones; unknown codes are
/// dropped during decode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OxmField {
    InPort(u32),
    EthDst([u8; 6]),
    EthSrc([u8; 6]),
    EthType(u16),
    IpProto(u8),
    Ipv4Src(u32),
    Ipv4Dst(u32),
    TcpSrc(u16),
    TcpDst(u16),
    UdpSrc(u16),
    UdpDst(u16),
}

impl OxmField {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12);
        let (field, value): (u8, Vec<u8>) = match self {
            Self::InPort(p) => (OXM_OF_IN_PORT, p.to_be_bytes().to_vec()),
            Self::EthDst(m) => (OXM_OF_ETH_DST, m.to_vec()),
            Self::EthSrc(m) => (OXM_OF_ETH_SRC, m.to_vec()),
            Self::EthType(t) => (OXM_OF_ETH_TYPE, t.to_be_bytes().to_vec()),
            Self::IpProto(p) => (OXM_OF_IP_PROTO, vec![*p]),
            Self::Ipv4Src(a) => (OXM_OF_IPV4_SRC, a.to_be_bytes().to_vec()),
            Self::Ipv4Dst(a) => (OXM_OF_IPV4_DST, a.to_be_bytes().to_vec()),
            Self::TcpSrc(p) => (OXM_OF_TCP_SRC, p.to_be_bytes().to_vec()),
            Self::TcpDst(p) => (OXM_OF_TCP_DST, p.to_be_bytes().to_vec()),
            Self::UdpSrc(p) => (OXM_OF_UDP_SRC, p.to_be_bytes().to_vec()),
            Self::UdpDst(p) => (OXM_OF_UDP_DST, p.to_be_bytes().to_vec()),
        };
        // class (2)
        out.extend_from_slice(&OFPXMC_OPENFLOW_BASIC.to_be_bytes());
        // field<<1 | hm=0 (1)
        out.push((field << 1) & 0xFE);
        // length (1)
        out.push(value.len() as u8);
        // value
        out.extend_from_slice(&value);
        out
    }

    pub fn decode_all(buf: &[u8]) -> io::Result<Vec<Self>> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 4 <= buf.len() {
            let class = u16::from_be_bytes([buf[i], buf[i + 1]]);
            let field_hm = buf[i + 2];
            let length = buf[i + 3] as usize;
            let value_start = i + 4;
            let value_end = value_start + length;
            if value_end > buf.len() {
                break;
            }
            if class == OFPXMC_OPENFLOW_BASIC && (field_hm & 0x01) == 0 {
                let field = field_hm >> 1;
                let value = &buf[value_start..value_end];
                if let Some(f) = Self::from_raw(field, value) {
                    out.push(f);
                }
            }
            i = value_end;
        }
        Ok(out)
    }

    fn from_raw(field: u8, value: &[u8]) -> Option<Self> {
        match (field, value.len()) {
            (OXM_OF_IN_PORT, 4) => Some(Self::InPort(u32::from_be_bytes([
                value[0], value[1], value[2], value[3],
            ]))),
            (OXM_OF_ETH_DST, 6) => {
                let mut m = [0u8; 6];
                m.copy_from_slice(value);
                Some(Self::EthDst(m))
            }
            (OXM_OF_ETH_SRC, 6) => {
                let mut m = [0u8; 6];
                m.copy_from_slice(value);
                Some(Self::EthSrc(m))
            }
            (OXM_OF_ETH_TYPE, 2) => Some(Self::EthType(u16::from_be_bytes([value[0], value[1]]))),
            (OXM_OF_IP_PROTO, 1) => Some(Self::IpProto(value[0])),
            (OXM_OF_IPV4_SRC, 4) => Some(Self::Ipv4Src(u32::from_be_bytes([
                value[0], value[1], value[2], value[3],
            ]))),
            (OXM_OF_IPV4_DST, 4) => Some(Self::Ipv4Dst(u32::from_be_bytes([
                value[0], value[1], value[2], value[3],
            ]))),
            (OXM_OF_TCP_SRC, 2) => Some(Self::TcpSrc(u16::from_be_bytes([value[0], value[1]]))),
            (OXM_OF_TCP_DST, 2) => Some(Self::TcpDst(u16::from_be_bytes([value[0], value[1]]))),
            (OXM_OF_UDP_SRC, 2) => Some(Self::UdpSrc(u16::from_be_bytes([value[0], value[1]]))),
            (OXM_OF_UDP_DST, 2) => Some(Self::UdpDst(u16::from_be_bytes([value[0], value[1]]))),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_each_field() {
        let fields = vec![
            OxmField::InPort(0x0102_0304),
            OxmField::EthDst([1, 2, 3, 4, 5, 6]),
            OxmField::EthSrc([7, 8, 9, 10, 11, 12]),
            OxmField::EthType(0x0800),
            OxmField::IpProto(6),
            OxmField::Ipv4Src(0x0a00_0001),
            OxmField::Ipv4Dst(0x0a00_0009),
            OxmField::TcpSrc(443),
            OxmField::TcpDst(80),
            OxmField::UdpSrc(53),
            OxmField::UdpDst(123),
        ];
        let mut buf = Vec::new();
        for f in &fields {
            buf.extend_from_slice(&f.encode());
        }
        let decoded = OxmField::decode_all(&buf).unwrap();
        assert_eq!(decoded, fields);
    }
}
