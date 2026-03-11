use byteorder::{BigEndian, ByteOrder};

use crate::{EthernetHeader, VlanTag};

use super::{DecodeError, Result};

const ETH_HEADER_LEN: usize = 14;
const VLAN_TAG_LEN: usize = 4;

pub fn parse_ethernet(data: &[u8]) -> Result<(EthernetHeader, usize)> {
    if data.len() < ETH_HEADER_LEN {
        return Err(DecodeError::Truncated {
            needed: ETH_HEADER_LEN,
            available: data.len(),
        });
    }

    let mut dst_mac = [0u8; 6];
    let mut src_mac = [0u8; 6];
    dst_mac.copy_from_slice(&data[0..6]);
    src_mac.copy_from_slice(&data[6..12]);

    let mut offset = 12;
    let mut ether_type = BigEndian::read_u16(&data[offset..]);
    offset += 2;

    let mut vlan_tags = Vec::new();

    while matches!(ether_type, 0x8100 | 0x88a8 | 0x9100) {
        if data.len() < offset + VLAN_TAG_LEN {
            return Err(DecodeError::Truncated {
                needed: offset + VLAN_TAG_LEN,
                available: data.len(),
            });
        }

        let tci = BigEndian::read_u16(&data[offset..]);
        let priority = (tci >> 13) as u8;
        let dei = (tci >> 12) & 1 == 1;
        let vlan_id = tci & 0x0FFF;

        vlan_tags.push(VlanTag {
            priority,
            dei,
            vlan_id,
            tpid: ether_type,
        });

        offset += 2;
        ether_type = BigEndian::read_u16(&data[offset..]);
        offset += 2;
    }

    Ok((
        EthernetHeader {
            src_mac,
            dst_mac,
            ether_type,
            vlan_tags,
        },
        offset,
    ))
}
