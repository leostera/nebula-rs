use std::net::Ipv4Addr;

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, rest) = data.as_chunks::<2>();
    for &chunk in chunks {
        sum += u16::from_be_bytes(chunk) as u32;
    }
    if let [last] = rest {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a minimal, valid IPv4 + ICMP echo-request packet — real
/// nebula's tun device only forwards valid IP packets, so a raw payload
/// wouldn't prove anything about the tunnel actually working end to end.
pub fn build_icmp_echo_request(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16) -> Vec<u8> {
    let mut icmp = vec![8u8, 0, 0, 0]; // type=8 (echo request), code=0, checksum placeholder
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(b"nebula-protocol-interop");
    echo_packet(src, dst, icmp)
}

/// Keep the original identifier, sequence and payload for the ping client.
pub fn build_icmp_echo_reply(request: &[u8], src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut icmp = request[20..].to_vec();
    icmp[0] = 0;
    icmp[2..4].fill(0);
    echo_packet(src, dst, icmp)
}

fn echo_packet(src: Ipv4Addr, dst: Ipv4Addr, mut icmp: Vec<u8>) -> Vec<u8> {
    let cksum = checksum(&icmp);
    icmp[2..4].copy_from_slice(&cksum.to_be_bytes());

    let total_len = 20 + icmp.len();
    let mut ip = vec![0x45, 0x00];
    ip.extend_from_slice(&(total_len as u16).to_be_bytes());
    ip.extend_from_slice(&[0x00, 0x00]); // identification
    ip.extend_from_slice(&[0x40, 0x00]); // flags/fragment offset: don't fragment
    ip.push(64); // TTL
    ip.push(1); // protocol = ICMP
    ip.extend_from_slice(&[0x00, 0x00]); // header checksum placeholder
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    let ip_cksum = checksum(&ip);
    ip[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    ip.extend_from_slice(&icmp);
    ip
}
