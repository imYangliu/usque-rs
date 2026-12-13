use usque_rs::{
    icmp::compose_icmp_too_large,
    packet::{prepare_outgoing, validate_incoming},
};

fn options_packet() -> Vec<u8> {
    // IHL=6 with two NOPs, EOL, padding and an eight-byte UDP header.
    vec![
        0x46, 0, 0, 32, 0, 0, 0x40, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 1, 1, 0, 0, 0x20,
        0, 0x20, 1, 0, 8, 0, 0,
    ]
}

#[test]
fn ipv4_options_are_included_in_checksum_and_icmp_quote() {
    let mut pkt = options_packet();
    prepare_outgoing(&mut pkt).unwrap();
    assert_eq!(pkt[8], 63);
    let mut sum: u32 = pkt[..24]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
        .sum();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    assert_eq!(sum, 65535);
    let icmp = compose_icmp_too_large(&pkt, 1280).unwrap();
    assert_eq!(&icmp[28..], pkt.as_slice());
}

#[test]
fn inconsistent_ip_lengths_are_never_forwarded() {
    let mut malformed = Vec::new();
    for ihl in [4, 15] {
        let mut pkt = options_packet();
        pkt[0] = 0x40 | ihl;
        malformed.push(pkt);
    }
    for declared in [0, 23, 31, 33] {
        let mut pkt = options_packet();
        pkt[3] = declared;
        malformed.push(pkt);
    }
    let mut v6 = vec![0u8; 40];
    v6[0] = 0x60;
    v6[5] = 8;
    v6[7] = 64;
    malformed.push(v6);
    for mut pkt in malformed {
        assert!(validate_incoming(&pkt).is_err());
        assert!(prepare_outgoing(&mut pkt).is_err());
    }
}
