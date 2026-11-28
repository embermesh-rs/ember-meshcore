//! Protocol constants from upstream `MeshCore.h` and `Packet.h`.

/// Maximum packet-hash length (`MeshCore.h:7`).
pub const MAX_HASH_SIZE: usize = 8;
/// Ed25519 public key size (`MeshCore.h:8`).
pub const PUB_KEY_SIZE: usize = 32;
/// Expanded private key size, clamped scalar plus prefix (`MeshCore.h:9`).
pub const PRV_KEY_SIZE: usize = 64;
/// Ed25519 seed size (`MeshCore.h:10`).
pub const SEED_SIZE: usize = 32;
/// Ed25519 signature size (`MeshCore.h:11`).
pub const SIGNATURE_SIZE: usize = 64;
/// Maximum advert app-data size (`MeshCore.h:12`).
pub const MAX_ADVERT_DATA_SIZE: usize = 32;
/// AES-128 key size (`MeshCore.h:13`).
pub const CIPHER_KEY_SIZE: usize = 16;
/// AES block size (`MeshCore.h:14`).
pub const CIPHER_BLOCK_SIZE: usize = 16;
/// Truncated HMAC size in V1 packets (`MeshCore.h:17`).
pub const CIPHER_MAC_SIZE: usize = 2;
/// Source/destination hash size in V1 payloads (`MeshCore.h:18`).
pub const PATH_HASH_SIZE: usize = 1;
/// Maximum payload bytes in a packet (`MeshCore.h:20`).
pub const MAX_PACKET_PAYLOAD: usize = 184;
/// Maximum group-data length (`MeshCore.h:21`).
pub const MAX_GROUP_DATA_LENGTH: usize = MAX_PACKET_PAYLOAD - CIPHER_BLOCK_SIZE - 3;
/// Maximum path bytes in a packet (`MeshCore.h:22`).
pub const MAX_PATH_SIZE: usize = 64;
/// Maximum on-air frame size (`MeshCore.h:23`).
pub const MAX_TRANS_UNIT: usize = 255;
/// Maximum companion serial frame size (DESIGN §3.1).
pub const MAX_FRAME_SIZE: usize = 176;

/// Header mask for the route type (`Packet.h:8`).
pub const PH_ROUTE_MASK: u8 = 0x03;
/// Header shift for the payload type (`Packet.h:9`).
pub const PH_TYPE_SHIFT: u8 = 2;
/// Mask for the payload type after shifting (`Packet.h:10`).
pub const PH_TYPE_MASK: u8 = 0x0F;
/// Header shift for the payload version (`Packet.h:11`).
pub const PH_VER_SHIFT: u8 = 6;
/// Mask for the payload version after shifting (`Packet.h:12`).
pub const PH_VER_MASK: u8 = 0x03;

/// Flood route with transport codes (`Packet.h:14`).
pub const ROUTE_TYPE_TRANSPORT_FLOOD: u8 = 0x00;
/// Flood route; the path is built up hop by hop (`Packet.h:15`).
pub const ROUTE_TYPE_FLOOD: u8 = 0x01;
/// Direct route; the path is supplied (`Packet.h:16`).
pub const ROUTE_TYPE_DIRECT: u8 = 0x02;
/// Direct route with transport codes (`Packet.h:17`).
pub const ROUTE_TYPE_TRANSPORT_DIRECT: u8 = 0x03;

/// Request (`Packet.h:19`).
pub const PAYLOAD_TYPE_REQ: u8 = 0x00;
/// Response to REQ or ANON_REQ (`Packet.h:20`).
pub const PAYLOAD_TYPE_RESPONSE: u8 = 0x01;
/// Plain text message (`Packet.h:21`).
pub const PAYLOAD_TYPE_TXT_MSG: u8 = 0x02;
/// Simple ack (`Packet.h:22`).
pub const PAYLOAD_TYPE_ACK: u8 = 0x03;
/// Node advert (`Packet.h:23`).
pub const PAYLOAD_TYPE_ADVERT: u8 = 0x04;
/// Group text message (`Packet.h:24`).
pub const PAYLOAD_TYPE_GRP_TXT: u8 = 0x05;
/// Group datagram (`Packet.h:25`).
pub const PAYLOAD_TYPE_GRP_DATA: u8 = 0x06;
/// Anonymous request (`Packet.h:26`).
pub const PAYLOAD_TYPE_ANON_REQ: u8 = 0x07;
/// Returned path (`Packet.h:27`).
pub const PAYLOAD_TYPE_PATH: u8 = 0x08;
/// Trace, collecting SNR per hop (`Packet.h:28`).
pub const PAYLOAD_TYPE_TRACE: u8 = 0x09;
/// One packet of a set (`Packet.h:29`).
pub const PAYLOAD_TYPE_MULTIPART: u8 = 0x0A;
/// Control/discovery packet (`Packet.h:30`).
pub const PAYLOAD_TYPE_CONTROL: u8 = 0x0B;
/// Custom raw-bytes packet (`Packet.h:32`).
pub const PAYLOAD_TYPE_RAW_CUSTOM: u8 = 0x0F;

/// Payload version 1: 1-byte hashes, 2-byte MAC (`Packet.h:34`).
pub const PAYLOAD_VER_1: u8 = 0x00;
/// Payload version 2, reserved (`Packet.h:35`).
pub const PAYLOAD_VER_2: u8 = 0x01;
/// Payload version 3, reserved (`Packet.h:36`).
pub const PAYLOAD_VER_3: u8 = 0x02;
/// Payload version 4, reserved (`Packet.h:37`).
pub const PAYLOAD_VER_4: u8 = 0x03;

/// `path_len` mask for the hash count, bits 0-5 (`Packet.h:77`).
pub const PATH_COUNT_MASK: u8 = 63;
/// `path_len` shift for the hash size minus one, bits 6-7 (`Packet.h:76`).
pub const PATH_SIZE_SHIFT: u8 = 6;
/// Header value that marks a packet as do-not-retransmit (`Packet.h:88`).
pub const HEADER_DO_NOT_RETRANSMIT: u8 = 0xFF;
