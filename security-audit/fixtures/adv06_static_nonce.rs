// ADV-06: Potential static or unpopulated cryptographic nonce
pub const DEFAULT_NONCE: [u8; 12] = [0u8; 12];

pub fn get_nonce() -> [u8; 12] {
    let mut nonce_buf = [0u8; 12];
    nonce_buf
}
