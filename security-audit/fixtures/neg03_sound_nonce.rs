// NEG-03: Sound nonce generation via OS CSPRNG
pub fn sound_generate_nonce() -> Result<[u8; 12], getrandom::Error> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce)?;
    Ok(nonce)
}
