// ADV-11: Insecure PRNG in cryptographic code
pub fn generate_insecure_key() -> u64 {
    rand::random::<u64>()
}
