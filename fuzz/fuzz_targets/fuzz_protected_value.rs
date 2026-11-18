#![no_main]

use libfuzzer_sys::fuzz_target;
use memory_guard::traits::ProtectedValue;
use std::num::NonZeroU32;

fuzz_target!(|data: &[u8]| {
    // 1. Fuzz bool deserialization: must accept 0x00 and 0x01, and reject 0x02..=0xFF safely without UB
    if let Ok(b) = bool::from_slice(data) {
        assert!(data.len() == 1);
        assert!(data[0] == 0 || data[0] == 1);
        let mut buf = [0u8; 1];
        b.copy_to_slice(&mut buf);
        assert_eq!(buf[0], if b { 1 } else { 0 });
    }

    // 2. Fuzz char deserialization: must only accept valid Unicode scalar values
    if let Ok(c) = char::from_slice(data) {
        assert_eq!(data.len(), 4);
        let u = c as u32;
        assert!(u <= 0xD7FF || (u >= 0xE000 && u <= 0x10FFFF));
        let mut buf = [0u8; 4];
        c.copy_to_slice(&mut buf);
        assert_eq!(buf, u.to_ne_bytes());
    }

    // 3. Fuzz NonZeroU32 deserialization: must reject zero
    if let Ok(nz) = NonZeroU32::from_slice(data) {
        assert_eq!(data.len(), 4);
        assert_ne!(nz.get(), 0);
        let mut buf = [0u8; 4];
        nz.copy_to_slice(&mut buf);
        assert_eq!(buf, nz.get().to_ne_bytes());
    }

    // 4. Fuzz u64 deserialization
    if let Ok(val) = u64::from_slice(data) {
        assert_eq!(data.len(), 8);
        let mut buf = [0u8; 8];
        val.copy_to_slice(&mut buf);
        assert_eq!(buf, &data[..8]);
    }

    // 5. Fuzz array [u8; 16] deserialization
    if let Ok(arr) = <[u8; 16]>::from_slice(data) {
        assert_eq!(data.len(), 16);
        let mut buf = [0u8; 16];
        arr.copy_to_slice(&mut buf);
        assert_eq!(&buf, &data[..16]);
    }
});
