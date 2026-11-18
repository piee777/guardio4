use std::num::{
    NonZeroI8, NonZeroI16, NonZeroI32, NonZeroI64, NonZeroI128, NonZeroIsize, NonZeroU8,
    NonZeroU16, NonZeroU32, NonZeroU64, NonZeroU128, NonZeroUsize,
};

use crate::error::SecurityError;

/// Marker and serialization trait for types safe to store inside hardware-shielded MemoryGuard containers.
///
/// # Safety
/// Implementing this trait is `unsafe` because the container relies on the following guarantees
/// for memory safety and soundness:
///
/// 1. **No Uninitialized Padding Bytes**:
///    All bytes in `0..std::mem::size_of::<Self>()` must represent initialized data.
///    Structs implementing this trait must have zero padding bytes (`std::mem::size_of::<Self>() == sum of field sizes`).
///    Copying uninitialized padding bytes into slices constitutes undefined behavior under the Rust memory model.
///
/// 2. **Validity Invariant on Deserialization**:
///    `from_slice(src)` MUST validate the byte representation and return `Err(SecurityError::InvalidRepresentation)`
///    if the byte pattern does not correspond to a valid instance of `Self`.
///    It MUST NEVER construct invalid Rust representations (such as invalid `bool`, `char`, `NonZero`, or enum variants).
///
/// 3. **No Indirection / Interior References**:
///    The type must own all of its data inline (`'static`, `Send`, `Sync`).
///    It must NOT contain raw pointers, references, or handles pointing outside the protected container.
///
/// 4. **No Destructive Side Effects on Drop**:
///    The type must be safe to volatile-scrub (`secure_zero`) in place.
pub unsafe trait ProtectedValue: Copy + Send + Sync + 'static {
    /// Copies the value's initialized memory bytes into a destination buffer.
    fn copy_to_slice(&self, dest: &mut [u8]);

    /// Safely reconstructs and validates the value from a raw memory byte slice.
    ///
    /// Returns `Err(SecurityError::InvalidRepresentation)` if the slice length does not
    /// match `size_of::<Self>()` or if the byte pattern represents an invalid value.
    fn from_slice(src: &[u8]) -> Result<Self, SecurityError>
    where
        Self: Sized;
}

// -----------------------------------------------------------------------------
// Safe Implementations for Primitives (Guaranteed Padding-Free & Validated)
// -----------------------------------------------------------------------------

macro_rules! impl_protected_integer {
    ($($t:ty),*) => {
        $(
            unsafe impl ProtectedValue for $t {
                fn copy_to_slice(&self, dest: &mut [u8]) {
                    assert_eq!(
                        dest.len(),
                        std::mem::size_of::<Self>(),
                        "Destination slice length must match size of ProtectedValue"
                    );
                    dest.copy_from_slice(&self.to_ne_bytes());
                }

                fn from_slice(src: &[u8]) -> Result<Self, SecurityError> {
                    let arr: [u8; std::mem::size_of::<Self>()] = src
                        .try_into()
                        .map_err(|_| {
                            SecurityError::InvalidRepresentation(format!(
                                "Slice length {} does not match size of {}",
                                src.len(),
                                std::any::type_name::<Self>()
                            ))
                        })?;
                    Ok(<$t>::from_ne_bytes(arr))
                }
            }
        )*
    };
}

impl_protected_integer!(
    u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, f32, f64
);

// -----------------------------------------------------------------------------
// Restricted Types with Explicit Representation Invariant Validation
// -----------------------------------------------------------------------------

// bool: validity invariant requires bits to strictly be 0x00 or 0x01
unsafe impl ProtectedValue for bool {
    fn copy_to_slice(&self, dest: &mut [u8]) {
        assert_eq!(
            dest.len(),
            1,
            "Destination slice length must match size of bool"
        );
        dest[0] = if *self { 1 } else { 0 };
    }

    fn from_slice(src: &[u8]) -> Result<Self, SecurityError> {
        if src.len() != 1 {
            return Err(SecurityError::InvalidRepresentation(format!(
                "Slice length {} does not match size of bool (1 byte)",
                src.len()
            )));
        }
        match src[0] {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(SecurityError::InvalidRepresentation(format!(
                "Invalid boolean bit pattern: 0x{:02X} (expected 0x00 or 0x01)",
                b
            ))),
        }
    }
}

// char: validity invariant requires 0x0000..=0xD7FF or 0xE000..=0x10FFFF
unsafe impl ProtectedValue for char {
    fn copy_to_slice(&self, dest: &mut [u8]) {
        assert_eq!(
            dest.len(),
            4,
            "Destination slice length must match size of char"
        );
        dest.copy_from_slice(&(*self as u32).to_ne_bytes());
    }

    fn from_slice(src: &[u8]) -> Result<Self, SecurityError> {
        let arr: [u8; 4] = src.try_into().map_err(|_| {
            SecurityError::InvalidRepresentation(format!(
                "Slice length {} does not match size of char (4 bytes)",
                src.len()
            ))
        })?;
        let val = u32::from_ne_bytes(arr);
        char::from_u32(val).ok_or_else(|| {
            SecurityError::InvalidRepresentation(format!(
                "Invalid Unicode scalar value for char: 0x{:08X}",
                val
            ))
        })
    }
}

// NonZero integers: validity invariant requires value != 0
macro_rules! impl_protected_nonzero {
    ($($nonzero:ident, $inner:ident),*) => {
        $(
            unsafe impl ProtectedValue for $nonzero {
                fn copy_to_slice(&self, dest: &mut [u8]) {
                    assert_eq!(
                        dest.len(),
                        std::mem::size_of::<Self>(),
                        "Destination slice length must match size of NonZero"
                    );
                    dest.copy_from_slice(&self.get().to_ne_bytes());
                }

                fn from_slice(src: &[u8]) -> Result<Self, SecurityError> {
                    let arr: [u8; std::mem::size_of::<$inner>()] = src
                        .try_into()
                        .map_err(|_| {
                            SecurityError::InvalidRepresentation(format!(
                                "Slice length {} does not match size of {}",
                                src.len(),
                                std::any::type_name::<Self>()
                            ))
                        })?;
                    let val = <$inner>::from_ne_bytes(arr);
                    $nonzero::new(val).ok_or_else(|| {
                        SecurityError::InvalidRepresentation(format!(
                            "Invalid non-zero representation: value is zero for {}",
                            std::any::type_name::<Self>()
                        ))
                    })
                }
            }
        )*
    };
}

impl_protected_nonzero!(
    NonZeroU8,
    u8,
    NonZeroU16,
    u16,
    NonZeroU32,
    u32,
    NonZeroU64,
    u64,
    NonZeroU128,
    u128,
    NonZeroUsize,
    usize,
    NonZeroI8,
    i8,
    NonZeroI16,
    i16,
    NonZeroI32,
    i32,
    NonZeroI64,
    i64,
    NonZeroI128,
    i128,
    NonZeroIsize,
    isize
);

// Const-generic array implementation: [T; N] for any ProtectedValue
unsafe impl<T: ProtectedValue, const N: usize> ProtectedValue for [T; N] {
    fn copy_to_slice(&self, dest: &mut [u8]) {
        assert_eq!(
            dest.len(),
            std::mem::size_of::<Self>(),
            "Destination slice length must match size of array"
        );
        let elem_size = std::mem::size_of::<T>();
        for (i, elem) in self.iter().enumerate() {
            elem.copy_to_slice(&mut dest[i * elem_size..(i + 1) * elem_size]);
        }
    }

    fn from_slice(src: &[u8]) -> Result<Self, SecurityError> {
        if src.len() != std::mem::size_of::<Self>() {
            return Err(SecurityError::InvalidRepresentation(format!(
                "Slice length {} does not match array size {}",
                src.len(),
                std::mem::size_of::<Self>()
            )));
        }
        let elem_size = std::mem::size_of::<T>();
        let mut uninit_arr: [std::mem::MaybeUninit<T>; N] =
            [const { std::mem::MaybeUninit::uninit() }; N];
        for i in 0..N {
            let chunk = &src[i * elem_size..(i + 1) * elem_size];
            match T::from_slice(chunk) {
                Ok(val) => {
                    uninit_arr[i].write(val);
                }
                Err(e) => {
                    return Err(e);
                }
            }
        }
        // SAFETY: All elements 0..N were initialized successfully above.
        // T is ProtectedValue (which is Copy), so transmutation from [MaybeUninit<T>; N] to [T; N] is sound.
        let res = unsafe { std::ptr::read(&uninit_arr as *const _ as *const [T; N]) };
        Ok(res)
    }
}
