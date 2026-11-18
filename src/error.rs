use std::fmt;

/// Structured taxonomy of security and operational errors in MemoryGuard.
///
/// Error messages never contain cryptographic keys, plaintext, or sensitive data.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum SecurityError {
    /// Cryptographically secure entropy could not be obtained from the OS.
    RandomnessUnavailable,

    /// AEAD encryption operation failed.
    EncryptionFailure(String),

    /// AEAD decryption failed: ciphertext was corrupted, tampered with, or tag is invalid.
    AuthenticationFailure,

    /// Failed to allocate guarded virtual memory pages (e.g. mmap failure).
    MemoryAllocationFailure(String),

    /// Failed to lock memory in physical RAM (e.g. mlock failure or RLIMIT_MEMLOCK exceeded).
    MemoryLockFailure(String),

    /// Failed to change hardware MMU page permissions (e.g. mprotect failure).
    ProtectionTransitionFailure(String),

    /// The container is in an invalid or poisoned state (e.g. emergency-purged or lock poisoned).
    InvalidContainerState(String),

    /// The operation is not supported on the host platform.
    UnsupportedPlatform(String),

    /// Concurrency lock failure or thread synchronization violation.
    ConcurrentAccessFailure(String),

    /// An interactive debugger or tracer was detected attached to the process.
    DebuggerDetected,

    /// The container or its underlying concurrency lock has been poisoned due to a panic.
    MemoryPoisoned,

    /// Deserialization failed because the byte sequence violates validity invariants or type constraints.
    InvalidRepresentation(String),
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomnessUnavailable => {
                write!(
                    f,
                    "Cryptographically secure entropy is unavailable on host system"
                )
            }
            Self::EncryptionFailure(msg) => write!(f, "AEAD encryption failed: {}", msg),
            Self::AuthenticationFailure => {
                write!(
                    f,
                    "AEAD authentication failed: ciphertext corrupted, tampered, or invalid tag"
                )
            }
            Self::MemoryAllocationFailure(msg) => {
                write!(f, "Guarded page allocation failed: {}", msg)
            }
            Self::MemoryLockFailure(msg) => {
                write!(f, "Physical memory locking (mlock) failed: {}", msg)
            }
            Self::ProtectionTransitionFailure(msg) => {
                write!(
                    f,
                    "Hardware MMU permission transition (mprotect) failed: {}",
                    msg
                )
            }
            Self::InvalidContainerState(msg) => write!(f, "Container in invalid state: {}", msg),
            Self::UnsupportedPlatform(msg) => write!(f, "Unsupported platform feature: {}", msg),
            Self::ConcurrentAccessFailure(msg) => write!(f, "Concurrent access violation: {}", msg),
            Self::DebuggerDetected => write!(
                f,
                "Interactive debugger or tracer detected attached to process"
            ),
            Self::MemoryPoisoned => write!(f, "Container lock poisoned or emergency-purged"),
            Self::InvalidRepresentation(msg) => {
                write!(f, "Invalid representation: {}", msg)
            }
        }
    }
}

impl std::error::Error for SecurityError {}
