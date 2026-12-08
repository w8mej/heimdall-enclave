//! Errors that cross the Bao decoder's `Read` boundary keep their identity.
//!
//! The decoder sees each download as a byte stream. A reader that cannot get
//! the next segment (a seed refused, a deadline passed) returns an
//! `io::Error`, and the decoder reports it as `DecodeError::Io`. Only a hash
//! mismatch or a short stream is delivered-data corruption; an I/O failure is
//! a transport outcome. Reporting both as `BAO_SLICE_CORRUPT` misled operators
//! and, on the single-seed path, could file a poison receipt against an
//! honest seed that merely refused.
use std::io;

use enclave_core::{err, error::EnclaveError};

/// Every seed answered the constant-time `CHUNK_UNAVAILABLE` frame.
pub const SEEDS_UNAVAILABLE: &str = "SEEDS_UNAVAILABLE";

/// The frame deliberately does not say why (FS-702 §11.6), so the hint lists
/// every cause, most common first.
const SEEDS_UNAVAILABLE_HINT: &str = "every seed refused to serve (CHUNK_UNAVAILABLE); nothing was written. \
A seed pauses on battery, in Low Power Mode, on a metered or hotspot network, or when hot; \
it also refuses a chunk it lacks or a capability it rejects. \
Put the seeds on power with Low Power Mode off and retry \
(docs/QUICKSTART_MODEL_FLEET_DEPLOYMENT.md section 7)";

/// Carry `error` through a `Read` implementation unchanged.
pub(crate) fn to_io(error: EnclaveError) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, error)
}

/// Recover the reader's error; any other I/O failure is `BAO_STREAM_IO`.
pub(crate) fn from_io(error: &io::Error) -> EnclaveError {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<EnclaveError>())
        .cloned()
        .unwrap_or_else(|| err!(EIO, "BAO_STREAM_IO", "{error}"))
}

/// Classify a decoder error: transport failures keep their cause, and only
/// hash mismatches and short streams are `corrupt`.
pub(crate) fn decode(error: bao_tree::io::DecodeError, corrupt: &'static str) -> EnclaveError {
    match error {
        bao_tree::io::DecodeError::Io(io) => from_io(&io),
        other => err!(EACCES, corrupt, "{other:?}"),
    }
}

/// The client-facing error once every seed has refused.
pub(crate) fn seeds_unavailable() -> EnclaveError {
    err!(EACCES, SEEDS_UNAVAILABLE, "{SEEDS_UNAVAILABLE_HINT}")
}

/// A seed's refusal becomes `SEEDS_UNAVAILABLE`; other errors pass through.
pub(crate) fn refusal(error: EnclaveError) -> EnclaveError {
    if error.is("CHUNK_UNAVAILABLE") { seeds_unavailable() } else { error }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_errors_survive_the_decoder_and_only_hash_failures_are_corruption() {
        let refused = to_io(err!(EACCES, "CHUNK_UNAVAILABLE"));
        let decoded = decode(bao_tree::io::DecodeError::Io(refused), "BAO_SLICE_CORRUPT");
        assert!(decoded.is("CHUNK_UNAVAILABLE"), "{decoded}");
        let opaque = decode(bao_tree::io::DecodeError::Io(io::Error::other("reset")), "BAO_SLICE_CORRUPT");
        assert!(opaque.is("BAO_STREAM_IO"), "{opaque}");
        let mismatch = decode(bao_tree::io::DecodeError::LeafHashMismatch(bao_tree::ChunkNum(3)), "BAO_SLICE_CORRUPT");
        assert!(mismatch.is("BAO_SLICE_CORRUPT"), "{mismatch}");
    }

    #[test]
    fn a_refusal_names_seeds_unavailable_and_its_causes() {
        let error = refusal(err!(EACCES, "CHUNK_UNAVAILABLE"));
        assert!(error.is(SEEDS_UNAVAILABLE));
        assert!(error.to_string().contains("Low Power Mode"));
        assert!(refusal(err!(ETIMEDOUT, "L2_DEADLINE")).is("L2_DEADLINE"));
    }
}
