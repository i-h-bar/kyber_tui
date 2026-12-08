//! Key derivation shared by the KEM constructions.

use super::{SHARED_SECRET_BYTES, SharedSecret};
use hkdf::HkdfExtract;
use sha2::Sha384;

/// HKDF-SHA-384 over the concatenation of `parts`, salted with `label`,
/// expanded (empty info) to a [`SharedSecret`].
///
/// The parts are fed to the extractor one by one, so the secrets among them
/// are never copied into a combined buffer. Callers must make the encoding
/// unambiguous, e.g. by using only fixed-length parts.
pub(crate) fn hkdf_sha384(label: &[u8], parts: &[&[u8]]) -> SharedSecret {
    let mut extract = HkdfExtract::<Sha384>::new(Some(label));
    for part in parts {
        extract.input_ikm(part);
    }
    let (_, hkdf) = extract.finalize();
    let mut okm = [0u8; SHARED_SECRET_BYTES];
    hkdf.expand(b"", &mut okm)
        .expect("32 bytes is within HKDF-SHA-384's output limit");
    okm
}

#[cfg(test)]
mod tests {
    use super::*;
    use hkdf::Hkdf;
    use sha2::Sha384;

    #[test]
    fn parts_equal_one_shot_hkdf() {
        let mut expected = [0u8; 32];
        Hkdf::<Sha384>::new(Some(b"L"), b"abcd")
            .expand(b"", &mut expected)
            .unwrap();
        assert_eq!(hkdf_sha384(b"L", &[b"ab", b"cd"]), expected);
    }

    #[test]
    fn label_separates() {
        assert_ne!(hkdf_sha384(b"a", &[b"x"]), hkdf_sha384(b"b", &[b"x"]));
    }
}
