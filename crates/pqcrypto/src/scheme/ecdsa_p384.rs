//! ECDSA over P-384 with SHA-384 as a [`Dsa`].

use super::Dsa;
use crate::asym::CryptoError;
use ::p384::ecdsa::signature::{MultipartVerifier as _, RandomizedMultipartSigner as _};
use ::p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use ::p384::elliptic_curve::Generate;
use ::p384::elliptic_curve::scalar::IsHigh as _;
use getrandom::SysRng;
use zeroize::Zeroizing;

/// SEC1 uncompressed point: `0x04 || x || y`.
const POINT_BYTES: usize = 97;
const SCALAR_BYTES: usize = 48;
/// Fixed-width `r || s`.
const SIGNATURE_BYTES: usize = 2 * SCALAR_BYTES;
const MAX_CONTEXT_BYTES: usize = 255;

/// ECDSA over NIST P-384 with SHA-384 (CNSA), about 192-bit classical security.
///
/// - **Hedged:** RFC 6979 nonces with fresh OS randomness mixed in, so a
///   faulty RNG degrades to deterministic signing rather than leaking the key.
/// - **Unique:** signatures are normalised to low-s and high-s is rejected,
///   so a signature can't be mauled into a second valid one.
/// - **Context:** ECDSA has none natively, so the signed message is
///   `u8(len ctx) || ctx || message`, which is unambiguous for contexts of at
///   most 255 bytes.
#[derive(Clone, Copy, Debug, Default)]
pub struct EcdsaP384;

/// The length prefix for `context`, or `None` if it is too long.
fn context_prefix(context: &[u8]) -> Option<[u8; 1]> {
    u8::try_from(context.len()).ok().map(|len| [len])
}

impl Dsa for EcdsaP384 {
    type PublicKey = VerifyingKey;
    /// Stored as the 48-byte big-endian scalar. Zeroized on drop.
    type SecretKey = SigningKey;

    const PUBLIC_KEY_BYTES: usize = POINT_BYTES;
    const SECRET_KEY_BYTES: usize = SCALAR_BYTES;
    const SIGNATURE_BYTES: usize = SIGNATURE_BYTES;

    fn keypair() -> Result<(Self::PublicKey, Self::SecretKey), CryptoError> {
        let sk = SigningKey::try_generate().map_err(|_| CryptoError::GenerationFailed)?;
        Ok((*sk.verifying_key(), sk))
    }

    fn public_key(sk: &Self::SecretKey) -> Self::PublicKey {
        *sk.verifying_key()
    }

    const MAX_CONTEXT_BYTES: usize = MAX_CONTEXT_BYTES;

    fn sign(message: &[u8], context: &[u8], sk: &Self::SecretKey) -> Result<Vec<u8>, CryptoError> {
        let prefix = context_prefix(context).ok_or(CryptoError::InvalidContext)?;
        let signature: Signature = sk
            .try_multipart_sign_with_rng(&mut SysRng, &[&prefix, context, message])
            .map_err(|_| CryptoError::SigningFailed)?;
        // P-384 doesn't normalise by default.
        Ok(signature.normalize_s().to_vec())
    }

    fn verify(
        message: &[u8],
        context: &[u8],
        signature: &[u8],
        pk: &Self::PublicKey,
    ) -> Result<(), CryptoError> {
        let prefix = context_prefix(context).ok_or(CryptoError::InvalidContext)?;
        // `from_slice` checks the length and that `r` and `s` are in `1..n`.
        let signature =
            Signature::from_slice(signature).map_err(|_| CryptoError::VerificationFailed)?;
        if bool::from(signature.s().is_high()) {
            return Err(CryptoError::VerificationFailed);
        }
        pk.multipart_verify(&[&prefix, context, message], &signature)
            .map_err(|_| CryptoError::VerificationFailed)
    }

    fn public_key_to_bytes(pk: &Self::PublicKey) -> Vec<u8> {
        // P-384 doesn't compress points by default, so this is the 97-byte form.
        pk.to_sec1_bytes().into_vec()
    }

    fn public_key_from_bytes(bytes: &[u8]) -> Result<Self::PublicKey, CryptoError> {
        // `from_sec1_bytes` also accepts 49-byte compressed points.
        if bytes.len() != POINT_BYTES {
            return Err(CryptoError::DeserialisationFailed);
        }
        VerifyingKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::DeserialisationFailed)
    }

    fn secret_key_to_bytes(sk: &Self::SecretKey) -> Zeroizing<Vec<u8>> {
        let scalar = Zeroizing::new(sk.to_bytes());
        Zeroizing::new(scalar.to_vec())
    }

    fn secret_key_from_bytes(bytes: &[u8]) -> Result<Self::SecretKey, CryptoError> {
        // `from_slice` also accepts shorter, zero-padded slices.
        if bytes.len() != SCALAR_BYTES {
            return Err(CryptoError::DeserialisationFailed);
        }
        SigningKey::from_slice(bytes).map_err(|_| CryptoError::DeserialisationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheme::Dsa;
    use ::p384::ecdsa::signature::MultipartVerifier;
    use ::p384::elliptic_curve::scalar::IsHigh;

    #[test]
    fn round_trip_and_hedged() {
        let (pk, sk) = EcdsaP384::keypair().unwrap();
        let first = EcdsaP384::sign(b"message", b"ctx", &sk).unwrap();
        let second = EcdsaP384::sign(b"message", b"ctx", &sk).unwrap();

        assert_ne!(first, second);
        assert_eq!(first.len(), 96);
        assert_eq!(second.len(), 96);
        EcdsaP384::verify(b"message", b"ctx", &first, &pk).unwrap();
        EcdsaP384::verify(b"message", b"ctx", &second, &pk).unwrap();
        assert!(EcdsaP384::verify(b"other message", b"ctx", &first, &pk).is_err());
    }

    #[test]
    fn context_separates_signatures() {
        let (pk, sk) = EcdsaP384::keypair().unwrap();
        let signature = EcdsaP384::sign(b"message", b"purpose-a", &sk).unwrap();

        EcdsaP384::verify(b"message", b"purpose-a", &signature, &pk).unwrap();
        assert!(EcdsaP384::verify(b"message", b"purpose-b", &signature, &pk).is_err());
        assert!(EcdsaP384::verify(b"message", b"", &signature, &pk).is_err());
    }

    #[test]
    fn oversized_context_is_an_error() {
        let (pk, sk) = EcdsaP384::keypair().unwrap();
        let context = vec![0u8; EcdsaP384::MAX_CONTEXT_BYTES + 1];
        let signature = EcdsaP384::sign(b"message", b"", &sk).unwrap();

        assert!(matches!(
            EcdsaP384::sign(b"message", &context, &sk),
            Err(CryptoError::InvalidContext)
        ));
        assert!(matches!(
            EcdsaP384::verify(b"message", &context, &signature, &pk),
            Err(CryptoError::InvalidContext)
        ));
    }

    #[test]
    fn signatures_are_low_s() {
        let (_, sk) = EcdsaP384::keypair().unwrap();
        for _ in 0..32 {
            let bytes = EcdsaP384::sign(b"message", b"ctx", &sk).unwrap();
            let signature = Signature::from_slice(&bytes).unwrap();
            assert!(!bool::from(signature.s().is_high()));
        }
    }

    /// `(r, n - s)` is mathematically valid ECDSA; we reject it for uniqueness.
    #[test]
    fn high_s_rejected() {
        let (pk, sk) = EcdsaP384::keypair().unwrap();
        let bytes = EcdsaP384::sign(b"message", b"ctx", &sk).unwrap();
        let low = Signature::from_slice(&bytes).unwrap();
        let high = Signature::from_scalars(low.r(), -low.s()).unwrap();
        assert!(bool::from(high.s().is_high()));

        let ctx_len = [3u8];
        let parts: [&[u8]; 3] = [&ctx_len, b"ctx", b"message"];
        pk.multipart_verify(&parts, &high).unwrap();
        assert!(EcdsaP384::verify(b"message", b"ctx", &high.to_vec(), &pk).is_err());
    }

    #[test]
    fn malformed_signatures_rejected() {
        let (pk, _) = EcdsaP384::keypair().unwrap();
        for bytes in [
            vec![],
            vec![1u8; 95],
            vec![1u8; 97],
            vec![0u8; 96],
            vec![0xff; 96],
        ] {
            assert!(
                EcdsaP384::verify(b"message", b"", &bytes, &pk).is_err(),
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn invalid_keys_rejected() {
        let (pk, _) = EcdsaP384::keypair().unwrap();
        let valid = EcdsaP384::public_key_to_bytes(&pk);
        let compressed = pk.to_sec1_point(true).as_bytes().to_vec();
        assert_eq!(compressed.len(), 49);
        let mut wrong_prefix = valid.clone();
        wrong_prefix[0] = 0x02;
        let mut off_curve = valid;
        off_curve[96] ^= 1;

        for bytes in [vec![], compressed, vec![0u8; 97], wrong_prefix, off_curve] {
            assert!(
                EcdsaP384::public_key_from_bytes(&bytes).is_err(),
                "{bytes:?}"
            );
        }
        for bytes in [vec![0u8; 48], vec![0xff; 48], vec![1u8; 47], vec![1u8; 49]] {
            assert!(
                EcdsaP384::secret_key_from_bytes(&bytes).is_err(),
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn key_serialisation_round_trip() {
        let (pk, sk) = EcdsaP384::keypair().unwrap();
        let pk_bytes = EcdsaP384::public_key_to_bytes(&pk);
        assert_eq!(pk_bytes.len(), 97);
        let decoded_pk = EcdsaP384::public_key_from_bytes(&pk_bytes).unwrap();
        let restored_sk =
            EcdsaP384::secret_key_from_bytes(&EcdsaP384::secret_key_to_bytes(&sk)).unwrap();

        let signature = EcdsaP384::sign(b"message", b"ctx", &restored_sk).unwrap();
        EcdsaP384::verify(b"message", b"ctx", &signature, &decoded_pk).unwrap();
        assert_eq!(
            EcdsaP384::public_key_to_bytes(&EcdsaP384::public_key(&restored_sk)),
            pk_bytes
        );
    }
}
