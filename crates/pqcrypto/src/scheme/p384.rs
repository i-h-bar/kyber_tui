//! P-384 ECDH wrapped as a KEM, in the style of RFC 9180 DHKEM.

use super::kdf::hkdf_sha384;
use super::{Kem, SharedSecret};
use crate::asym::CryptoError;
use ::p384::ecdh::EphemeralSecret;
use ::p384::elliptic_curve::Generate;
use ::p384::{PublicKey, SecretKey};
use zeroize::Zeroizing;

/// HKDF salt for P-384 shared secrets. Bump the version if the derivation changes.
const P384_KEM_LABEL: &[u8] = b"kyber_tui/p384-kem/v1";

/// SEC1 uncompressed point: `0x04 || x || y`.
const POINT_BYTES: usize = 97;
const SCALAR_BYTES: usize = 48;

/// P-384 ECDH as a KEM (NIST P-384 / secp384r1, about 192-bit classical security).
///
/// The ciphertext is a fresh ephemeral public key. The shared secret is
/// HKDF-SHA-384 over `dh || enc || pk_R`, so it is bound to both public keys.
/// It is expanded to 32 bytes rather than DHKEM's 48: more than P-384's
/// 192-bit security, so nothing is lost.
#[derive(Clone, Copy, Debug, Default)]
pub struct P384;

/// A P-384 secret scalar together with its public key.
///
/// The public key is cached because decapsulation binds it into the
/// derivation. The scalar is zeroized on drop.
pub struct P384SecretKey {
    secret: SecretKey,
    public: PublicKey,
}

fn encode(pk: &PublicKey) -> Box<[u8]> {
    // P-384 doesn't compress points by default, so this is the 97-byte form.
    pk.to_sec1_bytes()
}

/// Decode a 97-byte uncompressed SEC1 point, rejecting off-curve points and the identity.
fn decode(bytes: &[u8]) -> Option<PublicKey> {
    if bytes.len() != POINT_BYTES {
        return None;
    }
    PublicKey::from_sec1_bytes(bytes).ok()
}

fn derive(dh: &[u8], enc: &[u8], pk_r: &[u8]) -> Result<SharedSecret, hkdf::InvalidLength> {
    hkdf_sha384(P384_KEM_LABEL, &[dh, enc, pk_r])
}

impl Kem for P384 {
    type PublicKey = PublicKey;
    type SecretKey = P384SecretKey;

    const PUBLIC_KEY_BYTES: usize = POINT_BYTES;
    /// Stored as the 48-byte big-endian scalar.
    const SECRET_KEY_BYTES: usize = SCALAR_BYTES;
    const CIPHERTEXT_BYTES: usize = POINT_BYTES;

    fn keypair() -> Result<(Self::PublicKey, Self::SecretKey), CryptoError> {
        let secret = SecretKey::try_generate().map_err(|_| CryptoError::GenerationFailed)?;
        let public = secret.public_key();
        Ok((public, P384SecretKey { secret, public }))
    }

    fn public_key(sk: &Self::SecretKey) -> Self::PublicKey {
        sk.public
    }

    fn encapsulate(pk: &Self::PublicKey) -> Result<(SharedSecret, Vec<u8>), CryptoError> {
        let ephemeral =
            EphemeralSecret::try_generate().map_err(|_| CryptoError::EncapsulationFailed)?;
        let enc = encode(&ephemeral.public_key());
        let dh = ephemeral.diffie_hellman(pk);
        let shared_secret = derive(dh.raw_secret_bytes(), &enc, &encode(pk))
            .map_err(|_| CryptoError::EncapsulationFailed)?;
        Ok((shared_secret, enc.into_vec()))
    }

    fn decapsulate(ciphertext: &[u8], sk: &Self::SecretKey) -> Result<SharedSecret, CryptoError> {
        let ephemeral = decode(ciphertext).ok_or(CryptoError::DecapsulationFailed)?;
        let dh = sk.secret.diffie_hellman(&ephemeral);
        derive(dh.raw_secret_bytes(), ciphertext, &encode(&sk.public))
            .map_err(|_| CryptoError::DecapsulationFailed)
    }

    fn public_key_to_bytes(pk: &Self::PublicKey) -> Vec<u8> {
        encode(pk).into_vec()
    }

    fn public_key_from_bytes(bytes: &[u8]) -> Result<Self::PublicKey, CryptoError> {
        decode(bytes).ok_or(CryptoError::DeserialisationFailed)
    }

    fn secret_key_to_bytes(sk: &Self::SecretKey) -> Zeroizing<Vec<u8>> {
        let scalar = Zeroizing::new(sk.secret.to_bytes());
        Zeroizing::new(scalar.to_vec())
    }

    fn secret_key_from_bytes(bytes: &[u8]) -> Result<Self::SecretKey, CryptoError> {
        // `SecretKey::from_slice` also accepts shorter, zero-padded slices.
        if bytes.len() != SCALAR_BYTES {
            return Err(CryptoError::DeserialisationFailed);
        }
        let secret =
            SecretKey::from_slice(bytes).map_err(|_| CryptoError::DeserialisationFailed)?;
        let public = secret.public_key();
        Ok(P384SecretKey { secret, public })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheme::Kem;
    use ::p384::elliptic_curve::sec1::ToSec1Point;

    #[test]
    fn round_trip() {
        let (pk, sk) = P384::keypair().unwrap();
        let (ss, ct) = P384::encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), 97);
        assert_eq!(P384::decapsulate(&ct, &sk).unwrap(), ss);
    }

    #[test]
    fn encapsulation_is_randomised() {
        let (pk, _) = P384::keypair().unwrap();
        let (ss1, ct1) = P384::encapsulate(&pk).unwrap();
        let (ss2, ct2) = P384::encapsulate(&pk).unwrap();
        assert_ne!(ct1, ct2);
        assert_ne!(ss1, ss2);
    }

    #[test]
    fn wrong_recipient_gets_different_secret() {
        let (pk, _) = P384::keypair().unwrap();
        let (_, other_sk) = P384::keypair().unwrap();
        let (ss, ct) = P384::encapsulate(&pk).unwrap();
        assert_ne!(P384::decapsulate(&ct, &other_sk).unwrap(), ss);
    }

    #[test]
    fn key_serialisation_round_trip() {
        let (pk, sk) = P384::keypair().unwrap();
        let pk_bytes = P384::public_key_to_bytes(&pk);
        let decoded_pk = P384::public_key_from_bytes(&pk_bytes).unwrap();
        let restored_sk = P384::secret_key_from_bytes(&P384::secret_key_to_bytes(&sk)).unwrap();

        let (ss, ct) = P384::encapsulate(&decoded_pk).unwrap();
        assert_eq!(P384::decapsulate(&ct, &restored_sk).unwrap(), ss);
        assert_eq!(
            P384::public_key_to_bytes(&P384::public_key(&restored_sk)),
            pk_bytes
        );
    }

    #[test]
    fn invalid_public_keys_rejected() {
        let (pk, sk) = P384::keypair().unwrap();
        let valid = P384::public_key_to_bytes(&pk);

        let compressed = pk.to_sec1_point(true).as_bytes().to_vec();
        assert_eq!(compressed.len(), 49);
        let mut wrong_prefix = valid.clone();
        wrong_prefix[0] = 0x02;
        let mut off_curve = valid;
        off_curve[96] ^= 1;

        for bytes in [
            vec![],
            vec![0x04; 96],
            vec![0x04; 98],
            compressed,
            vec![0u8; 97],
            wrong_prefix,
            off_curve,
        ] {
            assert!(P384::public_key_from_bytes(&bytes).is_err(), "{bytes:?}");
            assert!(P384::decapsulate(&bytes, &sk).is_err(), "{bytes:?}");
        }
    }

    #[test]
    fn invalid_secret_keys_rejected() {
        for bytes in [vec![0u8; 48], vec![0xff; 48], vec![1u8; 47], vec![1u8; 24]] {
            assert!(P384::secret_key_from_bytes(&bytes).is_err(), "{bytes:?}");
        }
    }
}
