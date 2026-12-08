//! Generic hybrid of two KEMs.

use super::kdf::hkdf_sha384;
use super::{Kem, SharedSecret};
use crate::asym::CryptoError;
use std::marker::PhantomData;
use zeroize::Zeroizing;

/// HKDF salt for the combiner. Bump the version if the combiner changes.
const HYBRID_KEM_LABEL: &[u8] = b"kyber_tui/hybrid-kem/v1";

/// Two KEMs combined so the shared secret stays secret while either one is unbroken.
///
/// Keys and ciphertexts are the components' concatenated (`A || B`). The
/// shared secret is HKDF-SHA-384 over both component secrets, both
/// ciphertexts and both public keys. Hybrids nest, so a third KEM joins as
/// `Hybrid<Hybrid<A, B>, C>`.
pub struct Hybrid<A, B>(PhantomData<(A, B)>);

// Manual impls: derives would needlessly require the same traits of `A` and `B`.
impl<A, B> Clone for Hybrid<A, B> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<A, B> Copy for Hybrid<A, B> {}

impl<A, B> Default for Hybrid<A, B> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<A, B> std::fmt::Debug for Hybrid<A, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hybrid")
    }
}

/// Secret key of a [`Hybrid`]: both component secret keys, plus the encoded
/// public key (`pk_A || pk_B`) that decapsulation binds into the key.
pub struct HybridSecretKey<A: Kem, B: Kem> {
    a: A::SecretKey,
    b: B::SecretKey,
    public: Vec<u8>,
}

/// Every input has a fixed length for a given `Hybrid` type, so their
/// concatenation is unambiguous.
fn combine(
    ss_a: &[u8],
    ss_b: &[u8],
    ct_a: &[u8],
    ct_b: &[u8],
    pk_a: &[u8],
    pk_b: &[u8],
) -> Result<SharedSecret, hkdf::InvalidLength> {
    hkdf_sha384(HYBRID_KEM_LABEL, &[ss_a, ss_b, ct_a, ct_b, pk_a, pk_b])
}

impl<A: Kem, B: Kem> Hybrid<A, B> {
    fn encode_public(pk_a: &A::PublicKey, pk_b: &B::PublicKey) -> Vec<u8> {
        let mut bytes = A::public_key_to_bytes(pk_a);
        bytes.extend_from_slice(&B::public_key_to_bytes(pk_b));
        bytes
    }

    fn secret_key(a: A::SecretKey, b: B::SecretKey) -> HybridSecretKey<A, B> {
        let public = Self::encode_public(&A::public_key(&a), &B::public_key(&b));
        HybridSecretKey { a, b, public }
    }
}

impl<A: Kem, B: Kem> Kem for Hybrid<A, B> {
    type PublicKey = (A::PublicKey, B::PublicKey);
    type SecretKey = HybridSecretKey<A, B>;

    const PUBLIC_KEY_BYTES: usize = A::PUBLIC_KEY_BYTES + B::PUBLIC_KEY_BYTES;
    const SECRET_KEY_BYTES: usize = A::SECRET_KEY_BYTES + B::SECRET_KEY_BYTES;
    const CIPHERTEXT_BYTES: usize = A::CIPHERTEXT_BYTES + B::CIPHERTEXT_BYTES;

    fn keypair() -> Result<(Self::PublicKey, Self::SecretKey), CryptoError> {
        let (pk_a, sk_a) = A::keypair()?;
        let (pk_b, sk_b) = B::keypair()?;
        let public = Self::encode_public(&pk_a, &pk_b);
        Ok((
            (pk_a, pk_b),
            HybridSecretKey {
                a: sk_a,
                b: sk_b,
                public,
            },
        ))
    }

    fn public_key(sk: &Self::SecretKey) -> Self::PublicKey {
        (A::public_key(&sk.a), B::public_key(&sk.b))
    }

    fn encapsulate(pk: &Self::PublicKey) -> Result<(SharedSecret, Vec<u8>), CryptoError> {
        let (ss_a, ct_a) = A::encapsulate(&pk.0)?;
        let ss_a = Zeroizing::new(ss_a);
        let (ss_b, ct_b) = B::encapsulate(&pk.1)?;
        let ss_b = Zeroizing::new(ss_b);

        let shared_secret = combine(
            ss_a.as_slice(),
            ss_b.as_slice(),
            &ct_a,
            &ct_b,
            &A::public_key_to_bytes(&pk.0),
            &B::public_key_to_bytes(&pk.1),
        )
        .map_err(|_| CryptoError::EncapsulationFailed)?;
        let mut ciphertext = ct_a;
        ciphertext.extend_from_slice(&ct_b);
        Ok((shared_secret, ciphertext))
    }

    fn decapsulate(ciphertext: &[u8], sk: &Self::SecretKey) -> Result<SharedSecret, CryptoError> {
        if ciphertext.len() != Self::CIPHERTEXT_BYTES {
            return Err(CryptoError::DecapsulationFailed);
        }
        let (ct_a, ct_b) = ciphertext
            .split_at_checked(A::CIPHERTEXT_BYTES)
            .ok_or(CryptoError::DecapsulationFailed)?;
        let (pk_a, pk_b) = sk
            .public
            .split_at_checked(A::PUBLIC_KEY_BYTES)
            .ok_or(CryptoError::DecapsulationFailed)?;

        let ss_a = Zeroizing::new(A::decapsulate(ct_a, &sk.a)?);
        let ss_b = Zeroizing::new(B::decapsulate(ct_b, &sk.b)?);
        combine(ss_a.as_slice(), ss_b.as_slice(), ct_a, ct_b, pk_a, pk_b)
            .map_err(|_| CryptoError::DecapsulationFailed)
    }

    fn public_key_to_bytes(pk: &Self::PublicKey) -> Vec<u8> {
        Self::encode_public(&pk.0, &pk.1)
    }

    fn public_key_from_bytes(bytes: &[u8]) -> Result<Self::PublicKey, CryptoError> {
        if bytes.len() != Self::PUBLIC_KEY_BYTES {
            return Err(CryptoError::DeserialisationFailed);
        }
        let (a, b) = bytes
            .split_at_checked(A::PUBLIC_KEY_BYTES)
            .ok_or(CryptoError::DeserialisationFailed)?;
        Ok((A::public_key_from_bytes(a)?, B::public_key_from_bytes(b)?))
    }

    fn secret_key_to_bytes(sk: &Self::SecretKey) -> Zeroizing<Vec<u8>> {
        // Exact capacity: extending never reallocates, so no unzeroized copy is left behind.
        let mut bytes = Zeroizing::new(Vec::with_capacity(Self::SECRET_KEY_BYTES));
        bytes.extend_from_slice(&A::secret_key_to_bytes(&sk.a));
        bytes.extend_from_slice(&B::secret_key_to_bytes(&sk.b));
        bytes
    }

    fn secret_key_from_bytes(bytes: &[u8]) -> Result<Self::SecretKey, CryptoError> {
        if bytes.len() != Self::SECRET_KEY_BYTES {
            return Err(CryptoError::DeserialisationFailed);
        }
        let (a, b) = bytes
            .split_at_checked(A::SECRET_KEY_BYTES)
            .ok_or(CryptoError::DeserialisationFailed)?;
        Ok(Self::secret_key(
            A::secret_key_from_bytes(a)?,
            B::secret_key_from_bytes(b)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheme::{MlKem768, MlKem1024, P384, P384MlKem1024};

    type H = P384MlKem1024;

    /// Decapsulation must not yield `expected`: either an error or another key.
    fn assert_not_key(result: &Result<SharedSecret, CryptoError>, expected: &SharedSecret) {
        if let Ok(key) = result {
            assert_ne!(key, expected);
        }
    }

    /// `Public` derives `Clone`, so it needs `K: Clone`; match the other schemes' derives.
    #[test]
    fn has_the_same_marker_traits_as_other_schemes() {
        fn assert_traits<T: Clone + Copy + Default + std::fmt::Debug>() {}
        assert_traits::<H>();
        assert_traits::<Hybrid<Hybrid<P384, MlKem1024>, MlKem768>>();
    }

    #[test]
    fn round_trip() {
        let (pk, sk) = H::keypair().unwrap();
        let (ss, ct) = H::encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), H::CIPHERTEXT_BYTES);
        assert_eq!(H::decapsulate(&ct, &sk).unwrap(), ss);
    }

    #[test]
    fn either_ciphertext_half_changes_key() {
        let (pk, sk) = H::keypair().unwrap();
        let (ss1, ct1) = H::encapsulate(&pk).unwrap();
        let (_, ct2) = H::encapsulate(&pk).unwrap();
        let split = P384::CIPHERTEXT_BYTES;

        let new_p384 = [&ct2[..split], &ct1[split..]].concat();
        let new_mlkem = [&ct1[..split], &ct2[split..]].concat();
        assert_not_key(&H::decapsulate(&new_p384, &sk), &ss1);
        assert_not_key(&H::decapsulate(&new_mlkem, &sk), &ss1);

        // ML-KEM's implicit rejection: a tampered half still decapsulates, to another key.
        let mut flipped = ct1;
        flipped[split] ^= 1;
        assert_ne!(H::decapsulate(&flipped, &sk).unwrap(), ss1);
    }

    #[test]
    fn combiner_binds_every_input() {
        let base: [Vec<u8>; 6] = std::array::from_fn(|i| vec![u8::try_from(i).unwrap(); 8]);
        let combined =
            |p: &[Vec<u8>; 6]| combine(&p[0], &p[1], &p[2], &p[3], &p[4], &p[5]).unwrap();
        let expected = combined(&base);
        for i in 0..6 {
            let mut modified = base.clone();
            modified[i][0] ^= 0x80;
            assert_ne!(combined(&modified), expected, "input {i}");
        }
    }

    #[test]
    fn malformed_ciphertext_is_an_error() {
        let (pk, sk) = H::keypair().unwrap();
        let (_, ct) = H::encapsulate(&pk).unwrap();
        let mut bad_point = ct;
        bad_point[0] = 0x00;
        for bytes in [
            vec![],
            vec![0x04; H::CIPHERTEXT_BYTES - 1],
            vec![0x04; H::CIPHERTEXT_BYTES + 1],
            bad_point,
        ] {
            assert!(H::decapsulate(&bytes, &sk).is_err(), "len {}", bytes.len());
        }
    }

    #[test]
    fn malformed_keys_are_errors() {
        let (pk, sk) = H::keypair().unwrap();
        let mut pk_bytes = H::public_key_to_bytes(&pk);
        pk_bytes[..P384::PUBLIC_KEY_BYTES].fill(0);
        for bytes in [
            vec![],
            vec![0x04; H::PUBLIC_KEY_BYTES - 1],
            vec![0x04; H::PUBLIC_KEY_BYTES + 1],
            pk_bytes,
        ] {
            assert!(
                H::public_key_from_bytes(&bytes).is_err(),
                "pk len {}",
                bytes.len()
            );
        }

        let mut sk_bytes = H::secret_key_to_bytes(&sk).to_vec();
        sk_bytes[..P384::SECRET_KEY_BYTES].fill(0);
        for bytes in [
            vec![],
            vec![1; H::SECRET_KEY_BYTES - 1],
            vec![1; H::SECRET_KEY_BYTES + 1],
            sk_bytes,
        ] {
            assert!(
                H::secret_key_from_bytes(&bytes).is_err(),
                "sk len {}",
                bytes.len()
            );
        }
    }

    #[test]
    fn key_serialisation_round_trip() {
        let (pk, sk) = H::keypair().unwrap();
        let pk_bytes = H::public_key_to_bytes(&pk);
        let decoded_pk = H::public_key_from_bytes(&pk_bytes).unwrap();
        let restored_sk = H::secret_key_from_bytes(&H::secret_key_to_bytes(&sk)).unwrap();
        assert_eq!(
            H::public_key_to_bytes(&H::public_key(&restored_sk)),
            pk_bytes
        );

        let (ss, ct) = H::encapsulate(&decoded_pk).unwrap();
        assert_eq!(H::decapsulate(&ct, &restored_sk).unwrap(), ss);
    }

    #[test]
    fn nested_hybrid_supports_third_component() {
        // MlKem768 stands in for HQC-256.
        type N = Hybrid<Hybrid<P384, MlKem1024>, MlKem768>;
        assert_eq!(N::CIPHERTEXT_BYTES, 97 + 1568 + 1088);
        assert_eq!(N::PUBLIC_KEY_BYTES, 97 + 1568 + 1184);

        let (pk, sk) = N::keypair().unwrap();
        let (ss, ct) = N::encapsulate(&pk).unwrap();
        assert_eq!(N::decapsulate(&ct, &sk).unwrap(), ss);
        let restored_sk = N::secret_key_from_bytes(&N::secret_key_to_bytes(&sk)).unwrap();
        assert_eq!(N::decapsulate(&ct, &restored_sk).unwrap(), ss);
    }
}
