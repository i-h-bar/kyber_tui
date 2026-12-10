//! Generic composite of two signature schemes.

use super::Dsa;
use crate::asym::CryptoError;
use sha2::{Digest, Sha512};
use std::marker::PhantomData;
use zeroize::Zeroizing;

/// Domain-separation label for composite signatures. Bump the version if the
/// composite message changes.
const COMPOSITE_SIGNATURE_LABEL: &[u8] = b"kyber_tui/composite-sig/v1";

/// Contexts are length-prefixed with one byte.
const MAX_CONTEXT_BYTES: usize = 255;

/// Two signature schemes combined so that forging needs both broken.
///
/// Keys and signatures are the components' concatenated (`A || B`). Both
/// components sign the same composite message
///
/// ```text
/// M' = LABEL || u8(len ctx) || ctx || SHA-512(pk_A || pk_B || message)
/// ```
///
/// and each also receives `ctx` itself. Verification accepts only if **both**
/// components verify. Because `M'` is labelled and binds the whole composite
/// public key, a component signature lifted out of a composite verifies neither
/// on its own over the original message nor in a composite with another
/// partner key. Pre-hashing keeps the cost of slow components (SLH-DSA) flat in
/// the message length.
///
/// Composites nest, so a third scheme joins as `Composite<Composite<A, B>, C>`.
pub struct Composite<A, B>(PhantomData<(A, B)>);

// Manual impls: derives would needlessly require the same traits of `A` and `B`.
impl<A, B> Clone for Composite<A, B> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<A, B> Copy for Composite<A, B> {}

impl<A, B> Default for Composite<A, B> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<A, B> std::fmt::Debug for Composite<A, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Composite")
    }
}

/// Secret key of a [`Composite`]: both component secret keys, plus the
/// encoded public key (`pk_A || pk_B`) that signing binds into `M'`.
pub struct CompositeSecretKey<A: Dsa, B: Dsa> {
    a: A::SecretKey,
    b: B::SecretKey,
    public: Vec<u8>,
}

impl<A: Dsa, B: Dsa> CompositeSecretKey<A, B> {
    fn new(a: A::SecretKey, b: B::SecretKey) -> Self {
        let public = Composite::<A, B>::encode_public(&A::public_key(&a), &B::public_key(&b));
        Self { a, b, public }
    }
}

const fn min(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

impl<A: Dsa, B: Dsa> Composite<A, B> {
    fn encode_public(pk_a: &A::PublicKey, pk_b: &B::PublicKey) -> Vec<u8> {
        let mut bytes = A::public_key_to_bytes(pk_a);
        bytes.extend_from_slice(&B::public_key_to_bytes(pk_b));
        bytes
    }

    /// The message both components sign, or [`CryptoError::InvalidContext`]
    /// if `context` is too long.
    ///
    /// `public` has a fixed length for a given composite type and is hashed
    /// together with `message`; everything before the hash is fixed or
    /// length-prefixed, so the encoding is unambiguous.
    fn composite_message(
        message: &[u8],
        context: &[u8],
        public: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if context.len() > <Self as Dsa>::MAX_CONTEXT_BYTES {
            return Err(CryptoError::InvalidContext);
        }
        let context_len = u8::try_from(context.len()).map_err(|_| CryptoError::InvalidContext)?;
        let digest = Sha512::new()
            .chain_update(public)
            .chain_update(message)
            .finalize();

        let mut m =
            Vec::with_capacity(COMPOSITE_SIGNATURE_LABEL.len() + 1 + context.len() + digest.len());
        m.extend_from_slice(COMPOSITE_SIGNATURE_LABEL);
        m.push(context_len);
        m.extend_from_slice(context);
        m.extend_from_slice(&digest);
        Ok(m)
    }
}

impl<A: Dsa, B: Dsa> Dsa for Composite<A, B> {
    type PublicKey = (A::PublicKey, B::PublicKey);
    type SecretKey = CompositeSecretKey<A, B>;

    const PUBLIC_KEY_BYTES: usize = A::PUBLIC_KEY_BYTES + B::PUBLIC_KEY_BYTES;
    const SECRET_KEY_BYTES: usize = A::SECRET_KEY_BYTES + B::SECRET_KEY_BYTES;
    const SIGNATURE_BYTES: usize = A::SIGNATURE_BYTES + B::SIGNATURE_BYTES;

    fn keypair() -> Result<(Self::PublicKey, Self::SecretKey), CryptoError> {
        let (pk_a, sk_a) = A::keypair()?;
        let (pk_b, sk_b) = B::keypair()?;
        let public = Self::encode_public(&pk_a, &pk_b);
        Ok((
            (pk_a, pk_b),
            CompositeSecretKey {
                a: sk_a,
                b: sk_b,
                public,
            },
        ))
    }

    fn public_key(sk: &Self::SecretKey) -> Self::PublicKey {
        (A::public_key(&sk.a), B::public_key(&sk.b))
    }

    /// Components also receive the context natively, so it can't exceed theirs.
    const MAX_CONTEXT_BYTES: usize = min(
        MAX_CONTEXT_BYTES,
        min(A::MAX_CONTEXT_BYTES, B::MAX_CONTEXT_BYTES),
    );

    fn sign(message: &[u8], context: &[u8], sk: &Self::SecretKey) -> Result<Vec<u8>, CryptoError> {
        let m = Self::composite_message(message, context, &sk.public)?;
        let mut signature = A::sign(&m, context, &sk.a)?;
        let sig_b = B::sign(&m, context, &sk.b)?;
        // `verify` splits by length, so the lengths must be exact.
        if signature.len() != A::SIGNATURE_BYTES || sig_b.len() != B::SIGNATURE_BYTES {
            return Err(CryptoError::SigningFailed);
        }
        signature.extend_from_slice(&sig_b);
        Ok(signature)
    }

    fn verify(
        message: &[u8],
        context: &[u8],
        signature: &[u8],
        pk: &Self::PublicKey,
    ) -> Result<(), CryptoError> {
        if signature.len() != Self::SIGNATURE_BYTES {
            return Err(CryptoError::VerificationFailed);
        }
        let (sig_a, sig_b) = signature
            .split_at_checked(A::SIGNATURE_BYTES)
            .ok_or(CryptoError::VerificationFailed)?;
        let m = Self::composite_message(message, context, &Self::encode_public(&pk.0, &pk.1))?;

        // Verify both before deciding, so timing doesn't reveal which failed.
        let result_a = A::verify(&m, context, sig_a, &pk.0);
        let result_b = B::verify(&m, context, sig_b, &pk.1);
        result_a.and(result_b)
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
        Ok(CompositeSecretKey::new(
            A::secret_key_from_bytes(a)?,
            B::secret_key_from_bytes(b)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheme::{EcdsaP384, MlDsa44, MlDsa87, MlDsa87EcdsaP384};

    type C = MlDsa87EcdsaP384;
    const SPLIT: usize = MlDsa87::SIGNATURE_BYTES;

    #[test]
    fn has_the_same_marker_traits_as_other_schemes() {
        fn assert_traits<T: Clone + Copy + Default + std::fmt::Debug>() {}
        assert_traits::<C>();
        assert_traits::<Composite<C, MlDsa44>>();
    }

    #[test]
    fn round_trip_and_hedged() {
        let (pk, sk) = C::keypair().unwrap();
        let first = C::sign(b"message", b"ctx", &sk).unwrap();
        let second = C::sign(b"message", b"ctx", &sk).unwrap();

        assert_ne!(first[..SPLIT], second[..SPLIT]);
        assert_ne!(first[SPLIT..], second[SPLIT..]);
        assert_eq!(first.len(), C::SIGNATURE_BYTES);
        C::verify(b"message", b"ctx", &first, &pk).unwrap();
        C::verify(b"message", b"ctx", &second, &pk).unwrap();
        assert!(C::verify(b"other message", b"ctx", &first, &pk).is_err());
    }

    #[test]
    fn both_halves_must_verify() {
        let (pk, sk) = C::keypair().unwrap();
        let signature = C::sign(b"message", b"ctx", &sk).unwrap();
        for index in [0, SPLIT - 1, SPLIT + 1, C::SIGNATURE_BYTES - 1] {
            let mut tampered = signature.clone();
            tampered[index] ^= 1;
            assert!(
                C::verify(b"message", b"ctx", &tampered, &pk).is_err(),
                "byte {index}"
            );
        }
    }

    #[test]
    fn components_do_not_verify_standalone() {
        let (pk, sk) = C::keypair().unwrap();
        let signature = C::sign(b"message", b"ctx", &sk).unwrap();
        let (sig_a, sig_b) = signature.split_at(SPLIT);

        assert!(MlDsa87::verify(b"message", b"ctx", sig_a, &pk.0).is_err());
        assert!(EcdsaP384::verify(b"message", b"ctx", sig_b, &pk.1).is_err());
    }

    /// `M'` binds the whole composite key: a component signature lifted into a
    /// composite with another partner key doesn't verify, even when the
    /// partner's own signature is valid.
    #[test]
    fn component_does_not_verify_with_other_partner_key() {
        let (pk, sk) = C::keypair().unwrap();
        let signature = C::sign(b"message", b"ctx", &sk).unwrap();

        let (partner_public, partner_secret) = EcdsaP384::keypair().unwrap();
        let other_key = CompositeSecretKey::<MlDsa87, EcdsaP384>::new(
            MlDsa87::secret_key_from_bytes(&MlDsa87::secret_key_to_bytes(&sk.a)).unwrap(),
            partner_secret,
        );
        let other_pk = (pk.0, partner_public);
        let honest = C::sign(b"message", b"ctx", &other_key).unwrap();
        C::verify(b"message", b"ctx", &honest, &other_pk).unwrap();

        let spliced = [&signature[..SPLIT], &honest[SPLIT..]].concat();
        assert!(C::verify(b"message", b"ctx", &spliced, &other_pk).is_err());
    }

    #[test]
    fn context_separates_signatures() {
        let (pk, sk) = C::keypair().unwrap();
        let signature = C::sign(b"message", b"purpose-a", &sk).unwrap();

        C::verify(b"message", b"purpose-a", &signature, &pk).unwrap();
        assert!(C::verify(b"message", b"purpose-b", &signature, &pk).is_err());
        assert!(C::verify(b"message", b"", &signature, &pk).is_err());
    }

    #[test]
    fn oversized_context_is_an_error() {
        assert_eq!(C::MAX_CONTEXT_BYTES, 255);
        let (pk, sk) = C::keypair().unwrap();
        let context = vec![0u8; C::MAX_CONTEXT_BYTES + 1];
        let signature = C::sign(b"message", b"", &sk).unwrap();

        assert!(matches!(
            C::sign(b"message", &context, &sk),
            Err(CryptoError::InvalidContext)
        ));
        assert!(matches!(
            C::verify(b"message", &context, &signature, &pk),
            Err(CryptoError::InvalidContext)
        ));
    }

    #[test]
    fn malformed_lengths_are_errors() {
        let (pk, sk) = C::keypair().unwrap();
        for bytes in [
            vec![],
            vec![1u8; C::SIGNATURE_BYTES - 1],
            vec![1u8; C::SIGNATURE_BYTES + 1],
        ] {
            assert!(C::verify(b"message", b"", &bytes, &pk).is_err());
        }

        let pk_bytes = C::public_key_to_bytes(&pk);
        let sk_bytes = C::secret_key_to_bytes(&sk);
        for len in [0, C::PUBLIC_KEY_BYTES - 1, C::PUBLIC_KEY_BYTES + 1] {
            let bytes = pk_bytes
                .iter()
                .copied()
                .cycle()
                .take(len)
                .collect::<Vec<_>>();
            assert!(C::public_key_from_bytes(&bytes).is_err(), "pk len {len}");
        }
        for len in [0, C::SECRET_KEY_BYTES - 1, C::SECRET_KEY_BYTES + 1] {
            let bytes = sk_bytes
                .iter()
                .copied()
                .cycle()
                .take(len)
                .collect::<Vec<_>>();
            assert!(C::secret_key_from_bytes(&bytes).is_err(), "sk len {len}");
        }
        // Right length, invalid ECDSA scalar.
        let mut zero_scalar = sk_bytes.to_vec();
        zero_scalar[MlDsa87::SECRET_KEY_BYTES..].fill(0);
        assert!(C::secret_key_from_bytes(&zero_scalar).is_err());
    }

    #[test]
    fn key_serialisation_round_trip() {
        let (pk, sk) = C::keypair().unwrap();
        let pk_bytes = C::public_key_to_bytes(&pk);
        let decoded_pk = C::public_key_from_bytes(&pk_bytes).unwrap();
        let restored_sk = C::secret_key_from_bytes(&C::secret_key_to_bytes(&sk)).unwrap();
        assert_eq!(
            C::public_key_to_bytes(&C::public_key(&restored_sk)),
            pk_bytes
        );

        let signature = C::sign(b"message", b"ctx", &restored_sk).unwrap();
        C::verify(b"message", b"ctx", &signature, &decoded_pk).unwrap();
    }

    #[test]
    fn nested_composite_supports_third_component() {
        // MlDsa44 stands in for SLH-DSA.
        type N = Composite<Composite<MlDsa87, EcdsaP384>, MlDsa44>;
        assert_eq!(N::SIGNATURE_BYTES, 4627 + 96 + 2420);
        assert_eq!(N::PUBLIC_KEY_BYTES, 2592 + 97 + 1312);
        assert_eq!(N::SECRET_KEY_BYTES, 32 + 48 + 32);

        let (pk, sk) = N::keypair().unwrap();
        let signature = N::sign(b"message", b"ctx", &sk).unwrap();
        N::verify(b"message", b"ctx", &signature, &pk).unwrap();

        let mut tampered = signature;
        tampered[N::SIGNATURE_BYTES - 1] ^= 1;
        assert!(N::verify(b"message", b"ctx", &tampered, &pk).is_err());

        let restored_sk = N::secret_key_from_bytes(&N::secret_key_to_bytes(&sk)).unwrap();
        let signature = N::sign(b"message", b"ctx", &restored_sk).unwrap();
        N::verify(b"message", b"ctx", &signature, &pk).unwrap();
    }
}
