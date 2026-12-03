//! SLH-DSA-SHA2-128s signatures (FIPS 205).

use crate::error::*;

use hmac_sha256::{Hash, HMAC};
use std::ops::Range;

/// Size of seeds and hashes.
const N: usize = 16;
const HYPERTREE_LAYERS: usize = 7;
const XMSS_HEIGHT: usize = 9;
const FORS_TREES: usize = 14;
const FORS_HEIGHT: usize = 12;
const WOTS_CHAINS: usize = 35;
const WOTS_CHAIN_STEPS: u32 = 15;

const FORS_TREE_SIGNATURE_BYTES: usize = (1 + FORS_HEIGHT) * N;
const XMSS_SIGNATURE_BYTES: usize = (WOTS_CHAINS + XMSS_HEIGHT) * N;
const SIGNATURE_BYTES: usize =
    N + FORS_TREES * FORS_TREE_SIGNATURE_BYTES + HYPERTREE_LAYERS * XMSS_SIGNATURE_BYTES;

const WOTS_HASH: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;
const WOTS_PRF: u8 = 5;
const FORS_PRF: u8 = 6;

/// Every signed message starts with this.
const MESSAGE_PREFIX: [u8; 2] = [0, 0];

/// See RFC 9909.
const PUBLIC_KEY_DER_HEADER: [u8; 18] = [
    0x30, 0x30, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14, 0x03,
    0x21, 0x00,
];
const SECRET_KEY_DER_HEADER: [u8; 20] = [
    0x30, 0x52, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x14, 0x04, 0x40,
];

type Node = [u8; N];

/// Says where a hash is used, so that it can't be reused elsewhere.
#[derive(Clone, Copy)]
struct Adrs([u8; 22]);

impl Adrs {
    fn new(layer: u8, tree: u64) -> Self {
        let mut bytes = [0u8; 22];
        bytes[0] = layer;
        bytes[1..9].copy_from_slice(&tree.to_be_bytes());
        Adrs(bytes)
    }

    fn with_type(mut self, adrs_type: u8, key_pair: u32) -> Self {
        self.0[9] = adrs_type;
        self.0[10..14].copy_from_slice(&key_pair.to_be_bytes());
        self.with_words(0, 0)
    }

    fn with_words(mut self, word1: u32, word2: u32) -> Self {
        self.0[14..18].copy_from_slice(&word1.to_be_bytes());
        self.0[18..].copy_from_slice(&word2.to_be_bytes());
        self
    }
}

fn select_keys(r: &[u8], pk: &[u8], msg: &[u8]) -> ([u32; FORS_TREES], u64, u32) {
    let digest = Hash::hash(&[r, pk, msg].concat());
    let digest = Hash::hash(&[r, &pk[..N], &digest, &[0; 4]].concat());

    let fors_leaves = std::array::from_fn(|i| {
        let pair = u16::from_be_bytes([digest[i * 3 / 2], digest[i * 3 / 2 + 1]]) as u32;
        let leaf = if i % 2 == 0 { pair >> 4 } else { pair & 0xfff };
        ((i as u32) << FORS_HEIGHT) | leaf
    });
    let tree = u64::from_be_bytes(digest[20..28].try_into().unwrap()) & ((1 << 54) - 1);
    let key_pair = u16::from_be_bytes([digest[28], digest[29]]) as u32 & 0x1ff;
    (fors_leaves, tree, key_pair)
}

/// How far to go in each chain. The checksum prevents forgeries.
fn wots_digits(node: &Node) -> [u32; WOTS_CHAINS] {
    let mut digits = [0u32; WOTS_CHAINS];
    for (pair, &byte) in digits.chunks_mut(2).zip(node) {
        pair[0] = (byte >> 4) as u32;
        pair[1] = (byte & 0xf) as u32;
    }
    let checksum: u32 = digits[..2 * N].iter().map(|d| WOTS_CHAIN_STEPS - d).sum();
    digits[2 * N] = checksum >> 8;
    digits[2 * N + 1] = (checksum >> 4) & 0xf;
    digits[2 * N + 2] = checksum & 0xf;
    digits
}

/// These hashes all start with the public seed, so only process it once.
struct SeededHash(Hash);

impl SeededHash {
    fn new(pk_seed: &[u8]) -> Self {
        let mut hasher = Hash::new();
        hasher.update(pk_seed);
        hasher.update([0u8; 64 - N]);
        SeededHash(hasher)
    }

    /// Called `PRF`, `F`, `H` or `T_l` in FIPS 205.
    fn hash(&self, adrs: Adrs, input: &[u8]) -> Node {
        let mut hasher = self.0;
        hasher.update(adrs.0);
        hasher.update(input);
        hasher.finalize()[..N].try_into().unwrap()
    }

    /// Return the root of a tree, and add the proof for the signed leaf to the signature.
    fn treehash(
        &self,
        adrs: Adrs,
        height: usize,
        signed_leaf: u32,
        sig: &mut Vec<u8>,
        leaf: impl Fn(u32) -> Node,
    ) -> Node {
        let path = sig.len();
        sig.resize(path + height * N, 0);
        let first_leaf = signed_leaf >> height << height;
        let mut left = [[0u8; N]; FORS_HEIGHT + 1];
        for i in 0..1 << height {
            let mut idx = first_leaf + i;
            let mut node = leaf(idx);
            let mut z = 0;
            loop {
                if idx == (signed_leaf >> z) ^ 1 {
                    sig[path + z * N..][..N].copy_from_slice(&node);
                }
                if (i >> z) & 1 == 0 {
                    break;
                }
                idx >>= 1;
                let children = [left[z], node];
                z += 1;
                node = self.hash(adrs.with_words(z as u32, idx), children.as_flattened());
            }
            left[z] = node;
        }
        left[height]
    }

    fn root_from_path(&self, adrs: Adrs, mut idx: u32, leaf: Node, path: &[u8]) -> Node {
        let mut node = leaf;
        for (z, sibling) in (1..).zip(path.chunks(N)) {
            let sibling = sibling.try_into().unwrap();
            let children = if idx & 1 == 0 {
                [node, sibling]
            } else {
                [sibling, node]
            };
            idx >>= 1;
            node = self.hash(adrs.with_words(z, idx), children.as_flattened());
        }
        node
    }

    fn wots_chain(&self, adrs: Adrs, chain: usize, node: Node, steps: Range<u32>) -> Node {
        steps.fold(node, |node, step| {
            self.hash(adrs.with_words(chain as u32, step), &node)
        })
    }

    fn wots_chains(
        &self,
        sk_seed: &[u8],
        adrs: Adrs,
        key_pair: u32,
        lengths: [u32; WOTS_CHAINS],
    ) -> [Node; WOTS_CHAINS] {
        let prf_adrs = adrs.with_type(WOTS_PRF, key_pair);
        let hash_adrs = adrs.with_type(WOTS_HASH, key_pair);
        std::array::from_fn(|i| {
            let secret = self.hash(prf_adrs.with_words(i as u32, 0), sk_seed);
            self.wots_chain(hash_adrs, i, secret, 0..lengths[i])
        })
    }

    fn wots_pk(&self, sk_seed: &[u8], adrs: Adrs, key_pair: u32) -> Node {
        let ends = self.wots_chains(sk_seed, adrs, key_pair, [WOTS_CHAIN_STEPS; WOTS_CHAINS]);
        self.hash(adrs.with_type(WOTS_PK, key_pair), ends.as_flattened())
    }

    fn wots_pk_from_sig(&self, adrs: Adrs, key_pair: u32, node: &Node, sig: &[u8]) -> Node {
        let digits = wots_digits(node);
        let hash_adrs = adrs.with_type(WOTS_HASH, key_pair);
        let ends: [Node; WOTS_CHAINS] = std::array::from_fn(|i| {
            let start = sig[i * N..][..N].try_into().unwrap();
            self.wots_chain(hash_adrs, i, start, digits[i]..WOTS_CHAIN_STEPS)
        });
        self.hash(adrs.with_type(WOTS_PK, key_pair), ends.as_flattened())
    }

    fn xmss_root(&self, sk_seed: &[u8], adrs: Adrs, key_pair: u32, sig: &mut Vec<u8>) -> Node {
        self.treehash(adrs.with_type(TREE, 0), XMSS_HEIGHT, key_pair, sig, |i| {
            self.wots_pk(sk_seed, adrs, i)
        })
    }
}

#[derive(Clone, Eq, PartialEq, Hash)]
pub struct PublicKey(pub(super) [u8; 2 * N]);

impl PublicKey {
    pub fn from_slice(pk: &[u8]) -> Result<Self, WSError> {
        Ok(PublicKey(pk.try_into().map_err(|_| WSError::InvalidKey)?))
    }

    pub fn from_der(der: &[u8]) -> Result<Self, WSError> {
        let pk = der.strip_prefix(&PUBLIC_KEY_DER_HEADER[..]);
        Self::from_slice(pk.ok_or(WSError::InvalidKey)?)
    }

    pub fn to_der(&self) -> Vec<u8> {
        [&PUBLIC_KEY_DER_HEADER[..], &self.0].concat()
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        self.verify_internal(&[&MESSAGE_PREFIX, msg].concat(), sig)
    }

    fn verify_internal(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != SIGNATURE_BYTES {
            return false;
        }
        let (r, sig) = sig.split_at(N);
        let (fors_sig, hypertree_sig) = sig.split_at(FORS_TREES * FORS_TREE_SIGNATURE_BYTES);
        let (pk_seed, pk_root) = self.0.split_at(N);
        let hasher = SeededHash::new(pk_seed);
        let (fors_leaves, mut tree, mut key_pair) = select_keys(r, &self.0, msg);

        let adrs = Adrs::new(0, tree);
        let fors_adrs = adrs.with_type(FORS_TREE, key_pair);
        let mut roots = [[0u8; N]; FORS_TREES];
        let fors_sigs = fors_sig.chunks(FORS_TREE_SIGNATURE_BYTES);
        for ((root, idx), sig) in roots.iter_mut().zip(fors_leaves).zip(fors_sigs) {
            let (secret, path) = sig.split_at(N);
            let leaf = hasher.hash(fors_adrs.with_words(0, idx), secret);
            *root = hasher.root_from_path(fors_adrs, idx, leaf, path);
        }
        let mut node = hasher.hash(adrs.with_type(FORS_ROOTS, key_pair), roots.as_flattened());

        for (layer, sig) in (0..).zip(hypertree_sig.chunks(XMSS_SIGNATURE_BYTES)) {
            let adrs = Adrs::new(layer, tree);
            let (wots_sig, path) = sig.split_at(WOTS_CHAINS * N);
            let leaf = hasher.wots_pk_from_sig(adrs, key_pair, &node, wots_sig);
            node = hasher.root_from_path(adrs.with_type(TREE, 0), key_pair, leaf, path);
            key_pair = (tree & 0x1ff) as u32;
            tree >>= XMSS_HEIGHT;
        }
        node == pk_root
    }
}

#[derive(Clone, Eq, PartialEq, Hash)]
pub struct SecretKey(pub(super) [u8; 4 * N]);

impl SecretKey {
    pub fn generate() -> Self {
        let mut seeds = [0u8; 3 * N];
        getrandom::fill(&mut seeds).expect("RNG failure");
        let sk = Self::from_seeds(&seeds);
        wipe(&mut seeds);
        sk
    }

    fn from_seeds(seeds: &[u8; 3 * N]) -> Self {
        let mut sk = SecretKey([0u8; 4 * N]);
        let (sk_seed, pk_seed) = (&seeds[..N], &seeds[2 * N..]);
        let adrs = Adrs::new(HYPERTREE_LAYERS as u8 - 1, 0);
        let root = SeededHash::new(pk_seed).xmss_root(sk_seed, adrs, 0, &mut vec![]);
        sk.0[..3 * N].copy_from_slice(seeds);
        sk.0[3 * N..].copy_from_slice(&root);
        sk
    }

    pub fn from_slice(sk: &[u8]) -> Result<Self, WSError> {
        Ok(SecretKey(sk.try_into().map_err(|_| WSError::InvalidKey)?))
    }

    pub fn from_der(der: &[u8]) -> Result<Self, WSError> {
        let sk = der.strip_prefix(&SECRET_KEY_DER_HEADER[..]);
        Self::from_slice(sk.ok_or(WSError::InvalidKey)?)
    }

    pub fn to_der(&self) -> Vec<u8> {
        [&SECRET_KEY_DER_HEADER[..], &self.0].concat()
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0[2 * N..].try_into().unwrap())
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, WSError> {
        let mut opt_rand = [0u8; N];
        getrandom::fill(&mut opt_rand)
            .map_err(|_| WSError::InternalError("RNG error".to_string()))?;
        self.sign_internal(&[&MESSAGE_PREFIX, msg].concat(), &opt_rand)
    }

    fn sign_internal(&self, msg: &[u8], opt_rand: &[u8]) -> Result<Vec<u8>, WSError> {
        let (secret, pk) = self.0.split_at(2 * N);
        let (sk_seed, sk_prf) = secret.split_at(N);
        let (pk_seed, pk_root) = pk.split_at(N);
        let hasher = SeededHash::new(pk_seed);

        let r = &HMAC::mac([opt_rand, msg].concat(), sk_prf)[..N];
        let mut sig = Vec::with_capacity(SIGNATURE_BYTES);
        sig.extend_from_slice(r);
        let (fors_leaves, mut tree, mut key_pair) = select_keys(r, pk, msg);

        let adrs = Adrs::new(0, tree);
        let prf_adrs = adrs.with_type(FORS_PRF, key_pair);
        let fors_adrs = adrs.with_type(FORS_TREE, key_pair);
        let secret = |idx| hasher.hash(prf_adrs.with_words(0, idx), sk_seed);
        let roots = fors_leaves.map(|idx| {
            sig.extend_from_slice(&secret(idx));
            hasher.treehash(fors_adrs, FORS_HEIGHT, idx, &mut sig, |idx| {
                hasher.hash(fors_adrs.with_words(0, idx), &secret(idx))
            })
        });
        let mut node = hasher.hash(adrs.with_type(FORS_ROOTS, key_pair), roots.as_flattened());

        for layer in 0..HYPERTREE_LAYERS {
            let adrs = Adrs::new(layer as u8, tree);
            let wots_sig = hasher.wots_chains(sk_seed, adrs, key_pair, wots_digits(&node));
            sig.extend_from_slice(wots_sig.as_flattened());
            node = hasher.xmss_root(sk_seed, adrs, key_pair, &mut sig);
            key_pair = (tree & 0x1ff) as u32;
            tree >>= XMSS_HEIGHT;
        }
        if node != pk_root {
            return Err(WSError::InvalidKey);
        }
        Ok(sig)
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

pub fn wipe(secret: &mut [u8]) {
    secret.fill(0);
    std::hint::black_box(secret);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ct_codecs::{Decoder, Hex};

    // NIST test vector (ACVP sigGen 474)
    const SECRET_KEY: &str = "4085aa627900b840e149131467ee210a349db60ad221a61d8f30c278b6219822a7c2591c9210fdff46aef06a5e85c67c37e9650533d3d5031144007de6e0661d";
    const RANDOMNESS: &str = "6caf778985eb529567f28e9aa0c9e482";
    const MESSAGE: &str = "0035265c4f768725885441a70c6e3de2d2cb18e56ac77ae4c4739eb27bb6dae931d526249bfccc1b89d776f16d495ef047e3a96884d19f0b";
    const SIGNATURE_SHA256: &str =
        "a4907ba3b95b01ad46170e4810fa4928afe8b4098fce595dc63c7d509594a5a7";

    fn decode(hex: &str) -> Vec<u8> {
        Hex::decode_to_vec(hex, None).unwrap()
    }

    fn secret_key() -> SecretKey {
        SecretKey::from_slice(&decode(SECRET_KEY)).unwrap()
    }

    #[test]
    fn matches_nist_test_vector() {
        let sk = secret_key();
        let pk = sk.public_key();
        assert!(SecretKey::from_seeds(sk.0[..3 * N].try_into().unwrap()) == sk);

        let msg = decode(MESSAGE);
        let sig = sk.sign_internal(&msg, &decode(RANDOMNESS)).unwrap();
        assert_eq!(Hash::hash(&sig)[..], decode(SIGNATURE_SHA256));
        assert!(pk.verify_internal(&msg, &sig));

        let mut modified = sig.clone();
        modified[SIGNATURE_BYTES - 1] ^= 1;
        for invalid in [&modified, &sig[1..], &[&sig[..], &[0]].concat()] {
            assert!(!pk.verify_internal(&msg, invalid));
        }
    }

    #[test]
    fn signs_with_an_empty_context() {
        let sk = secret_key();
        let sig = sk.sign_internal(b"\0\0test", &[0; N]).unwrap();
        assert!(sk.public_key().verify(b"test", &sig));
    }

    #[test]
    fn does_not_sign_with_a_damaged_key() {
        let mut sk = secret_key();
        sk.0[0] ^= 1;
        assert!(matches!(sk.sign(b"test"), Err(WSError::InvalidKey)));
    }
}
