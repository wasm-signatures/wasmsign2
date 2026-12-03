pub use crate::error::*;
use crate::signature::slh_dsa::{self, wipe};
use crate::signature::SignatureForHashes;

use ct_codecs::{Base64, Decoder, Encoder, Hex};
#[cfg(feature = "openssh")]
use ssh_keys::{self, openssh};
use std::collections::HashSet;
use std::fs::File;
use std::io::prelude::*;
use std::path::Path;
use std::{fmt, str};

pub(crate) const ED25519_PK_ID: u8 = 0x01;
pub(crate) const ED25519_SK_ID: u8 = 0x81;
pub(crate) const SLH_DSA_SHA2_128S_PK_ID: u8 = 0x02;
pub(crate) const SLH_DSA_SHA2_128S_SK_ID: u8 = 0x82;

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum SignatureAlgorithm {
    Ed25519,
    SlhDsaSha2_128s,
}

impl SignatureAlgorithm {
    pub fn from_alg_id(alg_id: u8) -> Option<Self> {
        match alg_id {
            ED25519_PK_ID => Some(SignatureAlgorithm::Ed25519),
            SLH_DSA_SHA2_128S_PK_ID => Some(SignatureAlgorithm::SlhDsaSha2_128s),
            _ => None,
        }
    }

    pub fn alg_id(self) -> u8 {
        match self {
            SignatureAlgorithm::Ed25519 => ED25519_PK_ID,
            SignatureAlgorithm::SlhDsaSha2_128s => SLH_DSA_SHA2_128S_PK_ID,
        }
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureAlgorithm::Ed25519 => write!(f, "Ed25519"),
            SignatureAlgorithm::SlhDsaSha2_128s => write!(f, "SLH-DSA-SHA2-128s"),
        }
    }
}

impl str::FromStr for SignatureAlgorithm {
    type Err = WSError;

    fn from_str(s: &str) -> Result<Self, WSError> {
        match s.to_ascii_lowercase().as_str() {
            "ed25519" => Ok(SignatureAlgorithm::Ed25519),
            "slh-dsa-sha2-128s" | "slh_dsa_sha2_128s" => Ok(SignatureAlgorithm::SlhDsaSha2_128s),
            _ => Err(WSError::UsageError(
                "Unknown algorithm, use slh-dsa-sha2-128s or ed25519",
            )),
        }
    }
}

#[derive(Clone, Eq, PartialEq, Hash)]
enum PublicKeyInner {
    Ed25519(ed25519_compact::PublicKey),
    SlhDsaSha2_128s(slh_dsa::PublicKey),
}

#[cfg(feature = "openssh")]
fn read_openssh_file(file: impl AsRef<Path>) -> Result<String, WSError> {
    String::from_utf8(std::fs::read(file)?).map_err(|_| WSError::NotAnOpenSSHKey)
}

fn decode_pem(pem: &str, label: &str) -> Result<Vec<u8>, WSError> {
    let (_, pem) = pem
        .split_once(&format!("-----BEGIN {label}-----"))
        .ok_or(WSError::InvalidKey)?;
    let (b64, _) = pem
        .split_once(&format!("-----END {label}-----"))
        .ok_or(WSError::InvalidKey)?;
    Base64::decode_to_vec(b64, Some(b"\r\n\t ")).map_err(|_| WSError::InvalidKey)
}

/// Return the type and content of the first element, and what comes after it.
fn read_der(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, len, der) = match der {
        [tag, len @ 0..=0x7f, der @ ..] | [tag, 0x81, len, der @ ..] => (tag, [0, *len], der),
        [tag, 0x82, high, low, der @ ..] => (tag, [*high, *low], der),
        _ => return None,
    };
    let (content, der) = der.split_at_checked(u16::from_be_bytes(len) as usize)?;
    Some((*tag, content, der))
}

/// Other tools can add attributes and the public key after the secret key.
fn split_secret_key_der(der: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let (0x30, [0x02, 0x01, 0 | 1, fields @ ..], []) = read_der(der)? else {
        return None;
    };
    let (_, _, rest) = read_der(fields)?;
    let (_, _, rest) = read_der(rest)?;
    let fields = &fields[..fields.len() - rest.len()];
    let sk = [&[0x30, (fields.len() + 3) as u8, 0x02, 0x01, 0x00], fields].concat();
    match read_der(rest) {
        Some((0xa0, _, pk)) => Some((sk, pk)),
        _ => Some((sk, rest)),
    }
}

fn encode_pem(der: &[u8], label: &str) -> String {
    let mut b64 = Base64::encode_to_string(der).unwrap().into_bytes();
    // Growing the string would leave a copy of the secret key in memory.
    let mut pem = String::with_capacity(256);
    pem.push_str(&format!("-----BEGIN {label}-----\n"));
    for line in b64.chunks(64) {
        pem.extend(line.iter().map(|&c| c as char));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    wipe(&mut b64);
    pem
}

/// A public key.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct PublicKey {
    inner: PublicKeyInner,
    pub key_id: Option<Vec<u8>>,
}

impl PublicKey {
    /// Create a public key from raw bytes.
    pub fn from_bytes(pk: &[u8]) -> Result<Self, WSError> {
        let (id, bytes) = pk.split_first().ok_or(WSError::InvalidKey)?;
        let inner = match *id {
            ED25519_PK_ID => PublicKeyInner::Ed25519(
                ed25519_compact::PublicKey::from_slice(bytes).map_err(|_| WSError::InvalidKey)?,
            ),
            SLH_DSA_SHA2_128S_PK_ID => {
                PublicKeyInner::SlhDsaSha2_128s(slh_dsa::PublicKey::from_slice(bytes)?)
            }
            _ => return Err(WSError::UnsupportedKeyType),
        };
        Ok(Self { inner, key_id: None })
    }

    /// Deserialize a PEM-encoded public key.
    pub fn from_pem(pem: &str) -> Result<Self, WSError> {
        Self::from_der(&decode_pem(pem, "PUBLIC KEY")?)
    }

    /// Deserialize a DER-encoded public key.
    pub fn from_der(der: &[u8]) -> Result<Self, WSError> {
        let inner = match ed25519_compact::PublicKey::from_der(der) {
            Ok(pk) => PublicKeyInner::Ed25519(pk),
            Err(_) => PublicKeyInner::SlhDsaSha2_128s(slh_dsa::PublicKey::from_der(der)?),
        };
        Ok(Self { inner, key_id: None })
    }

    /// Return the public key as raw bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![self.algorithm().alg_id()];
        bytes.extend_from_slice(self.raw_bytes());
        bytes
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        match &self.inner {
            PublicKeyInner::Ed25519(_) => SignatureAlgorithm::Ed25519,
            PublicKeyInner::SlhDsaSha2_128s(_) => SignatureAlgorithm::SlhDsaSha2_128s,
        }
    }

    /// Return the key without its algorithm identifier.
    pub fn raw_bytes(&self) -> &[u8] {
        match &self.inner {
            PublicKeyInner::Ed25519(pk) => &pk[..],
            PublicKeyInner::SlhDsaSha2_128s(pk) => &pk.0,
        }
    }

    /// This does not check the key identifier.
    pub(crate) fn is_valid_signature(&self, msg: &[u8], signature: &SignatureForHashes) -> bool {
        if signature.alg_id != self.algorithm().alg_id() {
            return false;
        }
        match &self.inner {
            PublicKeyInner::Ed25519(pk) => ed25519_compact::Signature::from_slice(&signature.signature)
                .is_ok_and(|sig| pk.verify(msg, &sig).is_ok()),
            PublicKeyInner::SlhDsaSha2_128s(pk) => pk.verify(msg, &signature.signature),
        }
    }

    /// Serialize the public key using PEM encoding.
    pub fn to_pem(&self) -> String {
        encode_pem(&self.to_der(), "PUBLIC KEY")
    }

    /// Serialize the public key using DER encoding.
    pub fn to_der(&self) -> Vec<u8> {
        match &self.inner {
            PublicKeyInner::Ed25519(pk) => pk.to_der(),
            PublicKeyInner::SlhDsaSha2_128s(pk) => pk.to_der(),
        }
    }

    /// Read public key from a file.
    pub fn from_file(file: impl AsRef<Path>) -> Result<Self, WSError> {
        let mut fp = File::open(file)?;
        let mut bytes = vec![];
        fp.read_to_end(&mut bytes)?;
        Self::from_bytes(&bytes)
    }

    /// Save the public key to a file.
    pub fn to_file(&self, file: impl AsRef<Path>) -> Result<(), WSError> {
        let mut fp = File::create(file)?;
        fp.write_all(&self.to_bytes())?;
        Ok(())
    }

    /// Parse a single OpenSSH public key.
    #[cfg(feature = "openssh")]
    pub fn from_openssh(lines: &str) -> Result<Self, WSError> {
        for line in lines.lines() {
            let line = line.trim();
            if let Ok(ssh_keys::PublicKey::Ed25519(raw)) = openssh::parse_public_key(line) {
                let mut bytes = vec![ED25519_PK_ID];
                bytes.extend_from_slice(&raw);
                if let Ok(pk) = PublicKey::from_bytes(&bytes) {
                    return Ok(pk);
                }
            };
        }
        Err(WSError::ParseError)
    }

    /// Parse a single OpenSSH public key from a file.
    #[cfg(feature = "openssh")]
    pub fn from_openssh_file(file: impl AsRef<Path>) -> Result<Self, WSError> {
        Self::from_openssh(&read_openssh_file(file)?)
    }

    /// Try to guess the public key format.
    pub fn from_any(data: &[u8]) -> Result<Self, WSError> {
        if let Ok(pk) = Self::from_bytes(data) {
            return Ok(pk);
        }
        if let Ok(pk) = Self::from_der(data) {
            return Ok(pk);
        }
        let s = str::from_utf8(data).map_err(|_| WSError::ParseError)?;
        if let Ok(pk) = Self::from_pem(s) {
            return Ok(pk);
        }
        #[cfg(feature = "openssh")]
        if let Ok(pk) = Self::from_openssh(s) {
            return Ok(pk);
        }
        Err(WSError::ParseError)
    }

    /// Load a key from a file, trying to guess its format.
    pub fn from_any_file(file: impl AsRef<Path>) -> Result<Self, WSError> {
        let mut fp = File::open(file)?;
        let mut bytes = vec![];
        fp.read_to_end(&mut bytes)?;
        Self::from_any(&bytes)
    }

    /// Return the key identifier associated with this public key, if there is one.
    pub fn key_id(&self) -> Option<&Vec<u8>> {
        self.key_id.as_ref()
    }

    /// Compute a deterministic key identifier for this public key, if it doesn't already have one.
    pub fn attach_default_key_id(mut self) -> Self {
        if self.key_id.is_none() {
            self.key_id = Some(hmac_sha256::HMAC::mac(b"key_id", self.raw_bytes())[0..12].to_vec());
        }
        self
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PublicKey {{ [{}] - key_id: {:?} }}",
            Hex::encode_to_string(self.raw_bytes()).unwrap(),
            self.key_id()
                .map(|key_id| format!("[{}]", Hex::encode_to_string(key_id).unwrap()))
        )
    }
}

#[derive(Clone, Eq, PartialEq, Hash)]
enum SecretKeyInner {
    Ed25519(ed25519_compact::SecretKey),
    SlhDsaSha2_128s(slh_dsa::SecretKey),
}

/// A secret key.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct SecretKey {
    inner: SecretKeyInner,
}

impl SecretKey {
    /// Create a secret key from raw bytes.
    pub fn from_bytes(sk: &[u8]) -> Result<Self, WSError> {
        let (id, bytes) = sk.split_first().ok_or(WSError::InvalidKey)?;
        let inner = match *id {
            ED25519_SK_ID => SecretKeyInner::Ed25519(
                ed25519_compact::SecretKey::from_slice(bytes).map_err(|_| WSError::InvalidKey)?,
            ),
            SLH_DSA_SHA2_128S_SK_ID => {
                SecretKeyInner::SlhDsaSha2_128s(slh_dsa::SecretKey::from_slice(bytes)?)
            }
            _ => return Err(WSError::UnsupportedKeyType),
        };
        Ok(Self { inner })
    }

    /// Deserialize a PEM-encoded secret key.
    pub fn from_pem(pem: &str) -> Result<Self, WSError> {
        let mut der = decode_pem(pem, "PRIVATE KEY")?;
        let sk = Self::from_der(&der);
        wipe(&mut der);
        sk
    }

    /// Deserialize a DER-encoded secret key.
    pub fn from_der(der: &[u8]) -> Result<Self, WSError> {
        let (mut der, pk) = split_secret_key_der(der).ok_or(WSError::InvalidKey)?;
        let inner = match ed25519_compact::SecretKey::from_der(&der) {
            Ok(sk) => Ok(SecretKeyInner::Ed25519(sk)),
            Err(_) => slh_dsa::SecretKey::from_der(&der).map(SecretKeyInner::SlhDsaSha2_128s),
        };
        wipe(&mut der);
        let sk = Self { inner: inner? };
        if !pk.is_empty() && !pk.ends_with(sk.public_key().raw_bytes()) {
            return Err(WSError::InvalidKey);
        }
        Ok(sk)
    }

    /// Return the secret key as raw bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![match &self.inner {
            SecretKeyInner::Ed25519(_) => ED25519_SK_ID,
            SecretKeyInner::SlhDsaSha2_128s(_) => SLH_DSA_SHA2_128S_SK_ID,
        }];
        bytes.extend_from_slice(self.raw_bytes());
        bytes
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        match &self.inner {
            SecretKeyInner::Ed25519(_) => SignatureAlgorithm::Ed25519,
            SecretKeyInner::SlhDsaSha2_128s(_) => SignatureAlgorithm::SlhDsaSha2_128s,
        }
    }

    pub fn public_key(&self) -> PublicKey {
        let inner = match &self.inner {
            SecretKeyInner::Ed25519(sk) => PublicKeyInner::Ed25519(sk.public_key()),
            SecretKeyInner::SlhDsaSha2_128s(sk) => PublicKeyInner::SlhDsaSha2_128s(sk.public_key()),
        };
        PublicKey { inner, key_id: None }
    }

    /// Return the key without its algorithm identifier.
    pub fn raw_bytes(&self) -> &[u8] {
        match &self.inner {
            SecretKeyInner::Ed25519(sk) => &sk[..],
            SecretKeyInner::SlhDsaSha2_128s(sk) => &sk.0,
        }
    }

    pub(crate) fn sign_message(
        &self,
        msg: &[u8],
        key_id: Option<&Vec<u8>>,
    ) -> Result<SignatureForHashes, WSError> {
        let signature = match &self.inner {
            SecretKeyInner::Ed25519(sk) => sk.sign(msg, None).to_vec(),
            SecretKeyInner::SlhDsaSha2_128s(sk) => sk.sign(msg)?,
        };
        Ok(SignatureForHashes {
            key_id: key_id.cloned(),
            alg_id: self.algorithm().alg_id(),
            signature,
        })
    }

    /// Serialize the secret key using PEM encoding.
    pub fn to_pem(&self) -> String {
        let mut der = self.to_der();
        let pem = encode_pem(&der, "PRIVATE KEY");
        wipe(&mut der);
        pem
    }

    /// Serialize the secret key using DER encoding.
    pub fn to_der(&self) -> Vec<u8> {
        match &self.inner {
            SecretKeyInner::Ed25519(sk) => sk.to_der(),
            SecretKeyInner::SlhDsaSha2_128s(sk) => sk.to_der(),
        }
    }

    /// Read a secret key from a file.
    pub fn from_file(file: impl AsRef<Path>) -> Result<Self, WSError> {
        let mut fp = File::open(file)?;
        let mut bytes = vec![];
        fp.read_to_end(&mut bytes)?;
        Self::from_bytes(&bytes)
    }

    /// Save a secret key to a file.
    pub fn to_file(&self, file: impl AsRef<Path>) -> Result<(), WSError> {
        let mut fp = File::create(file)?;
        fp.write_all(&self.to_bytes())?;
        Ok(())
    }

    /// Parse an OpenSSH secret key.
    #[cfg(feature = "openssh")]
    pub fn from_openssh(lines: &str) -> Result<Self, WSError> {
        for sk in openssh::parse_private_key(lines).map_err(|_| WSError::ParseError)? {
            if let ssh_keys::PrivateKey::Ed25519(raw) = sk {
                let mut bytes = vec![ED25519_SK_ID];
                bytes.extend_from_slice(&raw);
                return Self::from_bytes(&bytes);
            }
        }
        Err(WSError::UnsupportedKeyType)
    }

    /// Read an OpenSSH key from a file.
    #[cfg(feature = "openssh")]
    pub fn from_openssh_file(file: impl AsRef<Path>) -> Result<Self, WSError> {
        Self::from_openssh(&read_openssh_file(file)?)
    }

    /// Try to guess the secret key format.
    pub fn from_any(data: &[u8]) -> Result<Self, WSError> {
        if let Ok(sk) = Self::from_bytes(data) {
            return Ok(sk);
        }
        if let Ok(sk) = Self::from_der(data) {
            return Ok(sk);
        }
        let s = str::from_utf8(data).map_err(|_| WSError::ParseError)?;
        if let Ok(sk) = Self::from_pem(s) {
            return Ok(sk);
        }
        #[cfg(feature = "openssh")]
        if let Ok(sk) = Self::from_openssh(s) {
            return Ok(sk);
        }
        Err(WSError::ParseError)
    }

    /// Load a key from a file, trying to guess its format.
    pub fn from_any_file(file: impl AsRef<Path>) -> Result<Self, WSError> {
        let mut fp = File::open(file)?;
        let mut bytes = vec![];
        fp.read_to_end(&mut bytes)?;
        Self::from_any(&bytes)
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SecretKey {{ [{}] }}",
            Hex::encode_to_string(self.raw_bytes()).unwrap(),
        )
    }
}

/// A key pair.
#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub struct KeyPair {
    /// The public key.
    pub pk: PublicKey,
    /// The secret key.
    pub sk: SecretKey,
}

impl KeyPair {
    /// Generate a new key pair.
    pub fn generate(alg: SignatureAlgorithm) -> Self {
        let inner = match alg {
            SignatureAlgorithm::Ed25519 => {
                SecretKeyInner::Ed25519(ed25519_compact::KeyPair::generate().sk)
            }
            SignatureAlgorithm::SlhDsaSha2_128s => {
                SecretKeyInner::SlhDsaSha2_128s(slh_dsa::SecretKey::generate())
            }
        };
        let sk = SecretKey { inner };
        KeyPair { pk: sk.public_key(), sk }
    }
}

/// A set of multiple public keys.
#[derive(Debug, Clone)]
pub struct PublicKeySet {
    pub pks: HashSet<PublicKey>,
}

impl PublicKeySet {
    /// Create an empty public key set.
    pub fn empty() -> Self {
        PublicKeySet {
            pks: HashSet::new(),
        }
    }

    /// Create a new public key set.
    pub fn new(pks: HashSet<PublicKey>) -> Self {
        PublicKeySet { pks }
    }

    /// Parse an OpenSSH public key set.
    #[cfg(feature = "openssh")]
    pub fn from_openssh(lines: &str) -> Result<Self, WSError> {
        let mut pks = PublicKeySet::empty();
        for line in lines.lines() {
            let line = line.trim();
            if let Ok(ssh_keys::PublicKey::Ed25519(raw)) = openssh::parse_public_key(line) {
                let mut bytes = vec![ED25519_PK_ID];
                bytes.extend_from_slice(&raw);
                if let Ok(pk) = PublicKey::from_bytes(&bytes) {
                    pks.pks.insert(pk);
                }
            };
        }
        Ok(pks)
    }

    /// Parse an OpenSSH public key set from a file.
    #[cfg(feature = "openssh")]
    pub fn from_openssh_file(file: impl AsRef<Path>) -> Result<Self, WSError> {
        Self::from_openssh(&read_openssh_file(file)?)
    }

    /// Return the number of keys in the set.
    pub fn len(&self) -> usize {
        self.pks.len()
    }

    /// Return true if the set is empty.
    pub fn is_empty(&self) -> bool {
        self.pks.is_empty()
    }

    /// Add a public key to the set.
    pub fn insert(&mut self, pk: PublicKey) -> Result<(), WSError> {
        if !self.pks.insert(pk) {
            return Err(WSError::DuplicatePublicKey);
        }
        Ok(())
    }

    /// Parse and add a key to the set, trying to guess its format.
    pub fn insert_any(&mut self, data: &[u8]) -> Result<(), WSError> {
        #[cfg(feature = "openssh")]
        if let Ok(s) = str::from_utf8(data) {
            if let Ok(pk) = PublicKey::from_openssh(s) {
                self.insert(pk)?;
                return Ok(());
            }
        }
        let pk = PublicKey::from_any(data)?;
        self.insert(pk)
    }

    /// Load, parse and add a key to the set, trying to guess its format.
    pub fn insert_any_file(&mut self, file: impl AsRef<Path>) -> Result<(), WSError> {
        let mut fp = File::open(file)?;
        let mut data = vec![];
        fp.read_to_end(&mut data)?;
        self.insert_any(&data)
    }

    /// Merge another public key set into this one.
    pub fn merge(&mut self, other: &PublicKeySet) -> Result<(), WSError> {
        for pk in other.pks.iter() {
            self.insert(pk.clone())?;
        }
        Ok(())
    }

    /// Remove a key from the set.
    pub fn remove(&mut self, pk: &PublicKey) -> Result<(), WSError> {
        if !self.pks.remove(pk) {
            return Err(WSError::UnknownPublicKey);
        }
        Ok(())
    }

    /// Return the hash set storing the keys.
    pub fn items(&self) -> &HashSet<PublicKey> {
        &self.pks
    }

    /// Return the mutable hash set storing the keys.
    pub fn items_mut(&mut self) -> &mut HashSet<PublicKey> {
        &mut self.pks
    }

    /// Add a deterministic key identifier to all the keys that don't have one already.
    pub fn attach_default_key_id(mut self) -> Self {
        self.pks = self
            .pks
            .into_iter()
            .map(|pk| pk.attach_default_key_id())
            .collect();
        self
    }
}
