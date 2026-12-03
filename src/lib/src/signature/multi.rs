use crate::signature::*;
use crate::wasm_module::*;
use crate::*;

use ct_codecs::{Encoder, Hex};
use log::*;
use std::collections::HashSet;
use std::io::Read;

impl SecretKey {
    /// Sign a module with the secret key.
    ///
    /// If the module was already signed, the new signature is added to the existing ones.
    /// `key_id` is the key identifier of the public key, to be stored with the signature.
    /// This parameter is optional.
    ///
    /// `detached` prevents the signature from being embedded.
    ///
    /// `allow_extensions` allows new sections to be added to the module later, while retaining the ability for the original module to be verified.
    pub fn sign_multi(
        &self,
        mut module: Module,
        key_id: Option<&Vec<u8>>,
        detached: bool,
        allow_extensions: bool,
    ) -> Result<(Module, Vec<u8>), WSError> {
        let mut hasher = Hash::new();
        let mut hashes = vec![];

        let mut out_sections = vec![];
        let header_section = Section::Custom(CustomSection::default());
        if !detached {
            if allow_extensions {
                module = module.split(|_| true)?;
            }
            out_sections.push(header_section);
        }
        let mut previous_signature_data = None;
        let mut last_was_delimiter = false;
        for (idx, section) in module.sections.iter().enumerate() {
            if section.is_signature_header() {
                debug!("A signature section was already present.");
                if idx != 0 {
                    error!("The signature section was not the first module section");
                    continue;
                }
                if let Section::Custom(custom_section) = section {
                    previous_signature_data = Some(custom_section.signature_data()?);
                }
                continue;
            }
            if section.is_signature_delimiter() {
                section.serialize(&mut hasher)?;
                out_sections.push(section.clone());
                hashes.push(hasher.finalize().to_vec());
                last_was_delimiter = true;
                continue;
            }
            section.serialize(&mut hasher)?;
            out_sections.push(section.clone());
            last_was_delimiter = false;
        }
        if !last_was_delimiter {
            hashes.push(hasher.finalize().to_vec());
        }
        let header_section =
            Self::build_header_section(previous_signature_data, self, key_id, hashes)?;
        if detached {
            Ok((module, header_section.payload().to_vec()))
        } else {
            out_sections[0] = header_section;
            module.sections = out_sections;
            let signature = module.sections[0].payload().to_vec();
            Ok((module, signature))
        }
    }

    fn build_header_section(
        previous_signature_data: Option<SignatureData>,
        sk: &SecretKey,
        key_id: Option<&Vec<u8>>,
        hashes: Vec<Vec<u8>>,
    ) -> Result<Section, WSError> {
        let mut msg: Vec<u8> = vec![];
        msg.extend_from_slice(SIGNATURE_WASM_DOMAIN.as_bytes());
        msg.extend_from_slice(&[
            SIGNATURE_VERSION,
            SIGNATURE_WASM_MODULE_CONTENT_TYPE,
            SIGNATURE_HASH_FUNCTION,
        ]);
        for hash in &hashes {
            msg.extend_from_slice(hash);
        }

        debug!("* Adding signature:\n");

        debug!(
            "sig = Ed25519(sk, \"{}\" ‖ {:02x} ‖ {:02x} ‖ {:02x} ‖ {})\n",
            SIGNATURE_WASM_DOMAIN,
            SIGNATURE_VERSION,
            SIGNATURE_WASM_MODULE_CONTENT_TYPE,
            SIGNATURE_HASH_FUNCTION,
            Hex::encode_to_string(&msg[SIGNATURE_WASM_DOMAIN.len() + 3..]).unwrap()
        );

        let signature = sk.sk.sign(msg, None).to_vec();

        debug!("    = {}\n\n", Hex::encode_to_string(&signature).unwrap());

        let signature_for_hashes = SignatureForHashes {
            key_id: key_id.cloned(),
            alg_id: ED25519_PK_ID,
            signature,
        };

        let mut signed_hashes_set = if let Some(prev) = &previous_signature_data {
            if prev.specification_version != SIGNATURE_VERSION
                || prev.content_type != SIGNATURE_WASM_MODULE_CONTENT_TYPE
                || prev.hash_function != SIGNATURE_HASH_FUNCTION
            {
                return Err(WSError::IncompatibleSignatureVersion);
            }
            prev.signed_hashes_set.clone()
        } else {
            vec![]
        };

        let mut new_hashes = true;
        for previous_signed_hashes_set in &mut signed_hashes_set {
            if previous_signed_hashes_set.hashes == hashes {
                if previous_signed_hashes_set.signatures.iter().any(|sig| {
                    sig.key_id == signature_for_hashes.key_id
                        && sig.signature == signature_for_hashes.signature
                }) {
                    debug!("A matching hash set was already signed with that key.");
                    return Err(WSError::DuplicateSignature);
                }
                debug!("A matching hash set was already signed.");
                previous_signed_hashes_set
                    .signatures
                    .push(signature_for_hashes.clone());
                new_hashes = false;
                break;
            }
        }
        if new_hashes {
            debug!("No matching hash was previously signed.");
            let signatures = vec![signature_for_hashes];
            let new_signed_section_sequences = SignedHashes { hashes, signatures };
            signed_hashes_set.push(new_signed_section_sequences);
        }
        let signature_data = SignatureData {
            specification_version: SIGNATURE_VERSION,
            content_type: SIGNATURE_WASM_MODULE_CONTENT_TYPE,
            hash_function: SIGNATURE_HASH_FUNCTION,
            signed_hashes_set,
        };
        let header_section = Section::Custom(CustomSection::new(
            SIGNATURE_SECTION_HEADER_NAME.to_string(),
            signature_data.serialize()?,
        ));
        Ok(header_section)
    }
}

#[derive(Default)]
pub(crate) struct ValidHashes<'t> {
    pub(crate) all: HashSet<&'t Vec<u8>>,
    /// Kept apart so that a module can't be cut short and still pass as complete.
    pub(crate) entire_module: HashSet<&'t Vec<u8>>,
}

/// Remembers which parts of a module have to be signed.
#[derive(Clone, Default)]
pub(crate) struct SignedRanges {
    current_range_is_selected: Option<bool>,
    any_section_selected: bool,
}

impl SignedRanges {
    /// Return `false` if the section needs a cutting point before it, but there is none.
    pub(crate) fn add_section(&mut self, selected: bool) -> bool {
        self.any_section_selected |= selected;
        *self.current_range_is_selected.get_or_insert(selected) == selected
    }

    /// Return `true` if everything up to this point has to be signed.
    pub(crate) fn end_range(&mut self) -> bool {
        self.current_range_is_selected.take() != Some(false)
    }

    /// Return `true` if the entire module has to be signed, which is also the case when no section was selected.
    pub(crate) fn end_module(&self) -> bool {
        self.current_range_is_selected == Some(true) || !self.any_section_selected
    }
}

impl PublicKey {
    /// Verify the signature of a module, or module subset.
    ///
    /// `reader` is a reader over the raw module data.
    ///
    /// `detached_signature` allows the caller to verify a module without an embedded signature.
    ///
    /// `predicate` should return `true` for each section that needs to be included in the signature verification.
    /// If it never does, the entire module must be signed.
    ///
    /// The end of the module may have been removed. Use `verify()` if it has to be complete.
    pub fn verify_multi<P>(
        &self,
        reader: &mut impl Read,
        detached_signature: Option<&[u8]>,
        mut predicate: P,
    ) -> Result<(), WSError>
    where
        P: FnMut(&Section) -> bool,
    {
        let mut sections = Module::iterate(Module::init_from_reader(reader)?)?.enumerate();
        let signature_header_section = if let Some(detached_signature) = &detached_signature {
            Section::Custom(CustomSection::new(
                SIGNATURE_SECTION_HEADER_NAME.to_string(),
                detached_signature.to_vec(),
            ))
        } else {
            sections.next().ok_or(WSError::ParseError)?.1?
        };
        let signature_header = match signature_header_section {
            Section::Custom(custom_section) if custom_section.is_signature_header() => {
                custom_section
            }
            _ => {
                debug!("This module is not signed");
                return Err(WSError::NoSignatures);
            }
        };

        let signature_data = signature_header.signature_data()?;
        if signature_data.hash_function != SIGNATURE_HASH_FUNCTION {
            debug!(
                "Unsupported hash function: {:02x}",
                signature_data.hash_function
            );
            return Err(WSError::ParseError);
        }

        let signed_hashes_set = signature_data.signed_hashes_set;
        let valid_hashes = self.valid_hashes_for_pk(&signed_hashes_set)?;
        if valid_hashes.all.is_empty() {
            debug!("No valid signatures");
            return Err(WSError::VerificationFailed);
        }
        debug!("Hashes matching the signature:");
        for valid_hash in &valid_hashes.all {
            debug!("  - [{}]", Hex::encode_to_string(valid_hash).unwrap());
        }
        let mut hasher = Hash::new();
        let mut matching_section_ranges = vec![];
        debug!("Computed hashes:");
        let mut signed_ranges = SignedRanges::default();
        for (idx, section) in sections {
            let section = section?;
            section.serialize(&mut hasher)?;
            if !section.is_signature_delimiter() {
                if !signed_ranges.add_section(predicate(&section)) {
                    return Err(WSError::VerificationFailedForPredicates);
                }
                continue;
            }
            if !signed_ranges.end_range() {
                continue;
            }
            let h = hasher.finalize().to_vec();
            debug!("  - [{}]", Hex::encode_to_string(&h).unwrap());
            if !valid_hashes.all.contains(&h) {
                return Err(WSError::VerificationFailedForPredicates);
            }
            matching_section_ranges.push(0..=idx);
        }
        if signed_ranges.end_module() {
            let h = hasher.finalize().to_vec();
            debug!("  - [{}]", Hex::encode_to_string(&h).unwrap());
            if !valid_hashes.entire_module.contains(&h) {
                return Err(WSError::VerificationFailedForPredicates);
            }
            debug!("The entire module is signed");
        }
        debug!("Valid, signed ranges:");
        for range in &matching_section_ranges {
            debug!("  - {}...{}", range.start(), range.end());
        }
        Ok(())
    }

    pub(crate) fn valid_hashes_for_pk<'t>(
        &self,
        signed_hashes_set: &'t [SignedHashes],
    ) -> Result<ValidHashes<'t>, WSError> {
        let mut valid_hashes = ValidHashes::default();
        for signed_section_sequence in signed_hashes_set {
            let mut msg: Vec<u8> = vec![];
            msg.extend_from_slice(SIGNATURE_WASM_DOMAIN.as_bytes());
            msg.extend_from_slice(&[
                SIGNATURE_VERSION,
                SIGNATURE_WASM_MODULE_CONTENT_TYPE,
                SIGNATURE_HASH_FUNCTION,
            ]);
            let hashes = &signed_section_sequence.hashes;
            for hash in hashes {
                msg.extend_from_slice(hash);
            }
            for signature in &signed_section_sequence.signatures {
                if let (Some(sig_key_id), Some(pk_key_id)) = (&signature.key_id, &self.key_id) {
                    if sig_key_id != pk_key_id {
                        continue;
                    }
                }
                let sig = ed25519_compact::Signature::from_slice(&signature.signature)?;
                if self.pk.verify(&msg, &sig).is_err() {
                    continue;
                }
                debug!("Hash signature is valid for key [{}]", Hex::encode_to_string(*self.pk).unwrap());
                valid_hashes.all.extend(hashes);
                valid_hashes.entire_module.extend(hashes.last());
            }
        }
        Ok(valid_hashes)
    }
}
