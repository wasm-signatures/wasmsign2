use wasmsign2::{
    KeyPair, Module, PublicKey, SecretKey, SignatureAlgorithm, SignatureData,
    SignatureForHashes, WSError,
};

const OPENSSL_SK: &str = "-----BEGIN PRIVATE KEY-----
MFICAQAwCwYJYIZIAWUDBAMUBEAfWjGD71Jvf3JWbLrpblUz75o9jxsmh25aGSOd
FSEPvOFjV6ZMKgI8dkiJ7CCTPxfhMkbiQFp/5rm4xFhJYeYd
-----END PRIVATE KEY-----
";
const OPENSSL_SK_WITH_PK: &str = "-----BEGIN PRIVATE KEY-----
MIGaAgEBMAsGCWCGSAFlAwQDFARAH1oxg+9Sb39yVmy66W5VM++aPY8bJoduWhkj
nRUhD7zhY1emTCoCPHZIiewgkz8X4TJG4kBaf+a5uMRYSWHmHaAjMCEGCSqGSIb3
DQEJFDEUHhIAdwBhAHMAbQBzAGkAZwBuADKBIQDhY1emTCoCPHZIiewgkz8X4TJG
4kBaf+a5uMRYSWHmHQ==
-----END PRIVATE KEY-----
";
const OPENSSL_PK: &str = "-----BEGIN PUBLIC KEY-----
MDAwCwYJYIZIAWUDBAMUAyEA4WNXpkwqAjx2SInsIJM/F+EyRuJAWn/mubjEWElh
5h0=
-----END PUBLIC KEY-----
";

fn module() -> Module {
    Module::deserialize(&mut &b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0"[..]).unwrap()
}

fn verify(pk: &PublicKey, module: &Module) -> bool {
    let mut bytes = vec![];
    module.serialize(&mut bytes).unwrap();
    pk.verify(&mut &bytes[..], None).is_ok()
}

#[test]
fn reads_and_writes_openssl_keys() {
    let sk = SecretKey::from_pem(OPENSSL_SK).unwrap();
    let pk = sk.public_key();
    assert_eq!((sk.to_pem(), pk.to_pem()), (OPENSSL_SK.into(), OPENSSL_PK.into()));

    assert_eq!(SecretKey::from_pem(OPENSSL_SK_WITH_PK).unwrap(), sk);
    let other_pk = OPENSSL_SK_WITH_PK.replace("HmHQ==", "HmHA==");
    assert!(matches!(SecretKey::from_pem(&other_pk), Err(WSError::InvalidKey)));

    let mut with_attributes = sk.to_der();
    with_attributes[1] += 2;
    with_attributes.extend([0xa0, 0]);
    assert_eq!(SecretKey::from_der(&with_attributes).unwrap(), sk);

    for data in [sk.to_bytes(), sk.to_der(), sk.to_pem().into_bytes()] {
        assert_eq!(SecretKey::from_any(&data).unwrap(), sk);
    }
    for data in [pk.to_bytes(), pk.to_der(), pk.to_pem().into_bytes()] {
        assert_eq!(PublicKey::from_any(&data).unwrap(), pk);
    }
}

fn edit_signatures(module: Module, edit: impl Fn(&mut Vec<SignatureForHashes>)) -> Module {
    let (module, signature) = module.detach_signature().unwrap();
    let mut data = SignatureData::deserialize(signature).unwrap();
    edit(&mut data.signed_hashes_set[0].signatures);
    module.attach_signature(&data.serialize().unwrap()).unwrap()
}

#[test]
fn coexists_with_other_signatures() {
    let ed25519 = KeyPair::generate(SignatureAlgorithm::Ed25519);
    let slh_dsa = KeyPair::generate(SignatureAlgorithm::SlhDsaSha2_128s);

    let signed = slh_dsa.sk.sign(module(), None).unwrap();
    let signed = edit_signatures(signed, |signatures| {
        let unknown = SignatureForHashes { key_id: None, alg_id: 0x7f, signature: vec![1, 2, 3] };
        let malformed = SignatureForHashes { alg_id: 0x01, ..unknown.clone() };
        signatures.splice(0..0, [unknown, malformed]);
    });
    let (signed, _) = ed25519.sk.sign_multi(signed, None, false, false).unwrap();
    assert!(verify(&ed25519.pk, &signed));
    assert!(verify(&slh_dsa.pk, &signed));
    assert_eq!(
        signed.signature_info().unwrap().algorithms(),
        [
            None,
            Some(SignatureAlgorithm::Ed25519),
            Some(SignatureAlgorithm::SlhDsaSha2_128s),
            Some(SignatureAlgorithm::Ed25519),
        ]
    );

    for sk in [&ed25519.sk, &slh_dsa.sk] {
        let again = sk.sign_multi(signed.clone(), None, false, false);
        assert!(matches!(again, Err(WSError::DuplicateSignature)));
    }
    let key_id = vec![1];
    assert!(ed25519.sk.sign_multi(signed.clone(), Some(&key_id), false, false).is_ok());

    let full = edit_signatures(signed.clone(), |signatures| {
        signatures.resize(256, signatures[0].clone())
    });
    let one_more = ed25519.sk.sign_multi(full, Some(&key_id), false, false);
    assert!(matches!(one_more, Err(WSError::TooManySignatures(256))));

    let relabeled = edit_signatures(signed, |signatures| {
        signatures.iter_mut().for_each(|signature| signature.alg_id = 0x7f)
    });
    assert!(!verify(&ed25519.pk, &relabeled));
    assert!(!verify(&slh_dsa.pk, &relabeled));
}
