use wasmsign2::{
    signature_info_from_detached, signature_info_from_reader, KeyPair, Module, SignatureAlgorithm, WSError,
};

fn module() -> Module {
    Module::deserialize(&mut &b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0"[..]).unwrap()
}

#[test]
fn reports_every_signature() {
    let new_key = || {
        let kp = KeyPair::generate(SignatureAlgorithm::Ed25519);
        let key_id = kp.pk.attach_default_key_id().key_id().unwrap().clone();
        (kp.sk, key_id)
    };
    let ((sk1, id1), (sk2, id2)) = (new_key(), new_key());

    let signed = sk1.sign(module(), Some(&id1)).unwrap();
    let (signed, _) = sk2.sign_multi(signed, Some(&id2), false, false).unwrap();
    let (signed, _) = KeyPair::generate(SignatureAlgorithm::Ed25519).sk.sign_multi(signed, None, false, false).unwrap();

    let mut bytes = vec![];
    signed.serialize(&mut bytes).unwrap();
    let from_module = signed.signature_info().unwrap();
    let (_, detached) = signed.detach_signature().unwrap();

    for info in [
        from_module,
        signature_info_from_reader(&mut &bytes[..], None).unwrap(),
        signature_info_from_detached(&detached).unwrap(),
    ] {
        assert!(info.is_signed());
        assert_eq!(info.signature_count(), 3);
        assert_eq!(info.key_ids(), [id1.clone(), id2.clone()]);
        assert_eq!((info.specification_version, info.content_type, info.hash_function), (1, 1, 1));
    }
}

#[test]
fn unsigned_modules_have_no_signature_info() {
    assert!(matches!(module().signature_info(), Err(WSError::NoSignatures)));
}
