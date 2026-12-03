use std::collections::HashSet;
use wasmsign2::{CustomSection, KeyPair, Module, PublicKeySet, Section, SectionId, SignatureAlgorithm};

fn standard() -> Section {
    Section::new(SectionId::Type, vec![0]).unwrap()
}

fn custom(name: &str) -> Section {
    Section::Custom(CustomSection::new(name.to_string(), vec![0; 16]))
}

fn delimiter() -> Section {
    custom("signature_delimiter")
}

#[test]
fn only_accepts_what_was_signed() {
    let alg = SignatureAlgorithm::Ed25519;
    let kp = KeyPair::generate(alg);
    let pks = PublicKeySet::new(HashSet::from([kp.pk.clone(), KeyPair::generate(alg).pk]));
    let everything: fn(&Section) -> bool = |_| true;
    let predicates = [
        everything,
        |section| matches!(section, Section::Standard(_)),
        |section| matches!(section, Section::Custom(_)),
    ];

    let sign = |sections| {
        let header = *b"\0asm\x01\0\0\0";
        let module = Module { header, sections };
        kp.sk.sign_multi(module, None, false, false).unwrap().0
    };
    let tamper = |mut module: Module, change: fn(&mut Vec<Section>)| {
        change(&mut module.sections);
        module
    };
    let signed = || sign(vec![standard(), delimiter(), custom("note"), delimiter()]);
    let starts_with_delimiter = sign(vec![delimiter(), custom("note"), delimiter()]);

    for (name, module, is_complete, matches_predicates) in [
        ("signed", signed(), true, [true, true, true]),
        ("not split", sign(vec![standard(), custom("note")]), true, [true, false, false]),
        ("replaced", tamper(signed(), |s| drop(s.splice(1.., [standard()]))), false, [false; 3]),
        ("modified", tamper(signed(), |s| s[3] = custom("new")), false, [false, true, false]),
        ("truncated", tamper(signed(), |s| s.truncate(3)), false, [true, true, false]),
        ("emptied", tamper(starts_with_delimiter, |s| s.truncate(2)), false, [false; 3]),
    ] {
        let mut bytes = vec![];
        module.serialize(&mut bytes).unwrap();
        let reader = || &bytes[..];

        assert_eq!(kp.pk.verify(&mut reader(), None).is_ok(), is_complete, "{name}");
        assert_eq!(pks.verify(&mut reader(), None).is_ok(), is_complete, "{name}");

        let multi = predicates.map(|p| kp.pk.verify_multi(&mut reader(), None, p).is_ok());
        assert_eq!(multi, matches_predicates, "{name}");

        let matrix = pks.verify_matrix(&mut reader(), None, &predicates).unwrap();
        let signers = matches_predicates.map(|valid| valid.then_some(&kp.pk).into_iter().collect());
        assert_eq!(matrix, signers, "{name}");
    }
}
