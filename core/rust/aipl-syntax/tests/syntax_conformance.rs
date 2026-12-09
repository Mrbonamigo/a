use aipl_syntax::{TokenKind, parse};

const FIXTURES: &[(&str, &str)] = &[
    (
        "governance-core",
        include_str!("../../../../examples/v2/e04/governance-core.aipl"),
    ),
    (
        "migrated-finance",
        include_str!("../../../../examples/v2/e04/migrated-finance-policy.aipl"),
    ),
    (
        "migrated-support",
        include_str!("../../../../examples/v2/e04/migrated-support-policy.aipl"),
    ),
];

#[test]
fn syntax_conformance_shard_is_lossless() {
    let mut preserved_docs = false;
    for (id, source) in FIXTURES {
        let tree = parse(source, "en-US");
        assert!(tree.is_well_formed(), "{id}: {:?}", tree.diagnostics);
        assert_eq!(tree.print_lossless().as_bytes(), source.as_bytes(), "{id}");
        assert!(
            tree.nodes.len() > 1,
            "{id} must contain structured delimiter groups"
        );
        preserved_docs |= tree
            .tokens
            .iter()
            .any(|token| token.kind == TokenKind::DocComment);
    }
    assert!(
        preserved_docs,
        "the shard must exercise preserved documentation comments"
    );
}

#[test]
fn error_codes_and_ranges_are_locale_invariant() {
    let source = "module broken;\npolicy x { values = [1, 2)\n";
    let pt = parse(source, "pt-BR");
    let en = parse(source, "en-US");
    assert_eq!(pt.print_lossless(), source);
    assert_eq!(
        pt.diagnostics
            .iter()
            .map(|item| (&item.code, item.range))
            .collect::<Vec<_>>(),
        en.diagnostics
            .iter()
            .map(|item| (&item.code, item.range))
            .collect::<Vec<_>>()
    );
    assert!(!pt.diagnostics.is_empty());
    assert_ne!(pt.diagnostics[0].message, en.diagnostics[0].message);
}
