//! Every AIPL 3 example must compile and all of its scenarios must pass on the real evaluator.

#[test]
fn aipl3_examples_pass_their_scenarios() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../examples/v3");
    let mut checked = 0;
    for entry in std::fs::read_dir(&root).expect("examples/v3 exists") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("aipl") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap();
        let name = path.display().to_string();
        let output = aipc_cli::execute("test", "en-US", &[(&name, &source)]);
        assert_eq!(
            output.exit_code, 0,
            "{name}\n{}{}",
            output.stdout, output.stderr
        );
        checked += 1;
    }
    assert!(checked > 0);
}
