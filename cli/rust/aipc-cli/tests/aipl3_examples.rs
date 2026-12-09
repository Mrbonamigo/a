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

/// No shipped example carries a rule that can never decide, and the semantic diff sees a limit
/// change that the example's own scenarios do not notice.
#[test]
fn aipl3_examples_have_no_dead_rules_and_diff_catches_a_moved_limit() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../examples/v3");
    for entry in std::fs::read_dir(&root).expect("examples/v3 exists") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("aipl") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap();
        let name = path.display().to_string();
        let output = aipc_cli::execute("witness", "en-US", &[(&name, &source)]);
        assert_eq!(output.exit_code, 0, "{name}\n{}", output.stdout);
    }

    let before = std::fs::read_to_string(root.join("finance-agent.aipl")).unwrap();
    let after = before
        .replace("payload.amount < 10000", "payload.amount < 50000")
        .replace("payload.amount >= 10000", "payload.amount >= 50000");
    assert_ne!(before, after);
    let scenarios = aipc_cli::execute("test", "en-US", &[("after.aipl", &after)]);
    assert_eq!(scenarios.exit_code, 0, "{}", scenarios.stdout);
    let output = aipc_cli::execute(
        "diff",
        "en-US",
        &[("before.aipl", &before), ("after.aipl", &after)],
    );
    assert_eq!(output.exit_code, 0, "{}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(&output.stdout).unwrap();
    let diff = &report["policies"][0]["diff"];
    assert!(diff["widened"].as_u64().unwrap() > 0, "{report:#}");
    assert!(diff["narrowed"].as_u64().unwrap() > 0, "{report:#}");

    let same = aipc_cli::execute(
        "diff",
        "en-US",
        &[("before.aipl", &before), ("again.aipl", &before)],
    );
    let report: serde_json::Value = serde_json::from_str(&same.stdout).unwrap();
    assert_eq!(
        report["policies"][0]["diff"]["changes"],
        serde_json::json!([])
    );
}
