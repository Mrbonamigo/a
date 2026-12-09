use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub use aipc_crypto::sha256_digest;
use aipc_crypto::{constant_time_eq, hmac_sha256};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const CONFORMANCE_PROTOCOL_VERSION: &str = "aipc.conformance.invocation.v2";
pub const SIGNED_RESULT_VERSION: &str = "aipc.conformance.signed-result.v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConformancePlane {
    Syntax,
    TypeSystem,
    SemanticDecision,
    CrossTargetEquivalence,
    DecisionProtocol,
    Enforcement,
    EvidenceAndLedger,
    Adversarial,
    TemporalAndResilience,
    PerformanceAndScale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CasePurpose {
    NormativeBehavior,
    FailureMode,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConformanceInvocation {
    pub schema_version: String,
    pub case_id: String,
    pub operation: String,
    pub input: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConformanceResponse {
    pub schema_version: String,
    pub case_id: String,
    pub status: String,
    pub output: Value,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionOperator {
    Equals,
    NotEquals,
    Exists,
    Contains,
    LengthEquals,
    GreaterOrEqual,
    LessOrEqual,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseAssertion {
    pub path: String,
    pub operator: AssertionOperator,
    pub expected: Option<Value>,
    pub normative_reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseManifest {
    pub schema_version: String,
    pub case_id: String,
    pub title: String,
    pub plane: ConformancePlane,
    pub purpose: CasePurpose,
    pub proves: String,
    pub normative_requirement_ids: Vec<String>,
    pub specification_links: Vec<String>,
    pub profile_ids: Vec<String>,
    pub invocation: ConformanceInvocation,
    pub assertions: Vec<CaseAssertion>,
    pub accepted_exit_codes: Vec<i32>,
    pub timeout_ms: u64,
    pub maximum_duration_ms: Option<u64>,
    pub rationale_pt_br: String,
    pub rationale_en_us: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDefinition {
    pub schema_version: String,
    pub profile_id: String,
    pub title: String,
    pub claim_permitted: String,
    pub included_planes: Vec<ConformancePlane>,
    pub normative_requirement_ids: Vec<String>,
    pub corpus_version: String,
    pub expiry_seconds: u64,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImplementationDescriptor {
    pub implementation_id: String,
    pub version: String,
    pub executable: PathBuf,
    pub arguments: Vec<String>,
    pub protocol_version: String,
    pub declared_limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentManifest {
    pub schema_version: String,
    pub os: String,
    pub architecture: String,
    pub runner_version: String,
    pub protocol_version: String,
    pub working_directory: String,
    pub captured_at_epoch: i64,
    pub implementation_executable: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseResult {
    pub case_id: String,
    pub plane: ConformancePlane,
    pub purpose: CasePurpose,
    pub proves: String,
    pub normative_requirement_ids: Vec<String>,
    pub specification_links: Vec<String>,
    pub status: String,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub assertion_results: Vec<AssertionResult>,
    pub issues: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertionResult {
    pub path: String,
    pub operator: AssertionOperator,
    pub passed: bool,
    pub normative_reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorpusCoverageMap {
    pub schema_version: String,
    pub plane_cases: BTreeMap<ConformancePlane, Vec<String>>,
    pub normative_requirement_cases: BTreeMap<String, Vec<String>>,
    pub normative_behavior_cases: Vec<String>,
    pub failure_mode_cases: Vec<String>,
    pub uncovered_profile_planes: Vec<ConformancePlane>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileResult {
    pub schema_version: String,
    pub result_id: String,
    pub profile_id: String,
    pub profile_title: String,
    pub corpus_version: String,
    pub implementation_id: String,
    pub implementation_version: String,
    pub implementation_sha256: String,
    pub protocol_version: String,
    pub status: String,
    pub environment: EnvironmentManifest,
    pub coverage: CorpusCoverageMap,
    pub cases: Vec<CaseResult>,
    pub limitations: Vec<String>,
    pub issued_at_epoch: i64,
    pub expires_at_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultSignature {
    pub scheme: String,
    pub key_id: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedProfileResult {
    pub schema_version: String,
    pub payload: ProfileResult,
    pub signature: ResultSignature,
}

pub struct BlackBoxRunner {
    signing_key: Vec<u8>,
    signing_key_id: String,
}

impl BlackBoxRunner {
    pub fn new(
        signing_key: Vec<u8>,
        signing_key_id: impl Into<String>,
    ) -> Result<Self, RunnerError> {
        if signing_key.len() < 32 {
            return Err(RunnerError::Contract(
                "conformance signing key must contain at least 32 bytes".into(),
            ));
        }
        Ok(Self {
            signing_key,
            signing_key_id: signing_key_id.into(),
        })
    }

    pub fn run(
        &self,
        implementation: &ImplementationDescriptor,
        profile: &ProfileDefinition,
        cases: &[CaseManifest],
    ) -> Result<SignedProfileResult, RunnerError> {
        if implementation.protocol_version != CONFORMANCE_PROTOCOL_VERSION {
            return Err(RunnerError::Contract(
                "implementation protocol version mismatch".into(),
            ));
        }
        if !implementation.executable.is_file() {
            return Err(RunnerError::Contract(format!(
                "implementation executable does not exist: {}",
                implementation.executable.display()
            )));
        }
        let mut selected: Vec<&CaseManifest> = cases
            .iter()
            .filter(|case| case.profile_ids.contains(&profile.profile_id))
            .collect();
        selected.sort_by(|left, right| left.case_id.cmp(&right.case_id));
        if selected.is_empty() {
            return Err(RunnerError::Contract(
                "profile has no linked normative cases".into(),
            ));
        }
        for case in &selected {
            validate_case_manifest(case)?;
        }
        let implementation_sha256 = sha256_digest(&fs::read(&implementation.executable)?);
        let issued = now_epoch();
        let environment = EnvironmentManifest {
            schema_version: "aipc.conformance.environment.v2".into(),
            os: std::env::consts::OS.into(),
            architecture: std::env::consts::ARCH.into(),
            runner_version: env!("CARGO_PKG_VERSION").into(),
            protocol_version: CONFORMANCE_PROTOCOL_VERSION.into(),
            working_directory: std::env::current_dir()?
                .to_string_lossy()
                .replace('\\', "/"),
            captured_at_epoch: issued,
            implementation_executable: implementation
                .executable
                .to_string_lossy()
                .replace('\\', "/"),
        };
        let mut results = Vec::new();
        for case in &selected {
            results.push(run_case(implementation, case)?);
        }
        let coverage = coverage_map(profile, &selected);
        let status = if results.iter().all(|result| result.status == "passed")
            && coverage.uncovered_profile_planes.is_empty()
        {
            "passed"
        } else {
            "failed"
        };
        let result = ProfileResult {
            schema_version: "aipc.conformance.profile-result.v2".into(),
            result_id: format!(
                "result:{}:{}:{}",
                profile.profile_id, implementation.implementation_id, issued
            ),
            profile_id: profile.profile_id.clone(),
            profile_title: profile.title.clone(),
            corpus_version: profile.corpus_version.clone(),
            implementation_id: implementation.implementation_id.clone(),
            implementation_version: implementation.version.clone(),
            implementation_sha256,
            protocol_version: implementation.protocol_version.clone(),
            status: status.into(),
            environment,
            coverage,
            cases: results,
            limitations: implementation
                .declared_limitations
                .iter()
                .chain(profile.limitations.iter())
                .cloned()
                .collect(),
            issued_at_epoch: issued,
            expires_at_epoch: issued + profile.expiry_seconds as i64,
        };
        self.sign(result)
    }

    pub fn verify(&self, signed: &SignedProfileResult) -> Result<(), RunnerError> {
        if signed.schema_version != SIGNED_RESULT_VERSION
            || signed.signature.scheme != "hmac-sha256-v1"
            || signed.signature.key_id != self.signing_key_id
        {
            return Err(RunnerError::Signature);
        }
        let payload = serde_json::to_vec(&signed.payload)?;
        let expected = hmac_sha256(&self.signing_key, &payload);
        if !constant_time_eq(&expected, &signed.signature.value) {
            return Err(RunnerError::Signature);
        }
        Ok(())
    }

    fn sign(&self, payload: ProfileResult) -> Result<SignedProfileResult, RunnerError> {
        let bytes = serde_json::to_vec(&payload)?;
        Ok(SignedProfileResult {
            schema_version: SIGNED_RESULT_VERSION.into(),
            signature: ResultSignature {
                scheme: "hmac-sha256-v1".into(),
                key_id: self.signing_key_id.clone(),
                value: hmac_sha256(&self.signing_key, &bytes),
            },
            payload,
        })
    }
}

fn validate_case_manifest(case: &CaseManifest) -> Result<(), RunnerError> {
    if case.schema_version != "aipc.conformance.case-manifest.v2"
        || case.case_id.is_empty()
        || case.proves.trim().is_empty()
        || case.normative_requirement_ids.is_empty()
        || case.specification_links.is_empty()
        || case.profile_ids.is_empty()
        || case.invocation.schema_version != CONFORMANCE_PROTOCOL_VERSION
        || case.invocation.case_id != case.case_id
        || case.assertions.is_empty()
        || case.accepted_exit_codes.is_empty()
        || case.timeout_ms == 0
        || case.rationale_pt_br.trim().is_empty()
        || case.rationale_en_us.trim().is_empty()
    {
        return Err(RunnerError::Contract(format!(
            "case {} does not prove a declared normative behavior or failure mode",
            case.case_id
        )));
    }
    Ok(())
}

fn run_case(
    implementation: &ImplementationDescriptor,
    case: &CaseManifest,
) -> Result<CaseResult, RunnerError> {
    let started = Instant::now();
    let mut child = Command::new(&implementation.executable)
        .args(&implementation.arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| RunnerError::Process("implementation stdin unavailable".into()))?
        .write_all(&serde_json::to_vec(&case.invocation)?)?;
    let deadline = Instant::now() + Duration::from_millis(case.timeout_ms);
    let timed_out = loop {
        if child.try_wait()?.is_some() {
            break false;
        }
        if Instant::now() >= deadline {
            child.kill()?;
            break true;
        }
        thread::sleep(Duration::from_millis(10));
    };
    let output = child.wait_with_output()?;
    let duration_ms = started.elapsed().as_millis() as u64;
    let exit_code = output.status.code();
    let mut issues = Vec::new();
    let mut assertion_results = Vec::new();
    let mut limitations = Vec::new();
    if timed_out {
        issues.push("AIPC-CONFORMANCE-TIMEOUT".into());
    }
    if !exit_code.is_some_and(|code| case.accepted_exit_codes.contains(&code)) {
        issues.push(format!("unexpected exit code {exit_code:?}"));
    }
    let response: Option<ConformanceResponse> = match serde_json::from_slice(&output.stdout) {
        Ok(value) => Some(value),
        Err(error) => {
            issues.push(format!("invalid conformance response: {error}"));
            None
        }
    };
    if let Some(response) = &response {
        limitations = response.limitations.clone();
        if response.schema_version != "aipc.conformance.response.v2"
            || response.case_id != case.case_id
        {
            issues.push("response protocol or case identity mismatch".into());
        }
        let value = serde_json::to_value(response)?;
        for assertion in &case.assertions {
            let passed = evaluate_assertion(&value, assertion);
            if !passed {
                issues.push(format!(
                    "assertion failed at {}: {}",
                    assertion.path, assertion.normative_reason
                ));
            }
            assertion_results.push(AssertionResult {
                path: assertion.path.clone(),
                operator: assertion.operator,
                passed,
                normative_reason: assertion.normative_reason.clone(),
            });
        }
    }
    if case
        .maximum_duration_ms
        .is_some_and(|maximum| duration_ms > maximum)
    {
        issues.push(format!(
            "duration {duration_ms} ms exceeded normative maximum {} ms",
            case.maximum_duration_ms.unwrap_or_default()
        ));
    }
    if !output.stderr.is_empty() && issues.is_empty() {
        limitations
            .push("implementation emitted stderr; content withheld from signed result".into());
    }
    Ok(CaseResult {
        case_id: case.case_id.clone(),
        plane: case.plane,
        purpose: case.purpose,
        proves: case.proves.clone(),
        normative_requirement_ids: case.normative_requirement_ids.clone(),
        specification_links: case.specification_links.clone(),
        status: if issues.is_empty() {
            "passed"
        } else {
            "failed"
        }
        .into(),
        duration_ms,
        exit_code,
        assertion_results,
        issues,
        limitations,
    })
}

fn evaluate_assertion(root: &Value, assertion: &CaseAssertion) -> bool {
    let value = resolve_path(root, &assertion.path);
    match assertion.operator {
        AssertionOperator::Exists => value.is_some(),
        AssertionOperator::Equals => value
            .zip(assertion.expected.as_ref())
            .is_some_and(|(a, b)| a == b),
        AssertionOperator::NotEquals => value
            .zip(assertion.expected.as_ref())
            .is_some_and(|(a, b)| a != b),
        AssertionOperator::Contains => {
            value
                .zip(assertion.expected.as_ref())
                .is_some_and(|(actual, expected)| match actual {
                    Value::Array(items) => items.contains(expected),
                    Value::String(text) => expected
                        .as_str()
                        .is_some_and(|needle| text.contains(needle)),
                    _ => false,
                })
        }
        AssertionOperator::LengthEquals => value
            .zip(assertion.expected.as_ref().and_then(Value::as_u64))
            .is_some_and(|(actual, expected)| match actual {
                Value::Array(items) => items.len() as u64 == expected,
                Value::Object(items) => items.len() as u64 == expected,
                Value::String(text) => text.chars().count() as u64 == expected,
                _ => false,
            }),
        AssertionOperator::GreaterOrEqual => {
            numeric_compare(value, assertion.expected.as_ref(), |a, b| a >= b)
        }
        AssertionOperator::LessOrEqual => {
            numeric_compare(value, assertion.expected.as_ref(), |a, b| a <= b)
        }
    }
}

fn resolve_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    if path == "$" || path.is_empty() {
        return Some(root);
    }
    let mut current = root;
    for part in path.trim_start_matches("$.").split('.') {
        current = match current {
            Value::Object(map) => map.get(part)?,
            Value::Array(items) => items.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

fn numeric_compare(
    actual: Option<&Value>,
    expected: Option<&Value>,
    compare: impl FnOnce(f64, f64) -> bool,
) -> bool {
    actual
        .and_then(Value::as_f64)
        .zip(expected.and_then(Value::as_f64))
        .is_some_and(|(actual, expected)| compare(actual, expected))
}

fn coverage_map(profile: &ProfileDefinition, cases: &[&CaseManifest]) -> CorpusCoverageMap {
    let mut plane_cases: BTreeMap<ConformancePlane, Vec<String>> = BTreeMap::new();
    let mut normative_requirement_cases: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut normative_behavior_cases = Vec::new();
    let mut failure_mode_cases = Vec::new();
    for case in cases {
        plane_cases
            .entry(case.plane)
            .or_default()
            .push(case.case_id.clone());
        for requirement in &case.normative_requirement_ids {
            normative_requirement_cases
                .entry(requirement.clone())
                .or_default()
                .push(case.case_id.clone());
        }
        match case.purpose {
            CasePurpose::NormativeBehavior => normative_behavior_cases.push(case.case_id.clone()),
            CasePurpose::FailureMode => failure_mode_cases.push(case.case_id.clone()),
        }
    }
    let observed: BTreeSet<_> = plane_cases.keys().copied().collect();
    let uncovered_profile_planes = profile
        .included_planes
        .iter()
        .copied()
        .filter(|plane| !observed.contains(plane))
        .collect();
    CorpusCoverageMap {
        schema_version: "aipc.conformance.coverage-map.v2".into(),
        plane_cases,
        normative_requirement_cases,
        normative_behavior_cases,
        failure_mode_cases,
        uncovered_profile_planes,
    }
}

pub fn load_cases(root: &Path) -> Result<Vec<CaseManifest>, RunnerError> {
    let mut paths = Vec::new();
    collect_case_paths(root, &mut paths)?;
    paths.sort();
    let mut cases = Vec::new();
    let mut ids = BTreeSet::new();
    for path in paths {
        let case: CaseManifest = serde_json::from_slice(&fs::read(&path)?)?;
        validate_case_manifest(&case)?;
        if !ids.insert(case.case_id.clone()) {
            return Err(RunnerError::Contract(format!(
                "duplicate case id {}",
                case.case_id
            )));
        }
        cases.push(case);
    }
    Ok(cases)
}

fn collect_case_paths(root: &Path, output: &mut Vec<PathBuf>) -> Result<(), RunnerError> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_case_paths(&path, output)?;
        } else if path.file_name().and_then(|name| name.to_str()) == Some("case.json") {
            output.push(path);
        }
    }
    Ok(())
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default()
}

#[derive(Debug)]
pub enum RunnerError {
    Io(String),
    Json(String),
    Contract(String),
    Process(String),
    Signature,
}
impl std::fmt::Display for RunnerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl std::error::Error for RunnerError {}
impl From<std::io::Error> for RunnerError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}
impl From<serde_json::Error> for RunnerError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sha256_and_hmac_match_known_vectors() {
        assert_eq!(
            sha256_digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hmac_sha256(&[0x0b; 20], b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn assertions_are_typed_and_path_scoped() {
        let value = json!({"output":{"ok":true,"items":["a","b"],"latency":4}});
        assert!(evaluate_assertion(
            &value,
            &CaseAssertion {
                path: "output.ok".into(),
                operator: AssertionOperator::Equals,
                expected: Some(json!(true)),
                normative_reason: "ok".into()
            }
        ));
        assert!(evaluate_assertion(
            &value,
            &CaseAssertion {
                path: "output.items".into(),
                operator: AssertionOperator::Contains,
                expected: Some(json!("b")),
                normative_reason: "contains".into()
            }
        ));
        assert!(evaluate_assertion(
            &value,
            &CaseAssertion {
                path: "output.latency".into(),
                operator: AssertionOperator::LessOrEqual,
                expected: Some(json!(5)),
                normative_reason: "latency".into()
            }
        ));
    }

    #[test]
    fn empty_case_purpose_is_rejected() {
        let case = CaseManifest {
            schema_version: "aipc.conformance.case-manifest.v2".into(),
            case_id: "empty".into(),
            title: "empty".into(),
            plane: ConformancePlane::Syntax,
            purpose: CasePurpose::NormativeBehavior,
            proves: "".into(),
            normative_requirement_ids: vec![],
            specification_links: vec![],
            profile_ids: vec![],
            invocation: ConformanceInvocation {
                schema_version: CONFORMANCE_PROTOCOL_VERSION.into(),
                case_id: "empty".into(),
                operation: "none".into(),
                input: json!({}),
            },
            assertions: vec![],
            accepted_exit_codes: vec![],
            timeout_ms: 0,
            maximum_duration_ms: None,
            rationale_pt_br: "".into(),
            rationale_en_us: "".into(),
        };
        assert!(validate_case_manifest(&case).is_err());
    }
}
