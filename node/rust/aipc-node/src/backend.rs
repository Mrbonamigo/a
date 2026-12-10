//! What the HTTP layer needs from storage, and its PostgreSQL implementation.

use super::*;

pub(crate) trait NodeBackend: Send + Sync {
    fn constitution(&self) -> &ConstitutionAuthorityPolicy;
    fn verifier_trust(&self) -> &VerifierTrustStore;
    fn ledger_anchor(&self) -> Option<(&LedgerCheckpoint, &VerifierTrustStore)>;
    fn health(&self) -> Result<HealthReport, NodeError>;
    fn validate_session(&self, token: &str) -> Result<Option<AuthenticatedSession>, NodeError>;
    fn persist_compilation(
        &self,
        request: &CompileRequest,
        result: &CompileResult,
    ) -> Result<PersistedPolicy, NodeError>;
    fn fetch_policy_compile_result(&self, fingerprint: &str) -> Result<Option<String>, NodeError>;
    fn register_decision_policy(
        &self,
        policy: &DecisionPolicy,
        source_fingerprint: Option<&str>,
        registered_by: &str,
    ) -> Result<(), NodeError>;
    fn fetch_decision_policy(&self, policy_id: &str) -> Result<Option<DecisionPolicy>, NodeError>;
    fn enqueue_job(&self, id: &str, kind: &str, payload_json: &str) -> Result<(), NodeError>;
    fn run_next_job(&self) -> Result<Option<String>, NodeError>;
    fn register_charter(
        &self,
        charter: &CharterEnvelope,
        now_epoch: i64,
    ) -> Result<VerificationResult, NodeError>;
    fn fetch_charter(&self, id: &str) -> Result<Option<CharterEnvelope>, NodeError>;
    fn fetch_charter_ancestors(
        &self,
        charter: &CharterEnvelope,
    ) -> Result<Vec<CharterEnvelope>, NodeError>;
    fn revoke_charter(
        &self,
        revocation: &RevocationRecord,
        now_epoch: i64,
    ) -> Result<CharterEnvelope, NodeError>;
    fn authority_graph(&self) -> Result<AuthorityGraph, NodeError>;
    fn decision_by_idempotency_key(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<(DecisionEnvelope, Option<String>)>, NodeError>;
    /// Stores the decision and debits `checks` atomically. `Some((limit, window))`
    /// means a budget would be exceeded and nothing was stored or debited.
    fn persist_decision(
        &self,
        decision: &DecisionEnvelope,
        proof: &DecisionSelfCheck,
        request_fingerprint: &str,
        checks: &[BudgetCheck],
    ) -> Result<Option<(u64, u64)>, NodeError>;
    fn fetch_decision(&self, decision_id: &str) -> Result<Option<DecisionEnvelope>, NodeError>;
    fn fetch_decision_self_check(
        &self,
        decision_id: &str,
    ) -> Result<Option<DecisionSelfCheck>, NodeError>;
    fn persist_enforcement(&self, result: &EnforcementResult) -> Result<(), NodeError>;
    fn fetch_enforcement(&self, decision_id: &str) -> Result<Option<EnforcementResult>, NodeError>;
    fn evidence_ledger(&self) -> Result<EvidenceLedger, NodeError>;
    fn append_evidence(&self, envelope: EvidenceEnvelope) -> Result<LedgerEntry, NodeError>;
    fn fetch_evidence(&self, evidence_id: &str) -> Result<Option<LedgerEntry>, NodeError>;
    fn persist_attestation(&self, attestation: &AttestationEnvelope) -> Result<(), NodeError>;
    fn attestations(&self) -> Result<Vec<AttestationEnvelope>, NodeError>;
    fn persist_claim(&self, claim: &ClaimRecord) -> Result<(), NodeError>;
    fn fetch_claim(&self, claim_id: &str) -> Result<Option<ClaimRecord>, NodeError>;
    fn persist_proof_bundle(
        &self,
        bundle: &ProofBundle,
        verification: &aipc_evidence::ProofBundleVerification,
    ) -> Result<(), NodeError>;
    fn persist_telemetry(&self, event: &TelemetryEvent) -> Result<(), NodeError>;
    fn persist_measure_report(&self, report: &MeasureReport) -> Result<(), NodeError>;
    fn fetch_measure_report(&self, report_id: &str) -> Result<Option<MeasureReport>, NodeError>;
    fn persist_assurance_measure_binding(
        &self,
        binding: &AssuranceMeasureBinding,
    ) -> Result<(), NodeError>;
}

impl NodeBackend for PostgresStore {
    fn constitution(&self) -> &ConstitutionAuthorityPolicy {
        &self.config().constitution
    }
    fn verifier_trust(&self) -> &VerifierTrustStore {
        &self.config().verifier_trust
    }
    fn ledger_anchor(&self) -> Option<(&LedgerCheckpoint, &VerifierTrustStore)> {
        self.config()
            .ledger_anchor
            .as_ref()
            .map(|(checkpoint, trust)| (checkpoint, trust))
    }
    fn health(&self) -> Result<HealthReport, NodeError> {
        self.health()
    }
    fn validate_session(&self, token: &str) -> Result<Option<AuthenticatedSession>, NodeError> {
        self.validate_session(token)
    }
    fn persist_compilation(
        &self,
        request: &CompileRequest,
        result: &CompileResult,
    ) -> Result<PersistedPolicy, NodeError> {
        self.persist_compilation(request, result)
    }
    fn fetch_policy_compile_result(&self, fingerprint: &str) -> Result<Option<String>, NodeError> {
        self.fetch_policy_compile_result(fingerprint)
    }
    fn register_decision_policy(
        &self,
        policy: &DecisionPolicy,
        source_fingerprint: Option<&str>,
        registered_by: &str,
    ) -> Result<(), NodeError> {
        self.register_decision_policy(policy, source_fingerprint, registered_by)
    }
    fn fetch_decision_policy(&self, policy_id: &str) -> Result<Option<DecisionPolicy>, NodeError> {
        self.fetch_decision_policy(policy_id)
    }
    fn enqueue_job(&self, id: &str, kind: &str, payload_json: &str) -> Result<(), NodeError> {
        self.enqueue_job(id, kind, payload_json)
    }
    fn run_next_job(&self) -> Result<Option<String>, NodeError> {
        self.run_next_job()
    }
    fn register_charter(
        &self,
        charter: &CharterEnvelope,
        now_epoch: i64,
    ) -> Result<VerificationResult, NodeError> {
        self.register_charter(charter, now_epoch)
    }
    fn fetch_charter(&self, id: &str) -> Result<Option<CharterEnvelope>, NodeError> {
        self.fetch_charter(id)
    }
    fn fetch_charter_ancestors(
        &self,
        charter: &CharterEnvelope,
    ) -> Result<Vec<CharterEnvelope>, NodeError> {
        self.fetch_charter_ancestors(charter)
    }
    fn revoke_charter(
        &self,
        revocation: &RevocationRecord,
        now_epoch: i64,
    ) -> Result<CharterEnvelope, NodeError> {
        self.revoke_charter(revocation, now_epoch)
    }
    fn authority_graph(&self) -> Result<AuthorityGraph, NodeError> {
        self.authority_graph()
    }
    fn decision_by_idempotency_key(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<(DecisionEnvelope, Option<String>)>, NodeError> {
        self.decision_by_idempotency_key(idempotency_key)
    }
    fn persist_decision(
        &self,
        decision: &DecisionEnvelope,
        proof: &DecisionSelfCheck,
        request_fingerprint: &str,
        checks: &[BudgetCheck],
    ) -> Result<Option<(u64, u64)>, NodeError> {
        self.persist_decision_with_budgets(decision, proof, request_fingerprint, checks)
    }
    fn fetch_decision(&self, decision_id: &str) -> Result<Option<DecisionEnvelope>, NodeError> {
        self.fetch_decision(decision_id)
    }
    fn fetch_decision_self_check(
        &self,
        decision_id: &str,
    ) -> Result<Option<DecisionSelfCheck>, NodeError> {
        self.fetch_decision_self_check(decision_id)
    }
    fn persist_enforcement(&self, result: &EnforcementResult) -> Result<(), NodeError> {
        self.persist_enforcement(result)
    }
    fn fetch_enforcement(&self, decision_id: &str) -> Result<Option<EnforcementResult>, NodeError> {
        self.fetch_enforcement(decision_id)
    }
    fn evidence_ledger(&self) -> Result<EvidenceLedger, NodeError> {
        self.evidence_ledger()
    }
    fn append_evidence(&self, envelope: EvidenceEnvelope) -> Result<LedgerEntry, NodeError> {
        self.append_evidence(envelope)
    }
    fn fetch_evidence(&self, evidence_id: &str) -> Result<Option<LedgerEntry>, NodeError> {
        self.fetch_evidence(evidence_id)
    }
    fn persist_attestation(&self, attestation: &AttestationEnvelope) -> Result<(), NodeError> {
        self.persist_attestation(attestation)
    }
    fn attestations(&self) -> Result<Vec<AttestationEnvelope>, NodeError> {
        self.attestations()
    }
    fn persist_claim(&self, claim: &ClaimRecord) -> Result<(), NodeError> {
        self.persist_claim(claim)
    }
    fn fetch_claim(&self, claim_id: &str) -> Result<Option<ClaimRecord>, NodeError> {
        self.fetch_claim(claim_id)
    }
    fn persist_proof_bundle(
        &self,
        bundle: &ProofBundle,
        verification: &aipc_evidence::ProofBundleVerification,
    ) -> Result<(), NodeError> {
        self.persist_proof_bundle(bundle, verification)
    }
    fn persist_telemetry(&self, event: &TelemetryEvent) -> Result<(), NodeError> {
        self.persist_telemetry(event)
    }
    fn persist_measure_report(&self, report: &MeasureReport) -> Result<(), NodeError> {
        self.persist_measure_report(report)
    }
    fn fetch_measure_report(&self, report_id: &str) -> Result<Option<MeasureReport>, NodeError> {
        self.fetch_measure_report(report_id)
    }
    fn persist_assurance_measure_binding(
        &self,
        binding: &AssuranceMeasureBinding,
    ) -> Result<(), NodeError> {
        self.persist_assurance_measure_binding(binding)
    }
}
