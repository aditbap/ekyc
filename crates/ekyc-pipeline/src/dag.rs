//! Asynchronous DAG orchestrator with topological validation, parallelism, timeouts,
//! panic isolation, and quality short-circuiting.

use crate::checks::{default_v1_checks, evaluate_decision_from_state, outcome_error};
use crate::context::CheckContext;
use crate::error::PipelineError;
use async_trait::async_trait;
use ekyc_core::{CheckId, CheckOutcome, CheckStatus, ReasonCode};
use ekyc_decision::{Decision, Outcome};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use tracing::{debug, warn};

/// Asynchronous verification check node in the pipeline DAG.
#[async_trait]
pub trait Check: Send + Sync {
    /// Unique identifier of this check node.
    fn id(&self) -> CheckId;

    /// Upstream check identifiers that must finish before this node runs.
    fn depends_on(&self) -> &[CheckId];

    /// Execute the check against the shared session context.
    async fn run(&self, ctx: &CheckContext) -> CheckOutcome;
}

/// Execution configuration for [`DagRunner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagConfig {
    /// Maximum wall-clock duration allowed for any single check node (default: 10 s).
    pub per_node_timeout: Duration,
    /// Maximum wall-clock duration allowed for the entire session DAG (default: 60 s).
    pub session_timeout: Duration,
    /// When `true`, a [`ReasonCode::LowQuality`] failure from `doc_quality` or `selfie_detect`
    /// cancels pending work and immediately returns a rejected retake decision (default: `true`).
    pub short_circuit_on_low_quality: bool,
}

impl Default for DagConfig {
    fn default() -> Self {
        Self {
            per_node_timeout: Duration::from_secs(10),
            session_timeout: Duration::from_secs(60),
            short_circuit_on_low_quality: true,
        }
    }
}

/// Complete output of a [`DagRunner::run`] execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PipelineResult {
    /// Outcomes for all executed (or timed-out/errored) check nodes.
    pub outcomes: HashMap<CheckId, CheckOutcome>,
    /// Final decision evaluated against the session policy (or short-circuit retake decision).
    pub decision: Decision,
    /// `true` if execution terminated early due to a `LowQuality` short-circuit.
    pub short_circuited: bool,
}

/// Validated, parallel async DAG orchestrator.
pub struct DagRunner {
    nodes: HashMap<CheckId, Arc<dyn Check>>,
    dependents: HashMap<CheckId, Vec<CheckId>>,
    in_degrees: HashMap<CheckId, usize>,
    config: DagConfig,
}

impl DagRunner {
    /// Validate a set of check nodes as an acyclic DAG and construct a [`DagRunner`].
    pub fn new(checks: Vec<Arc<dyn Check>>, config: DagConfig) -> Result<Self, PipelineError> {
        if checks.is_empty() {
            return Err(PipelineError::EmptyDag);
        }
        if config.per_node_timeout.is_zero() {
            return Err(PipelineError::InvalidConfig(
                "per_node_timeout must be > 0".to_owned(),
            ));
        }
        if config.session_timeout.is_zero() {
            return Err(PipelineError::InvalidConfig(
                "session_timeout must be > 0".to_owned(),
            ));
        }

        let mut nodes: HashMap<CheckId, Arc<dyn Check>> = HashMap::with_capacity(checks.len());
        let mut dependents: HashMap<CheckId, Vec<CheckId>> = HashMap::with_capacity(checks.len());
        let mut in_degrees: HashMap<CheckId, usize> = HashMap::with_capacity(checks.len());

        for check in checks {
            let id = check.id();
            if nodes.insert(id, check).is_some() {
                return Err(PipelineError::DuplicateCheck(id));
            }
            dependents.insert(id, Vec::new());
            in_degrees.insert(id, 0);
        }

        for (&id, check) in &nodes {
            let mut seen_deps = HashSet::new();
            for &dep in check.depends_on() {
                if !nodes.contains_key(&dep) {
                    return Err(PipelineError::MissingDependency {
                        check: id,
                        dependency: dep,
                    });
                }
                if seen_deps.insert(dep) {
                    if let Some(children) = dependents.get_mut(&dep) {
                        children.push(id);
                    }
                    if let Some(deg) = in_degrees.get_mut(&id) {
                        *deg += 1;
                    }
                }
            }
        }

        // Kahn's topological sort to guarantee acyclicity at construction time.
        let mut kahn_deg = in_degrees.clone();
        let mut queue: VecDeque<CheckId> = kahn_deg
            .iter()
            .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
            .collect();
        let mut visited = 0_usize;

        while let Some(id) = queue.pop_front() {
            visited += 1;
            if let Some(children) = dependents.get(&id) {
                for &child in children {
                    if let Some(deg) = kahn_deg.get_mut(&child) {
                        *deg -= 1;
                        if *deg == 0 {
                            queue.push_back(child);
                        }
                    }
                }
            }
        }

        if visited != nodes.len() {
            let cycle_nodes: Vec<CheckId> = kahn_deg
                .into_iter()
                .filter_map(|(id, deg)| (deg > 0).then_some(id))
                .collect();
            return Err(PipelineError::CycleDetected(cycle_nodes));
        }

        Ok(Self {
            nodes,
            dependents,
            in_degrees,
            config,
        })
    }

    /// Construct a [`DagRunner`] preloaded with the standard 17-node v1 verification DAG.
    pub fn default_v1(config: DagConfig) -> Result<Self, PipelineError> {
        Self::new(default_v1_checks(), config)
    }

    /// Execute the DAG against `ctx`, running all ready nodes in parallel while enforcing
    /// per-node timeouts, overall session timeout, panic safety, and quality short-circuiting.
    pub async fn run(&self, ctx: &Arc<CheckContext>) -> PipelineResult {
        let session_deadline = tokio::time::Instant::now() + self.config.session_timeout;
        let mut remaining_deps = self.in_degrees.clone();
        let mut completed: HashMap<CheckId, CheckOutcome> =
            HashMap::with_capacity(self.nodes.len());
        let mut in_flight: HashSet<CheckId> = HashSet::new();
        let mut task_to_check: HashMap<tokio::task::Id, CheckId> = HashMap::new();
        let mut join_set: JoinSet<(CheckId, CheckOutcome)> = JoinSet::new();

        let ready_roots: Vec<CheckId> = remaining_deps
            .iter()
            .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
            .collect();

        for id in ready_roots {
            self.spawn_node(id, ctx, &mut join_set, &mut in_flight, &mut task_to_check);
        }

        let mut session_timed_out = false;

        while !in_flight.is_empty() {
            let next_res = tokio::time::timeout_at(session_deadline, join_set.join_next()).await;

            let Some(join_res) = (match next_res {
                Ok(opt) => opt,
                Err(_elapsed) => {
                    session_timed_out = true;
                    warn!(
                        session_id = %ctx.session_id,
                        timeout_ms = self.config.session_timeout.as_millis() as u64,
                        "pipeline session timeout reached; aborting pending checks"
                    );
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    break;
                }
            }) else {
                break;
            };

            let (check_id, outcome) = match join_res {
                Ok((id, outcome)) => (id, outcome),
                Err(join_err) => {
                    let task_id = join_err.id();
                    if let Some(&check_id) = task_to_check.get(&task_id) {
                        let reason = if join_err.is_panic() {
                            "node_panic"
                        } else {
                            "task_cancelled"
                        };
                        warn!(
                            session_id = %ctx.session_id,
                            check = %check_id.as_str(),
                            error = reason,
                            "pipeline check task terminated abnormally; failing closed"
                        );
                        (check_id, outcome_error(check_id, reason, Instant::now()))
                    } else {
                        continue;
                    }
                }
            };

            in_flight.remove(&check_id);

            debug!(
                session_id = %ctx.session_id,
                check = %check_id.as_str(),
                status = %outcome.status.as_str(),
                latency_ms = outcome.latency_ms,
                "pipeline check completed"
            );

            {
                let mut artifacts = ctx.artifacts.write().await;
                artifacts.outcomes.insert(check_id, outcome.clone());
            }
            completed.insert(check_id, outcome.clone());

            let should_short_circuit = self.config.short_circuit_on_low_quality
                && matches!(check_id, CheckId::DocQuality | CheckId::SelfieDetect)
                && outcome.status == CheckStatus::Fail
                && outcome.reason_codes.contains(&ReasonCode::LowQuality);

            if should_short_circuit {
                debug!(
                    session_id = %ctx.session_id,
                    trigger = %check_id.as_str(),
                    "short-circuiting pipeline due to LOW_QUALITY retake trigger"
                );
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}

                let decision = Decision {
                    outcome: Outcome::Rejected,
                    risk_score: 100,
                    reason_codes: vec![ReasonCode::LowQuality],
                    policy: ctx.policy.versioned_id(),
                };
                {
                    let mut artifacts = ctx.artifacts.write().await;
                    artifacts.decision = Some(decision.clone());
                }

                return PipelineResult {
                    outcomes: completed,
                    decision,
                    short_circuited: true,
                };
            }

            if let Some(children) = self.dependents.get(&check_id) {
                for &child_id in children {
                    if let Some(deg) = remaining_deps.get_mut(&child_id) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            self.spawn_node(
                                child_id,
                                ctx,
                                &mut join_set,
                                &mut in_flight,
                                &mut task_to_check,
                            );
                        }
                    }
                }
            }
        }

        if session_timed_out {
            let mut artifacts = ctx.artifacts.write().await;
            for &id in self.nodes.keys() {
                completed.entry(id).or_insert_with(|| {
                    let err_outcome = outcome_error(id, "session_timeout", Instant::now());
                    artifacts.outcomes.insert(id, err_outcome.clone());
                    err_outcome
                });
            }
        }

        let decision = {
            let mut artifacts = ctx.artifacts.write().await;
            let (_signals, decision) = evaluate_decision_from_state(
                &ctx.policy,
                &artifacts,
                &completed,
                session_timed_out,
            );
            artifacts.decision = Some(decision.clone());
            decision
        };

        PipelineResult {
            outcomes: completed,
            decision,
            short_circuited: false,
        }
    }

    fn spawn_node(
        &self,
        id: CheckId,
        ctx: &Arc<CheckContext>,
        join_set: &mut JoinSet<(CheckId, CheckOutcome)>,
        in_flight: &mut HashSet<CheckId>,
        task_to_check: &mut HashMap<tokio::task::Id, CheckId>,
    ) {
        let Some(check) = self.nodes.get(&id).cloned() else {
            return;
        };
        let ctx_clone = Arc::clone(ctx);
        let timeout = self.config.per_node_timeout;

        let handle = join_set.spawn(async move {
            let start = Instant::now();
            match tokio::time::timeout(timeout, check.run(&ctx_clone)).await {
                Ok(outcome) => (id, outcome),
                Err(_) => {
                    warn!(
                        session_id = %ctx_clone.session_id,
                        check = %id.as_str(),
                        timeout_ms = timeout.as_millis() as u64,
                        "pipeline check node timed out; failing closed"
                    );
                    (id, outcome_error(id, "node_timeout", start))
                }
            }
        });

        task_to_check.insert(handle.id(), id);
        in_flight.insert(id);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::checks::outcome_pass;
    use ekyc_core::{SessionId, TenantId, Workflow};
    use ekyc_decision::Policy;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const FINANCIAL_YAML: &str = include_str!("../../../policies/default-financial.yaml");

    fn test_ctx() -> Arc<CheckContext> {
        let policy = Arc::new(Policy::from_yaml_str(FINANCIAL_YAML).unwrap());
        Arc::new(CheckContext::new(
            SessionId::new(),
            TenantId::new(),
            Workflow::KtpSelfie,
            policy,
        ))
    }

    struct StubOrderCheck {
        id: CheckId,
        deps: Vec<CheckId>,
        sleep_ms: u64,
        log: Arc<tokio::sync::Mutex<Vec<CheckId>>>,
    }

    #[async_trait]
    impl Check for StubOrderCheck {
        fn id(&self) -> CheckId {
            self.id
        }

        fn depends_on(&self) -> &[CheckId] {
            &self.deps
        }

        async fn run(&self, ctx: &CheckContext) -> CheckOutcome {
            let start = Instant::now();
            // Verify every declared upstream dependency is already recorded in ctx.artifacts.outcomes.
            {
                let artifacts = ctx.artifacts.read().await;
                for dep in &self.deps {
                    assert!(
                        artifacts.outcomes.contains_key(dep),
                        "node {:?} started before upstream {:?} completed",
                        self.id,
                        dep
                    );
                }
            }
            if self.sleep_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.sleep_ms)).await;
            }
            self.log.lock().await.push(self.id);
            outcome_pass(self.id, Some(1.0), json!({}), None, start)
        }
    }

    struct PanickingCheck {
        id: CheckId,
        deps: Vec<CheckId>,
    }

    #[async_trait]
    impl Check for PanickingCheck {
        fn id(&self) -> CheckId {
            self.id
        }

        fn depends_on(&self) -> &[CheckId] {
            &self.deps
        }

        async fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
            panic!("boom from check {:?}", self.id);
        }
    }

    struct LowQualityFailCheck {
        id: CheckId,
        deps: Vec<CheckId>,
    }

    #[async_trait]
    impl Check for LowQualityFailCheck {
        fn id(&self) -> CheckId {
            self.id
        }

        fn depends_on(&self) -> &[CheckId] {
            &self.deps
        }

        async fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
            CheckOutcome {
                check_id: self.id,
                status: CheckStatus::Fail,
                score: Some(0.0),
                reason_codes: vec![ReasonCode::LowQuality],
                details: json!({ "reason": "blurry" }),
                model: None,
                latency_ms: 1,
            }
        }
    }

    struct CountingCheck {
        id: CheckId,
        deps: Vec<CheckId>,
        counter: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Check for CountingCheck {
        fn id(&self) -> CheckId {
            self.id
        }

        fn depends_on(&self) -> &[CheckId] {
            &self.deps
        }

        async fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
            self.counter.fetch_add(1, Ordering::SeqCst);
            outcome_pass(self.id, Some(1.0), json!({}), None, Instant::now())
        }
    }

    #[test]
    fn rejects_empty_duplicate_missing_dep_and_cycles() {
        let cfg = DagConfig::default();
        assert!(matches!(
            DagRunner::new(vec![], cfg),
            Err(PipelineError::EmptyDag)
        ));

        let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let dup = DagRunner::new(
            vec![
                Arc::new(StubOrderCheck {
                    id: CheckId::Integrity,
                    deps: vec![],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
                Arc::new(StubOrderCheck {
                    id: CheckId::Integrity,
                    deps: vec![],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
            ],
            cfg,
        );
        assert!(matches!(
            dup,
            Err(PipelineError::DuplicateCheck(CheckId::Integrity))
        ));

        let missing = DagRunner::new(
            vec![Arc::new(StubOrderCheck {
                id: CheckId::DocQuality,
                deps: vec![CheckId::Integrity],
                sleep_ms: 0,
                log: Arc::clone(&log),
            })],
            cfg,
        );
        assert!(matches!(
            missing,
            Err(PipelineError::MissingDependency {
                check: CheckId::DocQuality,
                dependency: CheckId::Integrity
            })
        ));

        let cycle = DagRunner::new(
            vec![
                Arc::new(StubOrderCheck {
                    id: CheckId::Integrity,
                    deps: vec![CheckId::DocQuality],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
                Arc::new(StubOrderCheck {
                    id: CheckId::DocQuality,
                    deps: vec![CheckId::Integrity],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
            ],
            cfg,
        );
        assert!(matches!(cycle, Err(PipelineError::CycleDetected(_))));
    }

    #[test]
    fn default_v1_dag_is_valid_and_registers_all_17_checks() {
        let runner = DagRunner::default_v1(DagConfig::default()).unwrap();
        assert_eq!(runner.nodes.len(), 17);
    }

    #[tokio::test]
    async fn respects_topological_dependency_order() {
        let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let runner = DagRunner::new(
            vec![
                Arc::new(StubOrderCheck {
                    id: CheckId::NikValidate,
                    deps: vec![CheckId::OcrExtract],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
                Arc::new(StubOrderCheck {
                    id: CheckId::OcrExtract,
                    deps: vec![CheckId::DocQuality],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
                Arc::new(StubOrderCheck {
                    id: CheckId::DocQuality,
                    deps: vec![CheckId::Integrity],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
                Arc::new(StubOrderCheck {
                    id: CheckId::Integrity,
                    deps: vec![],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
            ],
            DagConfig::default(),
        )
        .unwrap();

        let res = runner.run(&test_ctx()).await;
        assert!(!res.short_circuited);
        assert_eq!(res.decision.outcome, Outcome::Approved);

        let order = log.lock().await.clone();
        assert_eq!(
            order,
            vec![
                CheckId::Integrity,
                CheckId::DocQuality,
                CheckId::OcrExtract,
                CheckId::NikValidate,
            ]
        );
    }

    #[tokio::test]
    async fn executes_independent_nodes_in_parallel() {
        let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let runner = DagRunner::new(
            vec![
                Arc::new(StubOrderCheck {
                    id: CheckId::Integrity,
                    deps: vec![],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
                Arc::new(StubOrderCheck {
                    id: CheckId::DocQuality,
                    deps: vec![CheckId::Integrity],
                    sleep_ms: 120,
                    log: Arc::clone(&log),
                }),
                Arc::new(StubOrderCheck {
                    id: CheckId::SelfieDetect,
                    deps: vec![CheckId::Integrity],
                    sleep_ms: 120,
                    log: Arc::clone(&log),
                }),
            ],
            DagConfig::default(),
        )
        .unwrap();

        let start = Instant::now();
        let res = runner.run(&test_ctx()).await;
        let elapsed = start.elapsed();

        assert_eq!(res.outcomes.len(), 3);
        assert!(
            elapsed < Duration::from_millis(210),
            "expected parallel execution < 210ms, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn per_node_timeout_fails_closed_to_manual_review() {
        let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let runner = DagRunner::new(
            vec![
                Arc::new(StubOrderCheck {
                    id: CheckId::Integrity,
                    deps: vec![],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
                Arc::new(StubOrderCheck {
                    id: CheckId::PassiveLiveness,
                    deps: vec![CheckId::Integrity],
                    sleep_ms: 500,
                    log: Arc::clone(&log),
                }),
            ],
            DagConfig {
                per_node_timeout: Duration::from_millis(50),
                session_timeout: Duration::from_secs(5),
                short_circuit_on_low_quality: true,
            },
        )
        .unwrap();

        let res = runner.run(&test_ctx()).await;
        assert!(!res.short_circuited);

        let liveness_outcome = &res.outcomes[&CheckId::PassiveLiveness];
        assert_eq!(liveness_outcome.status, CheckStatus::Error);
        assert_eq!(liveness_outcome.reason_codes, vec![ReasonCode::ModuleError]);

        assert_eq!(res.decision.outcome, Outcome::ManualReview);
        assert!(res.decision.reason_codes.contains(&ReasonCode::ModuleError));
    }

    #[tokio::test]
    async fn panic_in_check_node_is_caught_and_fails_closed() {
        let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let runner = DagRunner::new(
            vec![
                Arc::new(StubOrderCheck {
                    id: CheckId::Integrity,
                    deps: vec![],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
                Arc::new(PanickingCheck {
                    id: CheckId::OcrExtract,
                    deps: vec![CheckId::Integrity],
                }),
                Arc::new(StubOrderCheck {
                    id: CheckId::SelfieDetect,
                    deps: vec![CheckId::Integrity],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
            ],
            DagConfig::default(),
        )
        .unwrap();

        let res = runner.run(&test_ctx()).await;
        assert!(!res.short_circuited);

        let ocr_outcome = &res.outcomes[&CheckId::OcrExtract];
        assert_eq!(ocr_outcome.status, CheckStatus::Error);
        assert_eq!(ocr_outcome.reason_codes, vec![ReasonCode::ModuleError]);
        assert_eq!(
            res.outcomes[&CheckId::SelfieDetect].status,
            CheckStatus::Pass
        );

        assert_eq!(res.decision.outcome, Outcome::ManualReview);
        assert!(res.decision.reason_codes.contains(&ReasonCode::ModuleError));
    }

    #[tokio::test]
    async fn short_circuits_on_doc_quality_low_quality_and_skips_downstream() {
        let downstream_runs = Arc::new(AtomicUsize::new(0));
        let slow_branch_cancelled = Arc::new(AtomicBool::new(true));

        struct SlowWatchCheck(Arc<AtomicBool>);

        #[async_trait]
        impl Check for SlowWatchCheck {
            fn id(&self) -> CheckId {
                CheckId::Injection
            }

            fn depends_on(&self) -> &[CheckId] {
                &[CheckId::Integrity]
            }

            async fn run(&self, _ctx: &CheckContext) -> CheckOutcome {
                tokio::time::sleep(Duration::from_millis(400)).await;
                self.0.store(false, Ordering::SeqCst);
                outcome_pass(
                    CheckId::Injection,
                    Some(1.0),
                    json!({}),
                    None,
                    Instant::now(),
                )
            }
        }

        let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let runner = DagRunner::new(
            vec![
                Arc::new(StubOrderCheck {
                    id: CheckId::Integrity,
                    deps: vec![],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
                Arc::new(LowQualityFailCheck {
                    id: CheckId::DocQuality,
                    deps: vec![CheckId::Integrity],
                }),
                Arc::new(SlowWatchCheck(Arc::clone(&slow_branch_cancelled))),
                Arc::new(CountingCheck {
                    id: CheckId::OcrExtract,
                    deps: vec![CheckId::DocQuality],
                    counter: Arc::clone(&downstream_runs),
                }),
                Arc::new(CountingCheck {
                    id: CheckId::FaceMatch,
                    deps: vec![CheckId::OcrExtract],
                    counter: Arc::clone(&downstream_runs),
                }),
            ],
            DagConfig::default(),
        )
        .unwrap();

        let start = Instant::now();
        let res = runner.run(&test_ctx()).await;
        let elapsed = start.elapsed();

        assert!(res.short_circuited);
        assert_eq!(downstream_runs.load(Ordering::SeqCst), 0);
        assert!(!res.outcomes.contains_key(&CheckId::OcrExtract));
        assert!(!res.outcomes.contains_key(&CheckId::FaceMatch));
        assert!(elapsed < Duration::from_millis(200));
        assert_eq!(res.decision.outcome, Outcome::Rejected);
        assert_eq!(res.decision.risk_score, 100);
        assert_eq!(res.decision.reason_codes, vec![ReasonCode::LowQuality]);

        // Give a brief moment to verify the aborted SlowWatchCheck did not complete.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(slow_branch_cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn session_timeout_aborts_and_fails_closed() {
        let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let runner = DagRunner::new(
            vec![
                Arc::new(StubOrderCheck {
                    id: CheckId::Integrity,
                    deps: vec![],
                    sleep_ms: 0,
                    log: Arc::clone(&log),
                }),
                Arc::new(StubOrderCheck {
                    id: CheckId::PassiveLiveness,
                    deps: vec![CheckId::Integrity],
                    sleep_ms: 400,
                    log: Arc::clone(&log),
                }),
            ],
            DagConfig {
                per_node_timeout: Duration::from_secs(5),
                session_timeout: Duration::from_millis(60),
                short_circuit_on_low_quality: true,
            },
        )
        .unwrap();

        let res = runner.run(&test_ctx()).await;
        assert!(!res.short_circuited);
        assert_eq!(
            res.outcomes[&CheckId::PassiveLiveness].status,
            CheckStatus::Error
        );
        assert_eq!(res.decision.outcome, Outcome::ManualReview);
        assert!(res.decision.reason_codes.contains(&ReasonCode::ModuleError));
    }
}
