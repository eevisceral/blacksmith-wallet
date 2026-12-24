//! Multi-RPC Chain-Evidence Verification Layer (W08 / W05).
//!
//! Classifies Ethereum L1 vault state deterministically into:
//! - `Verified`: quorum (or explicit exclusive private RPC) agrees on chainId, genesis,
//!   pinned runtime code hashes, finalized header, and fresh (`<= 120s`) block-pinned vault state.
//! - `Degraded`: missing/stale data or insufficient healthy endpoints without finality contradiction.
//!   Signing and live submission are blocked; read-only inspection and unsigned exports remain available.
//! - `Disputed`: conflicting finalized block hashes at the same height, code-hash mismatch,
//!   or rollback beyond accepted depth. Suspends all signing, delivery, and enrollment while
//!   retaining the last-verified snapshot.
//! - `Reconciling`: candidate continuation after a `Disputed` state; remains gated until
//!   independent checkpoint verification and per-account reconciliation complete.

use std::collections::BTreeMap;

use pq_core::constants::{ETHEREUM_L1_CHAIN_ID, ETHEREUM_L1_GENESIS_HASH, SIGNING_FRESHNESS_MAX_SEC};
use serde::{Deserialize, Serialize};

pub mod beacon;
pub use beacon::{fetch_finalized_checkpoint, parse_beacon_finalized_response, EvidenceError};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum NetworkState {
    Verified,
    Degraded,
    Disputed,
    Reconciling,
}

impl NetworkState {
    pub fn allows_signing(self) -> bool {
        matches!(self, Self::Verified)
    }

    pub fn allows_submission(self) -> bool {
        matches!(self, Self::Verified)
    }
}

/// Optional trusted consensus / light-client checkpoint (e.g. Helios) for blockHash/stateRoot pinning.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConsensusCheckpoint {
    pub block_number: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChainProfile {
    pub chain_id: u64,
    pub genesis_hash: String,
    pub expected_vault_code_hash: String,
    pub expected_factory_code_hash: Option<String>,
    pub expected_verifier_code_hash: Option<String>,
    pub signing_freshness_max_sec: u64,
    pub max_reorg_depth: u64,
    pub min_quorum: usize,
    pub exclusive_private_rpc: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consensus_checkpoint: Option<ConsensusCheckpoint>,
}

impl ChainProfile {
    pub fn ethereum_l1(expected_vault_code_hash: impl Into<String>) -> Self {
        Self {
            chain_id: ETHEREUM_L1_CHAIN_ID,
            genesis_hash: ETHEREUM_L1_GENESIS_HASH.to_string(),
            expected_vault_code_hash: expected_vault_code_hash.into().to_lowercase(),
            expected_factory_code_hash: None,
            expected_verifier_code_hash: None,
            signing_freshness_max_sec: SIGNING_FRESHNESS_MAX_SEC,
            max_reorg_depth: 6,
            min_quorum: 2,
            exclusive_private_rpc: false,
            consensus_checkpoint: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BlockHeaderRef {
    pub number: u64,
    pub hash: String,
    pub timestamp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PendingRecoveryView {
    pub active: bool,
    pub pending_id: String,
    pub eligible_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultStateView {
    pub vault: String,
    pub code_hash: String,
    pub balance_wei: String,
    pub epoch: u64,
    pub ordinary_seq: u64,
    pub control_seq: u64,
    pub recovery_seq: u64,
    pub pending_recovery: Option<PendingRecoveryView>,
}

/// Block-pinned observation gathered from a single RPC endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RpcObservation {
    pub endpoint_id: String,
    pub chain_id: u64,
    pub genesis_hash: String,
    pub finalized: BlockHeaderRef,
    pub latest: BlockHeaderRef,
    pub vault_state: VaultStateView,
    pub factory_code_hash: Option<String>,
    pub verifier_code_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_block: Option<BlockHeaderRef>,
}

/// Trait for fetching block-pinned observations from an RPC provider.
pub trait RpcEvidenceSource {
    fn endpoint_id(&self) -> &str;
    fn fetch_observation(&self, vault: &str) -> Result<RpcObservation, String>;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceReport {
    pub state: NetworkState,
    pub allows_signing: bool,
    pub allows_submission: bool,
    pub reduced_corroboration: bool,
    pub checkpoint_verified: bool,
    pub healthy_sources: usize,
    pub quorum_required: usize,
    pub reasons: Vec<String>,
    pub agreed_latest: Option<BlockHeaderRef>,
    pub agreed_finalized: Option<BlockHeaderRef>,
    pub vault_state: Option<VaultStateView>,
    pub last_verified_snapshot: Option<VaultStateView>,
}

/// Stateful chain-evidence evaluator tracking finalized checkpoints, reorg depth,
/// and `Disputed` -> `Reconciling` -> `Verified` transitions.
#[derive(Debug, Clone)]
pub struct ChainEvidenceEvaluator {
    profile: ChainProfile,
    current_state: NetworkState,
    last_verified_finalized: Option<BlockHeaderRef>,
    last_verified_latest: Option<BlockHeaderRef>,
    last_verified_vault: Option<VaultStateView>,
    dispute_checkpoint_reconciled: bool,
}

impl ChainEvidenceEvaluator {
    pub fn new(profile: ChainProfile) -> Self {
        Self {
            profile,
            current_state: NetworkState::Degraded,
            last_verified_finalized: None,
            last_verified_latest: None,
            last_verified_vault: None,
            dispute_checkpoint_reconciled: false,
        }
    }

    pub fn state(&self) -> NetworkState {
        self.current_state
    }

    pub fn last_verified_vault(&self) -> Option<&VaultStateView> {
        self.last_verified_vault.as_ref()
    }

    /// Update the trusted consensus / light-client checkpoint (e.g. from Helios).
    pub fn set_consensus_checkpoint(&mut self, checkpoint: Option<ConsensusCheckpoint>) {
        self.profile.consensus_checkpoint = checkpoint;
    }

    /// Mark an active `Disputed` or `Reconciling` state as having completed independent
    /// checkpoint & per-account reconciliation so the next clean quorum can restore `Verified`.
    pub fn confirm_reconciliation(&mut self) {
        if matches!(
            self.current_state,
            NetworkState::Disputed | NetworkState::Reconciling
        ) {
            self.dispute_checkpoint_reconciled = true;
            self.current_state = NetworkState::Reconciling;
        }
    }

    /// Query all configured RPC sources and evaluate the resulting observations.
    pub fn poll_sources(
        &mut self,
        sources: &[&dyn RpcEvidenceSource],
        vault: &str,
        now_unix_sec: u64,
    ) -> EvidenceReport {
        let mut observations = Vec::new();
        let mut fetch_errors = Vec::new();
        for src in sources {
            match src.fetch_observation(vault) {
                Ok(obs) => observations.push(obs),
                Err(err) => fetch_errors.push(format!("{}: {err}", src.endpoint_id())),
            }
        }
        self.evaluate(&observations, &fetch_errors, now_unix_sec)
    }

    /// Evaluate a batch of block-pinned RPC observations at `now_unix_sec`.
    pub fn evaluate(
        &mut self,
        observations: &[RpcObservation],
        fetch_errors: &[String],
        now_unix_sec: u64,
    ) -> EvidenceReport {
        let quorum_required = if self.profile.exclusive_private_rpc {
            1
        } else {
            self.profile.min_quorum.max(2)
        };
        let mut reasons: Vec<String> = fetch_errors.to_vec();

        if observations.is_empty() {
            reasons.push("no healthy RPC observations available".to_string());
            let next_state = if self.current_state == NetworkState::Disputed {
                NetworkState::Disputed
            } else {
                NetworkState::Degraded
            };
            self.current_state = next_state;
            return self.build_report(next_state, false, 0, quorum_required, reasons, None, None, None);
        }

        // 1. Check hard safety invariants (chainId, genesis, pinned code hashes, consensus checkpoint) -> Disputed on mismatch
        let mut dispute_reasons = Vec::new();
        let mut checkpoint_degraded_reasons = Vec::new();
        let mut checkpoint_verified = false;
        for obs in observations {
            if obs.chain_id != self.profile.chain_id {
                dispute_reasons.push(format!(
                    "{}: chainId {} != expected {}",
                    obs.endpoint_id, obs.chain_id, self.profile.chain_id
                ));
            }
            if !obs.genesis_hash.eq_ignore_ascii_case(&self.profile.genesis_hash) {
                dispute_reasons.push(format!(
                    "{}: genesis hash mismatch",
                    obs.endpoint_id
                ));
            }
            if !obs
                .vault_state
                .code_hash
                .eq_ignore_ascii_case(&self.profile.expected_vault_code_hash)
            {
                dispute_reasons.push(format!(
                    "{}: vault runtime code hash mismatch ({})",
                    obs.endpoint_id, obs.vault_state.code_hash
                ));
            }
            if let (Some(exp), Some(got)) = (
                &self.profile.expected_factory_code_hash,
                &obs.factory_code_hash,
            ) {
                if !got.eq_ignore_ascii_case(exp) {
                    dispute_reasons.push(format!("{}: factory code hash mismatch", obs.endpoint_id));
                }
            }
            if let (Some(exp), Some(got)) = (
                &self.profile.expected_verifier_code_hash,
                &obs.verifier_code_hash,
            ) {
                if !got.eq_ignore_ascii_case(exp) {
                    dispute_reasons.push(format!("{}: verifier code hash mismatch", obs.endpoint_id));
                }
            }
            if obs.latest.number < obs.finalized.number {
                dispute_reasons.push(format!(
                    "{}: latest block {} < finalized block {}",
                    obs.endpoint_id, obs.latest.number, obs.finalized.number
                ));
            }
        }

        // 1b. Optional trusted consensus / light-client checkpoint verification (e.g. Helios)
        if let Some(ref cp) = self.profile.consensus_checkpoint {
            if cp.block_hash.is_none() && cp.state_root.is_none() {
                dispute_reasons.push(
                    "consensus checkpoint must specify blockHash and/or stateRoot".to_string(),
                );
            } else {
                let mut all_matched = true;
                for obs in observations {
                    let mut matched_headers: Vec<&BlockHeaderRef> = Vec::new();
                    if obs.finalized.number == cp.block_number {
                        matched_headers.push(&obs.finalized);
                    }
                    if obs.latest.number == cp.block_number {
                        matched_headers.push(&obs.latest);
                    }
                    if let Some(ref cb) = obs.checkpoint_block {
                        if cb.number != cp.block_number {
                            dispute_reasons.push(format!(
                                "{}: checkpoint block height {} != expected {}",
                                obs.endpoint_id, cb.number, cp.block_number
                            ));
                        } else {
                            matched_headers.push(cb);
                        }
                    }

                    if matched_headers.is_empty() {
                        all_matched = false;
                        checkpoint_degraded_reasons.push(format!(
                            "{}: no observed header at consensus checkpoint block {}",
                            obs.endpoint_id, cp.block_number
                        ));
                        continue;
                    }

                    for hdr in matched_headers {
                        if let Some(ref exp_hash) = cp.block_hash {
                            if !hdr.hash.eq_ignore_ascii_case(exp_hash) {
                                dispute_reasons.push(format!(
                                    "{}: consensus checkpoint blockHash mismatch at block {} (got {}, expected {})",
                                    obs.endpoint_id, cp.block_number, hdr.hash, exp_hash
                                ));
                            }
                        }
                        if let Some(ref exp_root) = cp.state_root {
                            match &hdr.state_root {
                                Some(got_root) if !got_root.eq_ignore_ascii_case(exp_root) => {
                                    dispute_reasons.push(format!(
                                        "{}: consensus checkpoint stateRoot mismatch at block {} (got {}, expected {})",
                                        obs.endpoint_id, cp.block_number, got_root, exp_root
                                    ));
                                }
                                None => {
                                    all_matched = false;
                                    checkpoint_degraded_reasons.push(format!(
                                        "{}: header at checkpoint block {} missing stateRoot",
                                        obs.endpoint_id, cp.block_number
                                    ));
                                }
                                Some(_) => {}
                            }
                        }
                    }
                }
                if all_matched && dispute_reasons.is_empty() && checkpoint_degraded_reasons.is_empty() {
                    checkpoint_verified = true;
                }
            }
        }

        // 2. Check for conflicting finalized block hashes at the same height across providers
        let mut finalized_by_height: BTreeMap<u64, String> = BTreeMap::new();
        for obs in observations {
            let h_lower = obs.finalized.hash.to_lowercase();
            if let Some(existing) = finalized_by_height.get(&obs.finalized.number) {
                if existing != &h_lower {
                    dispute_reasons.push(format!(
                        "conflicting finalized hashes at block {}: {} vs {}",
                        obs.finalized.number, existing, h_lower
                    ));
                }
            } else {
                finalized_by_height.insert(obs.finalized.number, h_lower);
            }
        }

        // 3. Check for finalized regression or deep reorg against last-verified checkpoint
        if let Some(ref prev_fin) = self.last_verified_finalized {
            for obs in observations {
                if obs.finalized.number < prev_fin.number {
                    dispute_reasons.push(format!(
                        "{}: finalized block regressed from {} to {}",
                        obs.endpoint_id, prev_fin.number, obs.finalized.number
                    ));
                } else if obs.finalized.number == prev_fin.number
                    && !obs.finalized.hash.eq_ignore_ascii_case(&prev_fin.hash)
                {
                    dispute_reasons.push(format!(
                        "{}: finalized block hash changed at height {}",
                        obs.endpoint_id, prev_fin.number
                    ));
                }
            }
        }

        if let Some(ref prev_latest) = self.last_verified_latest {
            for obs in observations {
                if obs.latest.number + self.profile.max_reorg_depth < prev_latest.number {
                    dispute_reasons.push(format!(
                        "{}: deep rollback detected (prev latest {}, observed {})",
                        obs.endpoint_id, prev_latest.number, obs.latest.number
                    ));
                }
            }
        }

        if !dispute_reasons.is_empty() {
            reasons.extend(dispute_reasons);
            self.current_state = NetworkState::Disputed;
            self.dispute_checkpoint_reconciled = false;
            return self.build_report(
                NetworkState::Disputed,
                false,
                observations.len(),
                quorum_required,
                reasons,
                None,
                None,
                None,
            );
        }

        if !checkpoint_degraded_reasons.is_empty() {
            reasons.extend(checkpoint_degraded_reasons);
            let next_state = if self.current_state == NetworkState::Disputed {
                NetworkState::Disputed
            } else {
                NetworkState::Degraded
            };
            self.current_state = next_state;
            return self.build_report(
                next_state,
                false,
                observations.len(),
                quorum_required,
                reasons,
                None,
                None,
                None,
            );
        }

        // 4. Filter fresh observations (block timestamp age <= signing_freshness_max_sec)
        let mut fresh_obs = Vec::new();
        for obs in observations {
            let age = now_unix_sec.saturating_sub(obs.latest.timestamp);
            if age > self.profile.signing_freshness_max_sec {
                reasons.push(format!(
                    "{}: stale latest block {} ({}s old > {}s limit)",
                    obs.endpoint_id, obs.latest.number, age, self.profile.signing_freshness_max_sec
                ));
            } else {
                fresh_obs.push(obs);
            }
        }

        if fresh_obs.len() < quorum_required {
            reasons.push(format!(
                "insufficient fresh RPC quorum: {} < {}",
                fresh_obs.len(),
                quorum_required
            ));
            let next_state = if self.current_state == NetworkState::Disputed {
                NetworkState::Disputed
            } else {
                NetworkState::Degraded
            };
            self.current_state = next_state;
            return self.build_report(
                next_state,
                checkpoint_verified,
                fresh_obs.len(),
                quorum_required,
                reasons,
                None,
                None,
                None,
            );
        }

        // 5. Check quorum agreement on vault state (epoch, sequences, balance, pending recovery)
        let mut state_groups: BTreeMap<String, Vec<&RpcObservation>> = BTreeMap::new();
        for obs in &fresh_obs {
            let mut state = obs.vault_state.clone();
            state.vault.make_ascii_lowercase();
            state.code_hash.make_ascii_lowercase();
            if let Some(pending) = &mut state.pending_recovery {
                pending.pending_id.make_ascii_lowercase();
            }
            let key = serde_json::to_string(&state).unwrap_or_default();
            state_groups.entry(key).or_default().push(obs);
        }

        let best_group = state_groups
            .values()
            .max_by_key(|g| g.len())
            .cloned()
            .unwrap_or_default();

        if best_group.len() < quorum_required {
            reasons.push(format!(
                "divergent vault state across fresh RPCs (largest agreeing group {} < quorum {})",
                best_group.len(),
                quorum_required
            ));
            // Divergent state at latest head without finalized conflict is Reconciling/Degraded
            let next_state = if self.current_state == NetworkState::Disputed {
                NetworkState::Disputed
            } else {
                NetworkState::Reconciling
            };
            self.current_state = next_state;
            return self.build_report(
                next_state,
                checkpoint_verified,
                fresh_obs.len(),
                quorum_required,
                reasons,
                None,
                None,
                None,
            );
        }

        // Pick highest latest block & highest finalized block from agreeing quorum
        let agreed_latest = best_group
            .iter()
            .max_by_key(|o| o.latest.number)
            .map(|o| o.latest.clone())
            .unwrap();
        let agreed_finalized = best_group
            .iter()
            .max_by_key(|o| o.finalized.number)
            .map(|o| o.finalized.clone())
            .unwrap();
        let agreed_vault = best_group[0].vault_state.clone();

        // 6. If previously Disputed and not yet explicitly reconciled, transition to Reconciling (still gated)
        if self.current_state == NetworkState::Disputed && !self.dispute_checkpoint_reconciled {
            reasons.push(
                "candidate continuation observed after dispute; explicit checkpoint reconciliation required"
                    .to_string(),
            );
            self.current_state = NetworkState::Reconciling;
            return self.build_report(
                NetworkState::Reconciling,
                checkpoint_verified,
                best_group.len(),
                quorum_required,
                reasons,
                Some(agreed_latest),
                Some(agreed_finalized),
                Some(agreed_vault),
            );
        }

        // 7. Reorg/pending check: if latest hash changed at the exact same height as last_verified_latest,
        //    enter Reconciling for one cycle unless reconciled.
        if let Some(ref prev_latest) = self.last_verified_latest {
            if agreed_latest.number == prev_latest.number
                && !agreed_latest.hash.eq_ignore_ascii_case(&prev_latest.hash)
                && !self.dispute_checkpoint_reconciled
            {
                reasons.push(format!(
                    "shallow reorg detected at block {} ({} -> {}); reconciling state",
                    agreed_latest.number, prev_latest.hash, agreed_latest.hash
                ));
                self.current_state = NetworkState::Reconciling;
                return self.build_report(
                    NetworkState::Reconciling,
                    checkpoint_verified,
                    best_group.len(),
                    quorum_required,
                    reasons,
                    Some(agreed_latest),
                    Some(agreed_finalized),
                    Some(agreed_vault),
                );
            }
        }

        // 8. Verified!
        self.current_state = NetworkState::Verified;
        self.dispute_checkpoint_reconciled = false;
        self.last_verified_finalized = Some(agreed_finalized.clone());
        self.last_verified_latest = Some(agreed_latest.clone());
        self.last_verified_vault = Some(agreed_vault.clone());

        self.build_report(
            NetworkState::Verified,
            checkpoint_verified,
            best_group.len(),
            quorum_required,
            reasons,
            Some(agreed_latest),
            Some(agreed_finalized),
            Some(agreed_vault),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_report(
        &self,
        state: NetworkState,
        checkpoint_verified: bool,
        healthy_sources: usize,
        quorum_required: usize,
        reasons: Vec<String>,
        agreed_latest: Option<BlockHeaderRef>,
        agreed_finalized: Option<BlockHeaderRef>,
        vault_state: Option<VaultStateView>,
    ) -> EvidenceReport {
        EvidenceReport {
            state,
            allows_signing: state.allows_signing(),
            allows_submission: state.allows_submission(),
            reduced_corroboration: self.profile.exclusive_private_rpc,
            checkpoint_verified,
            healthy_sources,
            quorum_required,
            reasons,
            agreed_latest,
            agreed_finalized,
            vault_state,
            last_verified_snapshot: self.last_verified_vault.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE_HASH: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const VAULT: &str = "0x1111111111111111111111111111111111111111";

    fn obs(
        id: &str,
        fin_num: u64,
        fin_hash: &str,
        lat_num: u64,
        lat_hash: &str,
        lat_ts: u64,
        seq: u64,
    ) -> RpcObservation {
        RpcObservation {
            endpoint_id: id.to_string(),
            chain_id: ETHEREUM_L1_CHAIN_ID,
            genesis_hash: ETHEREUM_L1_GENESIS_HASH.to_string(),
            finalized: BlockHeaderRef {
                number: fin_num,
                hash: fin_hash.to_string(),
                timestamp: lat_ts.saturating_sub(768),
                state_root: None,
            },
            latest: BlockHeaderRef {
                number: lat_num,
                hash: lat_hash.to_string(),
                timestamp: lat_ts,
                state_root: None,
            },
            vault_state: VaultStateView {
                vault: VAULT.to_string(),
                code_hash: CODE_HASH.to_string(),
                balance_wei: "1000000000000000000".to_string(),
                epoch: 0,
                ordinary_seq: seq,
                control_seq: 0,
                recovery_seq: 0,
                pending_recovery: None,
            },
            factory_code_hash: None,
            verifier_code_hash: None,
            checkpoint_block: None,
        }
    }

    #[test]
    fn quorum_agreement_yields_verified() {
        let mut eval = ChainEvidenceEvaluator::new(ChainProfile::ethereum_l1(CODE_HASH));
        let now = 1_800_000_100;
        let o1 = obs("rpc-a", 100, "0xfin100", 164, "0xlat164", now - 12, 3);
        let mut o2 = obs("rpc-b", 100, "0xfin100", 164, "0xlat164", now - 12, 3);
        o2.vault_state.code_hash.make_ascii_uppercase();
        let report = eval.evaluate(&[o1, o2], &[], now);

        assert_eq!(report.state, NetworkState::Verified);
        assert!(report.allows_signing);
        assert!(report.allows_submission);
        assert!(!report.reduced_corroboration);
        assert_eq!(report.healthy_sources, 2);
        assert_eq!(report.vault_state.as_ref().unwrap().ordinary_seq, 3);
    }

    #[test]
    fn stale_rpc_drops_quorum_to_degraded() {
        let mut eval = ChainEvidenceEvaluator::new(ChainProfile::ethereum_l1(CODE_HASH));
        let now = 1_800_000_500;
        let fresh = obs("rpc-a", 100, "0xfin100", 164, "0xlat164", now - 10, 1);
        let stale = obs("rpc-b", 100, "0xfin100", 150, "0xlat150", now - 300, 1);
        let report = eval.evaluate(&[fresh, stale], &[], now);

        assert_eq!(report.state, NetworkState::Degraded);
        assert!(!report.allows_signing);
        assert!(!report.allows_submission);
    }

    #[test]
    fn divergent_latest_state_triggers_reconciling() {
        let mut eval = ChainEvidenceEvaluator::new(ChainProfile::ethereum_l1(CODE_HASH));
        let now = 1_800_000_100;
        let o1 = obs("rpc-a", 100, "0xfin100", 164, "0xlat164a", now - 12, 3);
        let o2 = obs("rpc-b", 100, "0xfin100", 164, "0xlat164b", now - 12, 4);
        let report = eval.evaluate(&[o1, o2], &[], now);

        assert_eq!(report.state, NetworkState::Reconciling);
        assert!(!report.allows_signing);
    }

    #[test]
    fn conflicting_finalized_hashes_trigger_disputed_and_preserve_last_verified() {
        let mut eval = ChainEvidenceEvaluator::new(ChainProfile::ethereum_l1(CODE_HASH));
        let now = 1_800_000_100;
        let o1 = obs("rpc-a", 100, "0xfin100", 164, "0xlat164", now - 12, 5);
        let o2 = obs("rpc-b", 100, "0xfin100", 164, "0xlat164", now - 12, 5);
        assert_eq!(eval.evaluate(&[o1, o2], &[], now).state, NetworkState::Verified);

        // Now two providers report conflicting finalized hashes at height 100
        let fork_a = obs("rpc-a", 100, "0xfin100", 165, "0xlat165a", now, 5);
        let fork_b = obs("rpc-b", 100, "0xfin100_fork", 165, "0xlat165b", now, 5);
        let disputed = eval.evaluate(&[fork_a, fork_b], &[], now + 12);
        assert_eq!(disputed.state, NetworkState::Disputed);
        assert!(!disputed.allows_signing);
        assert_eq!(disputed.last_verified_snapshot.as_ref().unwrap().ordinary_seq, 5);

        // Clean quorum after dispute enters Reconciling first (still gated)
        let clean_a = obs("rpc-a", 101, "0xfin101", 166, "0xlat166", now + 24, 5);
        let clean_b = obs("rpc-b", 101, "0xfin101", 166, "0xlat166", now + 24, 5);
        let rec = eval.evaluate(&[clean_a.clone(), clean_b.clone()], &[], now + 30);
        assert_eq!(rec.state, NetworkState::Reconciling);
        assert!(!rec.allows_signing);

        // After explicit reconciliation confirmation, next clean quorum returns Verified
        eval.confirm_reconciliation();
        let verified = eval.evaluate(&[clean_a, clean_b], &[], now + 30);
        assert_eq!(verified.state, NetworkState::Verified);
        assert!(verified.allows_signing);
    }

    #[test]
    fn code_hash_mismatch_triggers_disputed() {
        let mut eval = ChainEvidenceEvaluator::new(ChainProfile::ethereum_l1(CODE_HASH));
        let now = 1_800_000_100;
        let mut bad = obs("rpc-a", 100, "0xfin100", 164, "0xlat164", now - 10, 0);
        bad.vault_state.code_hash = "0xdeadbeef".to_string();
        let good = obs("rpc-b", 100, "0xfin100", 164, "0xlat164", now - 10, 0);
        let report = eval.evaluate(&[bad, good], &[], now);
        assert_eq!(report.state, NetworkState::Disputed);
    }

    #[test]
    fn shallow_reorg_and_deep_rollback_detection() {
        let mut eval = ChainEvidenceEvaluator::new(ChainProfile::ethereum_l1(CODE_HASH));
        let now = 1_800_000_100;
        let o1 = obs("rpc-a", 100, "0xfin100", 164, "0xlat164_a", now - 10, 2);
        let o2 = obs("rpc-b", 100, "0xfin100", 164, "0xlat164_a", now - 10, 2);
        assert_eq!(eval.evaluate(&[o1, o2], &[], now).state, NetworkState::Verified);

        // Shallow reorg at same height 164 with different hash -> Reconciling
        let r1 = obs("rpc-a", 100, "0xfin100", 164, "0xlat164_b", now, 2);
        let r2 = obs("rpc-b", 100, "0xfin100", 164, "0xlat164_b", now, 2);
        let reorg_rep = eval.evaluate(&[r1, r2], &[], now + 5);
        assert_eq!(reorg_rep.state, NetworkState::Reconciling);

        // Deep rollback (> max_reorg_depth = 6) -> Disputed
        let d1 = obs("rpc-a", 100, "0xfin100", 150, "0xlat150", now, 1);
        let d2 = obs("rpc-b", 100, "0xfin100", 150, "0xlat150", now, 1);
        let deep_rep = eval.evaluate(&[d1, d2], &[], now + 5);
        assert_eq!(deep_rep.state, NetworkState::Disputed);
    }

    #[test]
    fn exclusive_private_rpc_discloses_reduced_corroboration() {
        let mut profile = ChainProfile::ethereum_l1(CODE_HASH);
        profile.exclusive_private_rpc = true;
        let mut eval = ChainEvidenceEvaluator::new(profile);
        let now = 1_800_000_100;
        let o1 = obs("custom-local", 100, "0xfin100", 164, "0xlat164", now - 5, 0);
        let report = eval.evaluate(&[o1], &[], now);
        assert_eq!(report.state, NetworkState::Verified);
        assert!(report.reduced_corroboration);
        assert!(report.allows_signing);
    }

    struct MockSource {
        id: String,
        result: Result<RpcObservation, String>,
    }

    impl RpcEvidenceSource for MockSource {
        fn endpoint_id(&self) -> &str {
            &self.id
        }
        fn fetch_observation(&self, _vault: &str) -> Result<RpcObservation, String> {
            self.result.clone()
        }
    }

    #[test]
    fn poll_sources_tolerates_one_failed_rpc_when_quorum_agrees_with_pending_recovery() {
        let mut eval = ChainEvidenceEvaluator::new(ChainProfile::ethereum_l1(CODE_HASH));
        let now = 1_800_000_200;
        let mut o1 = obs("rpc-a", 100, "0xfin100", 164, "0xlat164", now - 10, 2);
        o1.vault_state.pending_recovery = Some(PendingRecoveryView {
            active: true,
            pending_id: "0x802332d81b35255428f9ef2b82fa832ef6e8a7370b7d4b8ec637d617247a2f19"
                .to_string(),
            eligible_at: now + 172_800,
            expires_at: now + 172_800 + 604_800,
        });
        let mut o2 = o1.clone();
        o2.endpoint_id = "rpc-b".to_string();

        let s1 = MockSource {
            id: "rpc-a".into(),
            result: Ok(o1),
        };
        let s2 = MockSource {
            id: "rpc-b".into(),
            result: Ok(o2),
        };
        let s3 = MockSource {
            id: "rpc-down".into(),
            result: Err("connection refused".into()),
        };

        let sources: [&dyn RpcEvidenceSource; 3] = [&s1, &s2, &s3];
        let report = eval.poll_sources(&sources, VAULT, now);
        assert_eq!(report.state, NetworkState::Verified);
        assert_eq!(report.healthy_sources, 2);
        assert!(report
            .vault_state
            .as_ref()
            .unwrap()
            .pending_recovery
            .as_ref()
            .unwrap()
            .active);
        assert_eq!(report.reasons.len(), 1);
    }

    #[test]
    fn consensus_checkpoint_verifies_matching_header_and_escalates_mismatches_to_disputed() {
        let now = 1_800_000_200;
        let cp = ConsensusCheckpoint {
            block_number: 100,
            block_hash: Some("0xfin100".to_string()),
            state_root: Some("0xroot100".to_string()),
        };

        let mut profile = ChainProfile::ethereum_l1(CODE_HASH);
        profile.consensus_checkpoint = Some(cp.clone());
        let mut eval = ChainEvidenceEvaluator::new(profile);

        let mut o1 = obs("rpc-a", 100, "0xfin100", 164, "0xlat164", now - 10, 2);
        o1.finalized.state_root = Some("0xroot100".to_string());
        let mut o2 = obs("rpc-b", 100, "0xfin100", 164, "0xlat164", now - 10, 2);
        o2.finalized.state_root = Some("0xroot100".to_string());

        let verified = eval.evaluate(&[o1.clone(), o2.clone()], &[], now);
        assert_eq!(verified.state, NetworkState::Verified);
        assert!(verified.checkpoint_verified);
        assert!(verified.allows_signing);

        // Tampered stateRoot from one RPC -> Disputed
        let mut bad_root = o2.clone();
        bad_root.finalized.state_root = Some("0xbadroot".to_string());
        let disputed_root = eval.evaluate(&[o1.clone(), bad_root], &[], now + 12);
        assert_eq!(disputed_root.state, NetworkState::Disputed);
        assert!(!disputed_root.checkpoint_verified);
        assert!(!disputed_root.allows_signing);

        // Tampered blockHash via dynamic set_consensus_checkpoint -> Disputed
        let mut eval2 = ChainEvidenceEvaluator::new(ChainProfile::ethereum_l1(CODE_HASH));
        eval2.set_consensus_checkpoint(Some(ConsensusCheckpoint {
            block_number: 100,
            block_hash: Some("0xexpected_helios_hash".to_string()),
            state_root: None,
        }));
        let disputed_hash = eval2.evaluate(&[o1.clone(), o2.clone()], &[], now);
        assert_eq!(disputed_hash.state, NetworkState::Disputed);
        assert!(!disputed_hash.checkpoint_verified);

        // Missing checkpoint header at height -> Degraded (cannot verify)
        let mut eval3 = ChainEvidenceEvaluator::new(ChainProfile::ethereum_l1(CODE_HASH));
        eval3.set_consensus_checkpoint(Some(ConsensusCheckpoint {
            block_number: 99,
            block_hash: Some("0xfin99".to_string()),
            state_root: None,
        }));
        let degraded = eval3.evaluate(&[o1.clone(), o2.clone()], &[], now);
        assert_eq!(degraded.state, NetworkState::Degraded);
        assert!(!degraded.checkpoint_verified);

        // Supplying checkpoint_block at height 99 -> Verified
        o1.checkpoint_block = Some(BlockHeaderRef {
            number: 99,
            hash: "0xfin99".to_string(),
            timestamp: now - 800,
            state_root: None,
        });
        o2.checkpoint_block = o1.checkpoint_block.clone();
        let verified_hist = eval3.evaluate(&[o1, o2], &[], now);
        assert_eq!(verified_hist.state, NetworkState::Verified);
        assert!(verified_hist.checkpoint_verified);
    }
}
