//! Deterministic multi-node protocol simulator and HTTP telemetry server for `veylith-sim`.
//!
//! Executes real `VeyDag` 3-round wave commits, `ML-DSA-65` transaction verification,
//! `VeyNote v2` Plonky3 FRI-STARK shielding, `DandelionRouter` stem/fluff hops, `VeilStake`
//! equivocation slashing, dynamic node/wallet onboarding, and `LedgerState` turnstile checks
//! under deterministic packet loss, node kills, adversarial attacks, and network partitions.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use veylith_consensus::{
    compute_batch_root, empty_batch_root, DagHeader, EpochValidator, VeyDag,
    DAG_HEADER_SUITE_V2_MLDSA,
};
use veylith_crypto::{
    encrypt_pq_note_memo, hash32, DeterministicRng, HybridKemKeypair, MlDsa65Keypair,
    MLDSA65_DAG_HEADER_DOMAIN, MLDSA65_SHIELD_TX_DOMAIN, MLDSA65_TRANSPARENT_TX_DOMAIN,
};
use veylith_ledger::{
    compute_pq_shield_tx_binding, compute_pq_transparent_tx_binding, dag_header_mldsa_sign_payload,
    LedgerState, PqShieldedOutput, TransparentOutput, VerifiedCryptoTx, VeyTx, MOTES_PER_VYLT,
};
use veylith_net::{DandelionConfig, DandelionRouter, RouteAction};
use veylith_node::{http, DEFAULT_FEE_MOTES};
use veylith_prover::{
    bytes32_to_fcmp_digest, compute_note_commitment, derive_owner_pk, prove_note_v2_transfer,
    NoteV2OutputWitness, NoteV2PublicInputs, NoteV2TransferProof,
};

const EMBEDDED_VIZ_HTML: &str = include_str!("viz.html");
const MAX_SIM_BODY_BYTES: usize = 32 * 1024;
const GENESIS_TOTAL_VYLT: u64 = 10_000_000_000;
const INITIAL_NODE_FUND_VYLT: u64 = 500_000;
const JOIN_NODE_FUND_VYLT: u64 = 150_000;
const INITIAL_VALIDATORS: usize = 8;
const INITIAL_RELAYS: usize = 3;
const INITIAL_WALLETS: usize = 6;
const MAX_VALIDATORS: usize = 12;
const MAX_RELAYS: usize = 4;
const MAX_CLUSTER_NODES: usize = 36;
const EPOCH_ROUNDS: u64 = 12;
const STAKE_PER_VALIDATOR_VYLT: u64 = 50_000;
const MAX_PACKET_EVENTS: usize = 240;
const MAX_LOG_ENTRIES: usize = 48;
const MAX_TPS_HISTORY: usize = 60;
const MAX_VISIBLE_DAG_ROUNDS: u64 = 12;
const MAX_PENDING_TXS: usize = 4_096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimNodeRole {
    Validator,
    Relay,
    Wallet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SimNodeStatus {
    Active,
    Offline,
    Slashed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketKind {
    StemTx,
    FluffTx,
    DagHeader,
    SlashEvidence,
    RejectedTx,
    NodeJoin,
    StarkShield,
    FaucetDrip,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketOutcome {
    Delivered,
    DroppedLoss,
    DroppedPartition,
    DroppedDead,
    RejectedInvalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BadTxKind {
    BadSignature,
    NonceReplay,
    InsufficientBalance,
    TurnstileUnderflow,
    ClassicalSunset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionMode {
    None,
    SplitHalf,
    IsolateMinority,
}

#[derive(Clone, Debug, Serialize)]
pub struct SimNodeView {
    pub id: usize,
    pub label: String,
    pub role: SimNodeRole,
    pub status: SimNodeStatus,
    pub in_committee: bool,
    pub joined_tick: u64,
    pub partition_group: u8,
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub validator_short: String,
    pub stake_vylt: u64,
    pub balance_vylt: u64,
    pub nonce: u64,
    pub proposed_headers: u64,
    pub missed_rounds: u64,
    pub liveness_pct: u64,
    pub rx_packets: u64,
    pub dropped_packets: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SimLinkView {
    pub a: usize,
    pub b: usize,
    pub severed: bool,
    pub stem_active: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct SimPacketEvent {
    pub id: u64,
    pub tick: u64,
    pub from: usize,
    pub to: usize,
    pub kind: PacketKind,
    pub outcome: PacketOutcome,
    pub amount_vylt: u64,
    pub label: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DagCellView {
    pub round: u64,
    pub validator_id: usize,
    pub row_index: usize,
    pub digests: Vec<String>,
    pub parents: Vec<usize>,
    pub is_leader: bool,
    pub committed: bool,
    pub equivocated: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct DagRowView {
    pub validator_id: usize,
    pub label: String,
    pub slashed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct TpsSample {
    pub tick: u64,
    pub measured_tps: u64,
    pub delivered_pkts: u64,
    pub dropped_pkts: u64,
    pub rejected_txs: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SimLogEntry {
    pub tick: u64,
    pub level: &'static str,
    pub msg: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SimSnapshot {
    pub seed: u64,
    pub tick: u64,
    pub epoch: u64,
    pub round: u64,
    pub epoch_rounds: u64,
    pub quorum: usize,
    pub active_validators: usize,
    pub total_nodes: usize,
    pub wallet_count: usize,
    pub auto_chaos: bool,
    pub stress_mode: bool,
    pub partition_mode: PartitionMode,
    pub drop_rate_bps: u16,
    pub tx_per_tick: u16,
    pub pq_only_mode: bool,
    pub committed_rounds: Vec<u64>,
    pub total_committed_anchors: u64,
    pub verified_txs: u64,
    pub rejected_txs: u64,
    pub delivered_packets: u64,
    pub dropped_packets: u64,
    pub last_measured_tps: u64,
    pub last_verify_us: u64,
    pub faucet_balance_vylt: u64,
    pub transparent_pool_vylt: u64,
    pub pq_shielded_pool_vylt: u64,
    pub total_slashed_vylt: u64,
    pub burned_fees_vylt: u64,
    pub nodes: Vec<SimNodeView>,
    pub links: Vec<SimLinkView>,
    pub packets: Vec<SimPacketEvent>,
    pub dag_rows: Vec<DagRowView>,
    pub dag_cells: Vec<DagCellView>,
    pub tps_history: Vec<TpsSample>,
    pub logs: Vec<SimLogEntry>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SimControlRequest {
    SetParams {
        drop_rate_bps: Option<u16>,
        tx_per_tick: Option<u16>,
        partition_mode: Option<PartitionMode>,
        auto_chaos: Option<bool>,
        stress_mode: Option<bool>,
    },
    KillNode {
        node_id: usize,
    },
    ReviveNode {
        node_id: usize,
    },
    EquivocateNode {
        node_id: usize,
    },
    JoinNode {
        role: SimNodeRole,
    },
    SendTx {
        from_node: usize,
        to_node: usize,
        amount_vylt: u64,
    },
    FaucetDrip {
        node_id: usize,
        amount_vylt: u64,
    },
    ShieldPq {
        node_id: usize,
        amount_vylt: u64,
    },
    SpamAttack {
        count: u16,
    },
    InjectBadTx {
        kind: BadTxKind,
        target_node: Option<usize>,
    },
    Burst {
        count: u16,
    },
    Reset {
        seed: Option<u64>,
    },
}

#[derive(Clone, Debug, Deserialize)]
struct TickRequest {
    steps: Option<u16>,
    since_pkt: Option<u64>,
}

struct NodeState {
    id: usize,
    label: String,
    role: SimNodeRole,
    alive: bool,
    slashed: bool,
    in_committee: bool,
    joined_tick: u64,
    addr: SocketAddr,
    keypair: MlDsa65Keypair,
    kem: HybridKemKeypair,
    stark_sk: [u64; 4],
    router: DandelionRouter,
    x: f64,
    y: f64,
    z: f64,
    proposed_headers: u64,
    missed_rounds: u64,
    rx_packets: u64,
    dropped_packets: u64,
}

impl NodeState {
    fn status(&self) -> SimNodeStatus {
        if self.slashed {
            SimNodeStatus::Slashed
        } else if !self.alive {
            SimNodeStatus::Offline
        } else {
            SimNodeStatus::Active
        }
    }

    fn validator_id(&self) -> [u8; 32] {
        self.keypair.validator_id()
    }

    fn account_id(&self) -> [u8; 32] {
        self.keypair.account_id()
    }
}

pub struct SimCluster {
    seed: u64,
    rng: DeterministicRng,
    faucet: MlDsa65Keypair,
    ledger: LedgerState,
    dag: VeyDag,
    nodes: Vec<NodeState>,
    validator_idx_by_id: HashMap<[u8; 32], usize>,
    node_idx_by_addr: HashMap<SocketAddr, usize>,
    links: Vec<(usize, usize)>,
    pending_txs: Vec<[u8; 32]>,
    next_validator_num: usize,
    next_relay_num: usize,
    next_wallet_num: usize,
    next_note_rho: u64,
    tick: u64,
    epoch: u64,
    current_round: u64,
    stalled_ticks: u64,
    next_packet_id: u64,
    auto_chaos: bool,
    stress_mode: bool,
    chaos_heal_tick: Option<u64>,
    chaos_restore_drop_tick: Option<u64>,
    chaos_revive_node: Option<(u64, usize)>,
    partition_mode: PartitionMode,
    drop_rate_bps: u16,
    tx_per_tick: u16,
    total_committed_anchors: u64,
    verified_txs: u64,
    rejected_txs: u64,
    delivered_packets: u64,
    dropped_packets: u64,
    last_measured_tps: u64,
    last_verify_us: u64,
    recent_packets: VecDeque<SimPacketEvent>,
    tps_history: VecDeque<TpsSample>,
    logs: VecDeque<SimLogEntry>,
}

impl SimCluster {
    pub fn new(seed: u64) -> Result<Self, String> {
        let mut rng = DeterministicRng::from_seed(seed);
        let victim_root = hash32(b"veylith.sim.viz.victim_root", &[&seed.to_le_bytes()]);
        let mut ledger = LedgerState::bootstrap(GENESIS_TOTAL_VYLT, victim_root)
            .map_err(|e| format!("bootstrap ledger: {e}"))?;
        ledger.enable_pq_only_mode();

        let faucet = MlDsa65Keypair::generate(&mut rng);
        let faucet_id = faucet.account_id();
        ledger
            .assign_ops_gas_float_to_account(faucet_id)
            .map_err(|e| format!("assign ops float: {e}"))?;

        let initial_total = INITIAL_VALIDATORS + INITIAL_RELAYS + INITIAL_WALLETS;
        let mut nodes = Vec::with_capacity(MAX_CLUSTER_NODES);
        let mut validator_idx_by_id = HashMap::new();
        let mut node_idx_by_addr = HashMap::new();
        let mut committee = Vec::with_capacity(INITIAL_VALIDATORS);
        let mut fund_outputs = Vec::with_capacity(initial_total);

        let stake_motes = STAKE_PER_VALIDATOR_VYLT * MOTES_PER_VYLT;
        let epoch = 1u64;

        for idx in 0..initial_total {
            let (role, label, (x, y, z)) = if idx < INITIAL_VALIDATORS {
                let angle = (idx as f64) * std::f64::consts::TAU / (INITIAL_VALIDATORS as f64);
                let elev = if idx % 2 == 0 { 0.34 } else { -0.34 };
                (
                    SimNodeRole::Validator,
                    format!("V{idx}"),
                    (angle.cos() * 1.12, elev, angle.sin() * 1.12),
                )
            } else if idx < INITIAL_VALIDATORS + INITIAL_RELAYS {
                let r_idx = idx - INITIAL_VALIDATORS;
                let angle = (r_idx as f64) * std::f64::consts::TAU / (INITIAL_RELAYS as f64);
                let pole = if r_idx.is_multiple_of(2) { 1.15 } else { -1.15 };
                (
                    SimNodeRole::Relay,
                    format!("R{r_idx}"),
                    (angle.cos() * 0.45, pole, angle.sin() * 0.45),
                )
            } else {
                let w_idx = idx - INITIAL_VALIDATORS - INITIAL_RELAYS;
                let angle =
                    (w_idx as f64) * std::f64::consts::TAU / (INITIAL_WALLETS as f64) + 0.35;
                let y_off = 0.72 - ((w_idx % 3) as f64) * 0.72;
                (
                    SimNodeRole::Wallet,
                    format!("W{w_idx}"),
                    (angle.cos() * 1.82, y_off, angle.sin() * 1.82),
                )
            };

            let keypair = MlDsa65Keypair::generate(&mut rng);
            let kem = HybridKemKeypair::generate(&mut rng)
                .map_err(|e| format!("generate kem {idx}: {e}"))?;
            let stark_sk = [
                seed.wrapping_add((idx as u64) * 17 + 1),
                idx as u64 + 11,
                idx as u64 + 29,
                idx as u64 + 47,
            ];
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10 + idx as u8)), 9000);
            let router = DandelionRouter::new(
                seed.wrapping_add((idx as u64 + 1) * 97),
                DandelionConfig {
                    stem_out_degree: 2,
                    fluff_prob_bps: 3500,
                    embargo_ms: 4000,
                },
            );

            let in_committee = role == SimNodeRole::Validator;
            if in_committee {
                let val_id = keypair.validator_id();
                let pk_commit = keypair.public_key().pk_commitment();
                ledger
                    .register_stake(epoch, EPOCH_ROUNDS, val_id, pk_commit, stake_motes)
                    .map_err(|e| format!("register stake {idx}: {e}"))?;
                committee.push(EpochValidator {
                    burn_commitment: val_id,
                    epoch_slope_root: pk_commit,
                });
                validator_idx_by_id.insert(val_id, idx);
            }

            fund_outputs.push(TransparentOutput {
                to_pubkey: keypair.account_id(),
                amount_motes: INITIAL_NODE_FUND_VYLT * MOTES_PER_VYLT,
                memo_tag: Some(idx as u64),
            });
            node_idx_by_addr.insert(addr, idx);
            nodes.push(NodeState {
                id: idx,
                label,
                role,
                alive: true,
                slashed: false,
                in_committee,
                joined_tick: 0,
                addr,
                keypair,
                kem,
                stark_sk,
                router,
                x,
                y,
                z,
                proposed_headers: 0,
                missed_rounds: 0,
                rx_packets: 0,
                dropped_packets: 0,
            });
        }

        let binding =
            compute_pq_transparent_tx_binding(&faucet_id, 0, &fund_outputs, DEFAULT_FEE_MOTES);
        let sig = faucet
            .sign(&mut rng, MLDSA65_TRANSPARENT_TX_DOMAIN, &binding)
            .map_err(|e| format!("sign genesis funding tx: {e}"))?;
        let fund_tx = VeyTx::PqTransparent {
            from_pubkey: Box::new(faucet.public_key()),
            nonce: 0,
            outputs: fund_outputs,
            fee_motes: DEFAULT_FEE_MOTES,
            signature: Box::new(sig),
        };
        ledger
            .apply_tx(&fund_tx)
            .map_err(|e| format!("apply genesis funding tx: {e}"))?;

        let mut dag =
            VeyDag::new(epoch, EPOCH_ROUNDS, committee).map_err(|e| format!("init VeyDag: {e}"))?;
        dag.enable_pq_only_mode();

        let mut links = Vec::new();
        for i in 0..INITIAL_VALIDATORS {
            let next = (i + 1) % INITIAL_VALIDATORS;
            let skip = (i + 2) % INITIAL_VALIDATORS;
            links.push((i.min(next), i.max(next)));
            links.push((i.min(skip), i.max(skip)));
        }
        for r in INITIAL_VALIDATORS..(INITIAL_VALIDATORS + INITIAL_RELAYS) {
            for v in 0..INITIAL_VALIDATORS {
                if (r + v) % 2 == 0 {
                    links.push((v, r));
                }
            }
        }
        for w in (INITIAL_VALIDATORS + INITIAL_RELAYS)..initial_total {
            let gateway = INITIAL_VALIDATORS + (w % INITIAL_RELAYS);
            links.push((gateway, w));
        }
        links.sort_unstable();
        links.dedup();

        let mut cluster = Self {
            seed,
            rng,
            faucet,
            ledger,
            dag,
            nodes,
            validator_idx_by_id,
            node_idx_by_addr,
            links,
            pending_txs: Vec::new(),
            next_validator_num: INITIAL_VALIDATORS,
            next_relay_num: INITIAL_RELAYS,
            next_wallet_num: INITIAL_WALLETS,
            next_note_rho: 1_000,
            tick: 0,
            epoch,
            current_round: 0,
            stalled_ticks: 0,
            next_packet_id: 1,
            auto_chaos: true,
            stress_mode: false,
            chaos_heal_tick: None,
            chaos_restore_drop_tick: None,
            chaos_revive_node: None,
            partition_mode: PartitionMode::None,
            drop_rate_bps: 0,
            tx_per_tick: 8,
            total_committed_anchors: 0,
            verified_txs: 0,
            rejected_txs: 0,
            delivered_packets: 0,
            dropped_packets: 0,
            last_measured_tps: 0,
            last_verify_us: 0,
            recent_packets: VecDeque::with_capacity(MAX_PACKET_EVENTS),
            tps_history: VecDeque::with_capacity(MAX_TPS_HISTORY),
            logs: VecDeque::with_capacity(MAX_LOG_ENTRIES),
        };
        cluster.push_log(
            "info",
            format!(
                "Booted 10B-supply pq_only cluster (treasury 50M VYLT, validators={INITIAL_VALIDATORS}, wallets={INITIAL_WALLETS}, quorum={})",
                cluster.dag.quorum()
            ),
        );
        Ok(cluster)
    }

    fn partition_group(&self, node_id: usize) -> u8 {
        match self.partition_mode {
            PartitionMode::None => 0,
            PartitionMode::SplitHalf => u8::from(node_id % 2 == 1),
            PartitionMode::IsolateMinority => {
                if node_id >= 4 && node_id.is_multiple_of(2) {
                    1
                } else {
                    0
                }
            }
        }
    }

    fn peer_addrs_for(&self, src: usize) -> Vec<SocketAddr> {
        self.nodes
            .iter()
            .filter(|n| n.id != src && n.role != SimNodeRole::Wallet)
            .map(|n| n.addr)
            .collect()
    }

    fn link_neighbors(&self, src: usize) -> Vec<usize> {
        self.links
            .iter()
            .filter_map(|&(a, b)| {
                if a == src {
                    Some(b)
                } else if b == src {
                    Some(a)
                } else {
                    None
                }
            })
            .collect()
    }

    fn push_log(&mut self, level: &'static str, msg: String) {
        if self.logs.len() >= MAX_LOG_ENTRIES {
            self.logs.pop_front();
        }
        self.logs.push_back(SimLogEntry {
            tick: self.tick,
            level,
            msg,
        });
    }

    fn push_packet(&mut self, event: SimPacketEvent) {
        if self.recent_packets.len() >= MAX_PACKET_EVENTS {
            self.recent_packets.pop_front();
        }
        self.recent_packets.push_back(event);
    }

    fn next_rng_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.rng.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn transmit_hop(
        &mut self,
        from: usize,
        to: usize,
        kind: PacketKind,
        amount_vylt: u64,
        label: String,
    ) -> PacketOutcome {
        let from_alive = self.nodes.get(from).map(|n| n.alive).unwrap_or(false);
        let to_alive = self.nodes.get(to).map(|n| n.alive).unwrap_or(false);
        let same_part = self.partition_group(from) == self.partition_group(to);

        let outcome = if !from_alive || !to_alive {
            PacketOutcome::DroppedDead
        } else if !same_part {
            PacketOutcome::DroppedPartition
        } else if self.drop_rate_bps > 0
            && (self.next_rng_u64() % 10_000) < u64::from(self.drop_rate_bps)
        {
            PacketOutcome::DroppedLoss
        } else {
            PacketOutcome::Delivered
        };

        if outcome == PacketOutcome::Delivered {
            self.delivered_packets = self.delivered_packets.saturating_add(1);
            if let Some(dst) = self.nodes.get_mut(to) {
                dst.rx_packets = dst.rx_packets.saturating_add(1);
            }
        } else {
            self.dropped_packets = self.dropped_packets.saturating_add(1);
            if let Some(dst) = self.nodes.get_mut(to) {
                dst.dropped_packets = dst.dropped_packets.saturating_add(1);
            }
        }

        let id = self.next_packet_id;
        self.next_packet_id = self.next_packet_id.saturating_add(1);
        self.push_packet(SimPacketEvent {
            id,
            tick: self.tick,
            from,
            to,
            kind,
            outcome,
            amount_vylt,
            label,
        });
        outcome
    }

    fn coordinates_for_new_node(&mut self, role: SimNodeRole, idx: usize) -> (f64, f64, f64) {
        let jitter = ((self.next_rng_u64() % 100) as f64 - 50.0) / 140.0;
        let angle = (idx as f64) * 2.399_963_2 + jitter;
        match role {
            SimNodeRole::Validator => {
                let y = if idx.is_multiple_of(2) { 0.42 } else { -0.42 };
                (angle.cos() * 1.18, y, angle.sin() * 1.18)
            }
            SimNodeRole::Relay => {
                let y = if idx.is_multiple_of(2) { 1.1 } else { -1.1 };
                (angle.cos() * 0.58, y, angle.sin() * 0.58)
            }
            SimNodeRole::Wallet => {
                let radius = 1.78 + ((idx % 3) as f64) * 0.14;
                let y = ((self.next_rng_u64() % 180) as f64 - 90.0) / 95.0;
                (angle.cos() * radius, y, angle.sin() * radius)
            }
        }
    }

    fn push_pending_tx(&mut self, tx_digest: [u8; 32]) {
        if self.pending_txs.len() >= MAX_PENDING_TXS {
            let overflow = self.pending_txs.len() + 1 - MAX_PENDING_TXS;
            self.pending_txs.drain(0..overflow);
        }
        self.pending_txs.push(tx_digest);
    }

    pub fn faucet_drip_node(&mut self, node_id: usize, amount_vylt: u64) -> Result<(), String> {
        let amount_vylt = amount_vylt.clamp(1, 2_000_000);
        let node = self
            .nodes
            .get(node_id)
            .ok_or_else(|| format!("unknown node {node_id}"))?;
        let to_id = node.account_id();
        let to_label = node.label.clone();

        let faucet_id = self.faucet.account_id();
        let faucet_nonce = self
            .ledger
            .transparent_accounts
            .get(&faucet_id)
            .map(|a| a.nonce)
            .unwrap_or(0);
        let outputs = vec![TransparentOutput {
            to_pubkey: to_id,
            amount_motes: amount_vylt * MOTES_PER_VYLT,
            memo_tag: Some(self.tick),
        }];
        let binding = compute_pq_transparent_tx_binding(
            &faucet_id,
            faucet_nonce,
            &outputs,
            DEFAULT_FEE_MOTES,
        );
        let sig = self
            .faucet
            .sign(&mut self.rng, MLDSA65_TRANSPARENT_TX_DOMAIN, &binding)
            .map_err(|e| format!("sign faucet drip: {e}"))?;
        let tx = VeyTx::PqTransparent {
            from_pubkey: Box::new(self.faucet.public_key()),
            nonce: faucet_nonce,
            outputs,
            fee_motes: DEFAULT_FEE_MOTES,
            signature: Box::new(sig),
        };
        let tx_digest = tx
            .binding_digest()
            .unwrap_or_else(|| hash32(b"veylith.sim.drip", &[&self.tick.to_le_bytes()]));
        let vtx = VerifiedCryptoTx::verify(tx).map_err(|e| format!("verify drip: {e}"))?;
        self.ledger
            .apply_verified_tx(&vtx)
            .map_err(|e| format!("apply drip: {e}"))?;
        self.verified_txs = self.verified_txs.saturating_add(1);
        self.push_pending_tx(tx_digest);

        let src = (node_id + 1) % self.nodes.len();
        let _ = self.transmit_hop(
            src,
            node_id,
            PacketKind::FaucetDrip,
            amount_vylt,
            format!("+{amount_vylt} VYLT"),
        );
        self.push_log(
            "join",
            format!("Faucet dripped {amount_vylt} VYLT -> {to_label}"),
        );
        Ok(())
    }

    pub fn join_node(&mut self, role: SimNodeRole) -> Result<usize, String> {
        if self.nodes.len() >= MAX_CLUSTER_NODES {
            return Err(format!("cluster node cap ({MAX_CLUSTER_NODES}) reached"));
        }
        let val_count = self
            .nodes
            .iter()
            .filter(|n| n.role == SimNodeRole::Validator)
            .count();
        let relay_count = self
            .nodes
            .iter()
            .filter(|n| n.role == SimNodeRole::Relay)
            .count();
        if role == SimNodeRole::Validator && val_count >= MAX_VALIDATORS {
            return Err(format!("validator cap ({MAX_VALIDATORS}) reached"));
        }
        if role == SimNodeRole::Relay && relay_count >= MAX_RELAYS {
            return Err(format!("relay cap ({MAX_RELAYS}) reached"));
        }
        let idx = self.nodes.len();
        let label = match role {
            SimNodeRole::Validator => {
                let n = self.next_validator_num;
                self.next_validator_num += 1;
                format!("V{n}")
            }
            SimNodeRole::Relay => {
                let n = self.next_relay_num;
                self.next_relay_num += 1;
                format!("R{n}")
            }
            SimNodeRole::Wallet => {
                let n = self.next_wallet_num;
                self.next_wallet_num += 1;
                format!("W{n}")
            }
        };

        let keypair = MlDsa65Keypair::generate(&mut self.rng);
        let kem = HybridKemKeypair::generate(&mut self.rng).map_err(|e| format!("kem gen: {e}"))?;
        let stark_sk = [
            self.seed.wrapping_add((idx as u64) * 19 + self.tick),
            idx as u64 + 13,
            idx as u64 + 31,
            idx as u64 + 53,
        ];
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10 + idx as u8)), 9000);
        let router = DandelionRouter::new(
            self.seed.wrapping_add((idx as u64 + 1) * 131 + self.tick),
            DandelionConfig {
                stem_out_degree: 2,
                fluff_prob_bps: 3500,
                embargo_ms: 4000,
            },
        );
        let (x, y, z) = self.coordinates_for_new_node(role, idx);

        let faucet_id = self.faucet.account_id();
        let faucet_nonce = self
            .ledger
            .transparent_accounts
            .get(&faucet_id)
            .map(|a| a.nonce)
            .unwrap_or(0);
        let fund_outputs = vec![TransparentOutput {
            to_pubkey: keypair.account_id(),
            amount_motes: JOIN_NODE_FUND_VYLT * MOTES_PER_VYLT,
            memo_tag: Some(self.tick),
        }];
        let binding = compute_pq_transparent_tx_binding(
            &faucet_id,
            faucet_nonce,
            &fund_outputs,
            DEFAULT_FEE_MOTES,
        );
        let sig = self
            .faucet
            .sign(&mut self.rng, MLDSA65_TRANSPARENT_TX_DOMAIN, &binding)
            .map_err(|e| format!("sign join funding tx: {e}"))?;
        let fund_tx = VeyTx::PqTransparent {
            from_pubkey: Box::new(self.faucet.public_key()),
            nonce: faucet_nonce,
            outputs: fund_outputs,
            fee_motes: DEFAULT_FEE_MOTES,
            signature: Box::new(sig),
        };
        let vtx = VerifiedCryptoTx::verify(fund_tx)
            .map_err(|e| format!("verify join funding tx: {e}"))?;
        self.ledger
            .apply_verified_tx(&vtx)
            .map_err(|e| format!("apply join funding tx: {e}"))?;
        self.verified_txs = self.verified_txs.saturating_add(1);

        let mut peer_candidates: Vec<usize> = self
            .nodes
            .iter()
            .filter(|n| n.alive && n.role != SimNodeRole::Wallet)
            .map(|n| n.id)
            .collect();
        if peer_candidates.is_empty() {
            peer_candidates.push(0);
        }

        let attach_count = match role {
            SimNodeRole::Wallet => 1,
            SimNodeRole::Relay | SimNodeRole::Validator => 3.min(peer_candidates.len()),
        };

        let start = (self.next_rng_u64() as usize) % peer_candidates.len();
        let mut attached_to = Vec::with_capacity(attach_count);
        for offset in 0..attach_count {
            let p = peer_candidates[(start + offset) % peer_candidates.len()];
            self.links.push((p.min(idx), p.max(idx)));
            attached_to.push(p);
        }
        self.links.sort_unstable();
        self.links.dedup();

        self.node_idx_by_addr.insert(addr, idx);
        if role == SimNodeRole::Validator {
            self.validator_idx_by_id.insert(keypair.validator_id(), idx);
        }

        self.nodes.push(NodeState {
            id: idx,
            label: label.clone(),
            role,
            alive: true,
            slashed: false,
            in_committee: false,
            joined_tick: self.tick,
            addr,
            keypair,
            kem,
            stark_sk,
            router,
            x,
            y,
            z,
            proposed_headers: 0,
            missed_rounds: 0,
            rx_packets: 0,
            dropped_packets: 0,
        });

        for p in attached_to {
            let _ = self.transmit_hop(
                p,
                idx,
                PacketKind::NodeJoin,
                JOIN_NODE_FUND_VYLT,
                format!("join:{label}"),
            );
        }

        let note = if role == SimNodeRole::Validator {
            format!(
                "Joined validator {label} funded {JOIN_NODE_FUND_VYLT} VYLT (joins epoch {})",
                self.epoch + 1
            )
        } else {
            format!("Joined {role:?} {label} funded {JOIN_NODE_FUND_VYLT} VYLT")
        };
        self.push_log("join", note);
        Ok(idx)
    }

    pub fn send_custom_tx(
        &mut self,
        from_node: usize,
        to_node: usize,
        amount_vylt: u64,
    ) -> Result<(), String> {
        let count = self.nodes.len();
        if from_node >= count || to_node >= count {
            return Err(String::from("node index out of bounds"));
        }
        if !self.nodes[from_node].alive {
            return Err(format!("{} is offline", self.nodes[from_node].label));
        }
        let amount_vylt = amount_vylt.clamp(1, 500_000);
        let amount_motes = amount_vylt * MOTES_PER_VYLT;
        let tx = self.build_pq_tx_with_motes(from_node, to_node, amount_motes)?;
        let tx_digest = tx
            .binding_digest()
            .unwrap_or_else(|| hash32(b"veylith.sim.custom", &[&self.tick.to_le_bytes()]));
        let vtx = VerifiedCryptoTx::verify(tx).map_err(|e| format!("{e}"))?;
        match self.ledger.apply_verified_tx(&vtx) {
            Ok(()) => {
                self.verified_txs = self.verified_txs.saturating_add(1);
                self.push_pending_tx(tx_digest);
                let label = format!("{amount_vylt}V");
                self.route_tx_via_dandelion(from_node, tx_digest, amount_vylt, &label);
                self.push_log(
                    "info",
                    format!(
                        "Sent {amount_vylt} VYLT: {} -> {}",
                        self.nodes[from_node].label, self.nodes[to_node].label
                    ),
                );
                Ok(())
            }
            Err(err) => {
                self.rejected_txs = self.rejected_txs.saturating_add(1);
                self.push_log("reject", format!("Custom tx rejected: {err}"));
                Err(format!("{err}"))
            }
        }
    }

    pub fn shield_pq_vylt(&mut self, node_id: usize, amount_vylt: u64) -> Result<(), String> {
        let amount_vylt = amount_vylt.clamp(1, 50_000);
        let node = self
            .nodes
            .get(node_id)
            .ok_or_else(|| format!("unknown node {node_id}"))?;
        if !node.alive {
            return Err(format!("{} is offline", node.label));
        }
        let sender_id = node.account_id();
        let owner_pk = derive_owner_pk(node.stark_sk);
        let kem_pk = node.kem.public_key();
        let sender_label = node.label.clone();

        let shield_motes = amount_vylt * MOTES_PER_VYLT;
        let transparent_in_motes = shield_motes + DEFAULT_FEE_MOTES;
        let nonce = self
            .ledger
            .transparent_accounts
            .get(&sender_id)
            .map(|a| a.nonce)
            .unwrap_or(0);
        let anchor_root = self.ledger.pq_note_tree.root();
        let rho = self.next_note_rho;
        let rcm = self.next_note_rho.wrapping_add(777);
        self.next_note_rho = self.next_note_rho.saturating_add(1);

        let cm = compute_note_commitment(owner_pk, shield_motes, 0, rho, rcm);
        let (kem_ct, memo) = encrypt_pq_note_memo(
            &mut self.rng,
            &kem_pk,
            &cm,
            shield_motes,
            [rho, rcm, 0, 0],
            "viz-pq-shield",
        )
        .map_err(|e| format!("encrypt pq memo: {e}"))?;
        let out = PqShieldedOutput {
            note_commitment: cm,
            kem_ct,
            memo,
        };
        let outputs = vec![out];
        let s_bind = compute_pq_shield_tx_binding(
            &anchor_root,
            &sender_id,
            nonce,
            transparent_in_motes,
            &outputs,
            DEFAULT_FEE_MOTES,
        );
        let t0 = Instant::now();
        let proof = prove_note_v2_transfer(
            &[],
            &[NoteV2OutputWitness {
                owner_pk,
                value: shield_motes,
                rho,
                rcm,
            }],
            anchor_root,
            transparent_in_motes,
            0,
            DEFAULT_FEE_MOTES,
            bytes32_to_fcmp_digest(&s_bind),
        )
        .map_err(|e| format!("prove VeyNote v2 STARK: {e}"))?;
        let prove_ms = t0.elapsed().as_millis();

        let sig = self.nodes[node_id]
            .keypair
            .sign(&mut self.rng, MLDSA65_SHIELD_TX_DOMAIN, &s_bind)
            .map_err(|e| format!("sign PqShield: {e}"))?;
        let tx = VeyTx::PqShield {
            anchor_root,
            from_pubkey: Box::new(self.nodes[node_id].keypair.public_key()),
            nonce,
            transparent_in_motes,
            outputs,
            fee_motes: DEFAULT_FEE_MOTES,
            proof: Box::new(proof),
            signature: Box::new(sig),
        };
        let tx_digest = tx
            .binding_digest()
            .unwrap_or_else(|| hash32(b"veylith.sim.shield", &[&self.tick.to_le_bytes()]));
        let vtx = VerifiedCryptoTx::verify(tx).map_err(|e| format!("verify PqShield: {e}"))?;
        self.ledger
            .apply_verified_tx(&vtx)
            .map_err(|e| format!("apply PqShield: {e}"))?;
        self.verified_txs = self.verified_txs.saturating_add(1);
        self.push_pending_tx(tx_digest);

        for dst in self.link_neighbors(node_id) {
            let _ = self.transmit_hop(
                node_id,
                dst,
                PacketKind::StarkShield,
                amount_vylt,
                format!("stark:{amount_vylt}V"),
            );
        }
        self.push_log(
            "commit",
            format!(
                "VeyNote v2 STARK shielded {amount_vylt} VYLT from {sender_label} (prove={prove_ms}ms)"
            ),
        );
        Ok(())
    }

    fn build_pq_tx_with_motes(
        &mut self,
        sender_idx: usize,
        recipient_idx: usize,
        amount_motes: u64,
    ) -> Result<VeyTx, String> {
        let sender_id = self.nodes[sender_idx].account_id();
        let recipient_id = self.nodes[recipient_idx].account_id();
        let nonce = self
            .ledger
            .transparent_accounts
            .get(&sender_id)
            .map(|a| a.nonce)
            .unwrap_or(0);
        let outputs = vec![TransparentOutput {
            to_pubkey: recipient_id,
            amount_motes,
            memo_tag: Some(self.tick),
        }];
        let binding =
            compute_pq_transparent_tx_binding(&sender_id, nonce, &outputs, DEFAULT_FEE_MOTES);
        let sig = self.nodes[sender_idx]
            .keypair
            .sign(&mut self.rng, MLDSA65_TRANSPARENT_TX_DOMAIN, &binding)
            .map_err(|e| format!("sign pq tx: {e}"))?;
        Ok(VeyTx::PqTransparent {
            from_pubkey: Box::new(self.nodes[sender_idx].keypair.public_key()),
            nonce,
            outputs,
            fee_motes: DEFAULT_FEE_MOTES,
            signature: Box::new(sig),
        })
    }

    fn route_tx_via_dandelion(
        &mut self,
        origin_idx: usize,
        tx_digest: [u8; 32],
        amount_vylt: u64,
        label: &str,
    ) {
        let mut cur = origin_idx;
        if self.nodes[cur].role == SimNodeRole::Wallet {
            let neighbors = self.link_neighbors(cur);
            if let Some(&gw) = neighbors.first() {
                if self.transmit_hop(
                    cur,
                    gw,
                    PacketKind::StemTx,
                    amount_vylt,
                    format!("tx:{label}"),
                ) != PacketOutcome::Delivered
                {
                    return;
                }
                cur = gw;
            }
        }

        let mut fluffed = false;
        for hop in 0..3u8 {
            let peers = self.peer_addrs_for(cur);
            let action = if hop == 0 {
                self.nodes[cur]
                    .router
                    .origin_stem_relay(&tx_digest, self.epoch, &peers)
            } else {
                self.nodes[cur]
                    .router
                    .decide_stem_action(&tx_digest, self.epoch, &peers)
            };
            match action {
                RouteAction::Stem(next_addr) => {
                    if let Some(&next_idx) = self.node_idx_by_addr.get(&next_addr) {
                        let out = self.transmit_hop(
                            cur,
                            next_idx,
                            PacketKind::StemTx,
                            amount_vylt,
                            format!("stem:{label}"),
                        );
                        if out != PacketOutcome::Delivered {
                            break;
                        }
                        cur = next_idx;
                    } else {
                        fluffed = true;
                        break;
                    }
                }
                RouteAction::Fluff => {
                    fluffed = true;
                    break;
                }
            }
        }
        if fluffed {
            let neighbors = self.link_neighbors(cur);
            for dst in neighbors {
                if self.nodes[dst].role == SimNodeRole::Wallet {
                    continue;
                }
                let _ = self.transmit_hop(
                    cur,
                    dst,
                    PacketKind::FluffTx,
                    amount_vylt,
                    format!("fluff:{label}"),
                );
            }
        }
    }

    fn sign_pq_header(
        &mut self,
        node_idx: usize,
        round: u64,
        parents: Vec<[u8; 32]>,
        batch_root: [u8; 32],
    ) -> Result<DagHeader, String> {
        let val_id = self.nodes[node_idx].validator_id();
        let digest = DagHeader::compute_digest(
            DAG_HEADER_SUITE_V2_MLDSA,
            self.epoch,
            round,
            &val_id,
            &parents,
            &batch_root,
        );
        let payload = dag_header_mldsa_sign_payload(self.epoch, round, &digest);
        let sig = self.nodes[node_idx]
            .keypair
            .sign(&mut self.rng, MLDSA65_DAG_HEADER_DOMAIN, &payload)
            .map_err(|e| format!("sign dag header: {e}"))?;
        Ok(DagHeader::new_pq(
            self.epoch,
            round,
            val_id,
            parents,
            batch_root,
            self.nodes[node_idx].keypair.public_key(),
            sig,
        ))
    }

    fn rollover_epoch_if_needed(&mut self) -> Result<(), String> {
        if self.current_round < EPOCH_ROUNDS {
            return Ok(());
        }
        let next_epoch = self.epoch.saturating_add(1);
        let stake_motes = STAKE_PER_VALIDATOR_VYLT * MOTES_PER_VYLT;
        let mut committee = Vec::new();
        for node in &mut self.nodes {
            if node.role != SimNodeRole::Validator || node.slashed {
                node.in_committee = false;
                continue;
            }
            let val_id = node.validator_id();
            let pk_commit = node.keypair.public_key().pk_commitment();
            self.ledger
                .register_stake(next_epoch, EPOCH_ROUNDS, val_id, pk_commit, stake_motes)
                .map_err(|e| format!("rollover stake {}: {e}", node.label))?;
            committee.push(EpochValidator {
                burn_commitment: val_id,
                epoch_slope_root: pk_commit,
            });
            node.in_committee = true;
        }
        if committee.is_empty() {
            self.push_log(
                "warn",
                String::from("Epoch rollover blocked: zero unslashed validators"),
            );
            return Ok(());
        }
        let mut next_dag = VeyDag::new(next_epoch, EPOCH_ROUNDS, committee)
            .map_err(|e| format!("init epoch {next_epoch} VeyDag: {e}"))?;
        next_dag.enable_pq_only_mode();
        self.epoch = next_epoch;
        self.current_round = 0;
        self.stalled_ticks = 0;
        self.dag = next_dag;
        self.push_log(
            "info",
            format!(
                "Epoch rollover -> epoch {next_epoch} (committee={}, quorum={})",
                self.dag.committee.len(),
                self.dag.quorum()
            ),
        );
        Ok(())
    }

    /// Backfills missing headers for `target_round` when partitioned or offline validators catch up.
    fn propose_round_for_groups(
        &mut self,
        target_round: u64,
        batch_root: [u8; 32],
    ) -> Result<(bool, u64), String> {
        let quorum = self.dag.quorum();
        let mut proposed_any = false;
        let mut newly_committed = 0u64;

        for group in 0..=1u8 {
            let group_parents: Vec<[u8; 32]> = if target_round == 0 {
                Vec::new()
            } else {
                self.dag
                    .headers
                    .iter()
                    .filter_map(|((r, author), hdr)| {
                        if *r != target_round - 1 {
                            return None;
                        }
                        let author_idx = self.validator_idx_by_id.get(author).copied()?;
                        (self.partition_group(author_idx) == group).then_some(hdr.digest())
                    })
                    .collect()
            };

            if target_round > 0 && group_parents.len() < quorum {
                continue;
            }

            let group_validators: Vec<usize> = self
                .nodes
                .iter()
                .filter(|n| {
                    n.role == SimNodeRole::Validator
                        && n.in_committee
                        && self.partition_group(n.id) == group
                })
                .map(|n| n.id)
                .collect();

            for v_idx in group_validators {
                let val_id = self.nodes[v_idx].validator_id();
                if self.dag.headers.contains_key(&(target_round, val_id)) {
                    continue;
                }
                if !self.nodes[v_idx].alive || self.nodes[v_idx].slashed {
                    if !self.nodes[v_idx].slashed && target_round == self.current_round {
                        self.nodes[v_idx].missed_rounds =
                            self.nodes[v_idx].missed_rounds.saturating_add(1);
                    }
                    continue;
                }
                let hdr =
                    self.sign_pq_header(v_idx, target_round, group_parents.clone(), batch_root)?;
                let prev_commits = self.dag.committed_anchors.len();
                match self.dag.insert_header(hdr) {
                    Ok(None) => {
                        proposed_any = true;
                        self.nodes[v_idx].proposed_headers =
                            self.nodes[v_idx].proposed_headers.saturating_add(1);
                        let delta = self
                            .dag
                            .committed_anchors
                            .len()
                            .saturating_sub(prev_commits);
                        if delta > 0 {
                            newly_committed = newly_committed.saturating_add(delta as u64);
                            self.total_committed_anchors =
                                self.total_committed_anchors.saturating_add(delta as u64);
                        }
                        let neighbors = self.link_neighbors(v_idx);
                        for dst in neighbors {
                            if self.nodes[dst].role == SimNodeRole::Wallet {
                                continue;
                            }
                            let _ = self.transmit_hop(
                                v_idx,
                                dst,
                                PacketKind::DagHeader,
                                0,
                                format!("hdr:r{target_round}"),
                            );
                        }
                    }
                    Ok(Some(evidence)) => {
                        let _ = self.ledger.apply_tx(&evidence.slash_tx);
                        self.nodes[v_idx].slashed = true;
                        self.push_log(
                            "slash",
                            format!(
                                "VeyDag caught equivocation on {} at r={target_round}",
                                self.nodes[v_idx].label
                            ),
                        );
                    }
                    Err(err) => {
                        self.push_log(
                            "warn",
                            format!("DAG header error on {}: {err}", self.nodes[v_idx].label),
                        );
                    }
                }
            }
        }
        Ok((proposed_any, newly_committed))
    }

    fn advance_dag_round(&mut self) -> Result<(), String> {
        self.rollover_epoch_if_needed()?;
        let round = self.current_round;
        if round >= EPOCH_ROUNDS {
            return Ok(());
        }

        let batch_root = if self.pending_txs.is_empty() {
            empty_batch_root(self.epoch, round)
        } else {
            let root = compute_batch_root(&self.pending_txs);
            self.pending_txs.clear();
            root
        };

        let quorum = self.dag.quorum();
        let mut total_committed = 0u64;

        // If prior round is below quorum (for example after partition heal or node revival),
        // catch up missing headers for `round - 1` before proposing `round`.
        if round > 0 {
            let prior_count = self
                .dag
                .headers
                .keys()
                .filter(|(r, _)| *r == round - 1)
                .count();
            if prior_count < quorum {
                let (_, c) = self
                    .propose_round_for_groups(round - 1, empty_batch_root(self.epoch, round - 1))?;
                total_committed = total_committed.saturating_add(c);
            }
        }

        let (proposed_any, c_cur) = self.propose_round_for_groups(round, batch_root)?;
        total_committed = total_committed.saturating_add(c_cur);

        if total_committed > 0 {
            if let Some(last) = self.dag.committed_anchors.last() {
                let hist_len = self.dag.ordered_causal_history(last.digest).len();
                self.push_log(
                    "commit",
                    format!(
                        "Committed {total_committed} anchor(s) at r={} (causal_history={hist_len})",
                        last.round
                    ),
                );
            }
        }

        if proposed_any || round == 0 {
            self.stalled_ticks = 0;
            self.current_round = self.current_round.saturating_add(1);
        } else {
            self.stalled_ticks = self.stalled_ticks.saturating_add(1);
            if self.stalled_ticks == 1 || self.stalled_ticks.is_multiple_of(4) {
                self.push_log(
                    "warn",
                    format!("Round {round} stalled: no partition meets quorum ({quorum})"),
                );
            }
        }
        Ok(())
    }

    fn run_chaos_director(&mut self) -> Result<(), String> {
        if let Some(heal_at) = self.chaos_heal_tick {
            if self.tick >= heal_at {
                self.chaos_heal_tick = None;
                if self.partition_mode != PartitionMode::None {
                    self.partition_mode = PartitionMode::None;
                    self.push_log(
                        "info",
                        String::from("Chaos director healed network partition"),
                    );
                }
            }
        }
        if let Some(restore_at) = self.chaos_restore_drop_tick {
            if self.tick >= restore_at {
                self.chaos_restore_drop_tick = None;
                if self.drop_rate_bps > 0 {
                    self.drop_rate_bps = 0;
                    self.push_log(
                        "info",
                        String::from("Chaos director cleared packet loss burst"),
                    );
                }
            }
        }
        if let Some((revive_at, nid)) = self.chaos_revive_node {
            if self.tick >= revive_at {
                self.chaos_revive_node = None;
                if let Some(node) = self.nodes.get_mut(nid) {
                    if !node.slashed && !node.alive {
                        node.alive = true;
                        let lbl = node.label.clone();
                        self.push_log("info", format!("Chaos director revived node {lbl}"));
                    }
                }
            }
        }

        let wave = if self.stress_mode {
            match (self.tick / 4) % 4 {
                0 => 48,
                1 => 72,
                2 => 64,
                _ => 96,
            }
        } else {
            match (self.tick / 5) % 4 {
                0 => 7,
                1 => 14,
                2 => 9,
                _ => 18,
            }
        };
        if !self.auto_chaos {
            if self.stress_mode {
                self.tx_per_tick = wave;
            }
            return Ok(());
        }
        self.tx_per_tick = wave;

        if self.nodes.len() < MAX_CLUSTER_NODES && self.tick.is_multiple_of(3) && self.tick > 0 {
            let val_count = self
                .nodes
                .iter()
                .filter(|n| n.role == SimNodeRole::Validator)
                .count();
            let relay_count = self
                .nodes
                .iter()
                .filter(|n| n.role == SimNodeRole::Relay)
                .count();
            let roll = self.next_rng_u64() % 10;
            let role = if roll < 6 {
                SimNodeRole::Wallet
            } else if roll < 9 && val_count < MAX_VALIDATORS {
                SimNodeRole::Validator
            } else if relay_count < MAX_RELAYS {
                SimNodeRole::Relay
            } else {
                SimNodeRole::Wallet
            };
            let _ = self.join_node(role);
        }

        if self.tick.is_multiple_of(16) && self.tick > 0 {
            let kinds = [
                BadTxKind::BadSignature,
                BadTxKind::NonceReplay,
                BadTxKind::InsufficientBalance,
                BadTxKind::TurnstileUnderflow,
                BadTxKind::ClassicalSunset,
            ];
            let kind = kinds[(self.next_rng_u64() as usize) % kinds.len()];
            let target = (self.next_rng_u64() as usize) % self.nodes.len();
            let _ = self.inject_bad_tx(kind, Some(target));
        }

        // Periodically execute a real VeyNote v2 STARK shield from a live node.
        if self.tick > 0 && self.tick.is_multiple_of(29) {
            let live_ids: Vec<usize> = self
                .nodes
                .iter()
                .filter(|n| n.alive)
                .map(|n| n.id)
                .collect();
            if !live_ids.is_empty() {
                let pick = live_ids[(self.next_rng_u64() as usize) % live_ids.len()];
                let _ = self.shield_pq_vylt(pick, 2_500);
            }
        }

        // Top up any active node whose balance falls below 10,000 VYLT.
        if self.tick.is_multiple_of(10) {
            let low_node = self
                .nodes
                .iter()
                .find(|n| {
                    n.alive
                        && self
                            .ledger
                            .transparent_accounts
                            .get(&n.account_id())
                            .map(|a| a.balance_motes < 10_000 * MOTES_PER_VYLT)
                            .unwrap_or(true)
                })
                .map(|n| n.id);
            if let Some(nid) = low_node {
                let _ = self.faucet_drip_node(nid, 250_000);
            }
        }

        let phase = self.tick % 24;
        if phase == 7 && self.drop_rate_bps == 0 {
            self.drop_rate_bps = 2_500;
            self.chaos_restore_drop_tick = Some(self.tick + 4);
            self.push_log(
                "warn",
                String::from("Transient link degradation: 25% packet loss"),
            );
        } else if phase == 11 && self.chaos_revive_node.is_none() {
            let live_candidates: Vec<usize> = self
                .nodes
                .iter()
                .filter(|n| n.alive && !n.slashed && n.id > 0)
                .map(|n| n.id)
                .collect();
            if !live_candidates.is_empty() {
                let target =
                    live_candidates[(self.next_rng_u64() as usize) % live_candidates.len()];
                self.nodes[target].alive = false;
                let lbl = self.nodes[target].label.clone();
                self.chaos_revive_node = Some((self.tick + 4, target));
                self.push_log("warn", format!("Adversarial fault killed node {lbl}"));
            }
        } else if phase == 16 && self.partition_mode == PartitionMode::None {
            let mode = if self.next_rng_u64().is_multiple_of(2) {
                PartitionMode::SplitHalf
            } else {
                PartitionMode::IsolateMinority
            };
            self.partition_mode = mode;
            self.chaos_heal_tick = Some(self.tick + 4);
            self.push_log("warn", format!("Network partition injected -> {mode:?}"));
        } else if self.tick == 21 || (self.tick > 24 && self.tick.is_multiple_of(34)) {
            let committee_live: Vec<usize> = self
                .nodes
                .iter()
                .filter(|n| {
                    n.role == SimNodeRole::Validator && n.in_committee && n.alive && !n.slashed
                })
                .map(|n| n.id)
                .collect();
            // Keep at least 4 active committee validators so auto_chaos does not permanently shrink BFT quorum.
            if committee_live.len() >= 5 && committee_live.len() > self.dag.quorum() {
                let target = committee_live[(self.next_rng_u64() as usize) % committee_live.len()];
                let _ = self.equivocate_node(target);
                if self.nodes.len() < MAX_CLUSTER_NODES {
                    let _ = self.join_node(SimNodeRole::Validator);
                }
            }
        }
        Ok(())
    }

    pub fn step_tick(&mut self) -> Result<(), String> {
        self.tick = self.tick.saturating_add(1);
        let prev_deliv = self.delivered_packets;
        let prev_drop = self.dropped_packets;
        let prev_rej = self.rejected_txs;

        self.run_chaos_director()?;

        let node_count = self.nodes.len();
        let tx_count = usize::from(self.tx_per_tick);
        let mut nonce_offsets: HashMap<usize, u64> = HashMap::new();
        let mut meta = Vec::with_capacity(tx_count);
        let mut raw_txs = Vec::with_capacity(tx_count);

        for i in 0..tx_count {
            let sender = ((self.tick as usize) * 3 + i) % node_count;
            let recipient = (sender + 3 + (i % 4)) % node_count;
            if !self.nodes[sender].alive {
                continue;
            }
            let sender_id = self.nodes[sender].account_id();
            let base_nonce = self
                .ledger
                .transparent_accounts
                .get(&sender_id)
                .map(|a| a.nonce)
                .unwrap_or(0);
            let offset = nonce_offsets.entry(sender).or_insert(0);
            let nonce = base_nonce + *offset;
            *offset += 1;

            let amount_vylt = 100 + ((self.next_rng_u64() % 25) * 200);
            let outputs = vec![TransparentOutput {
                to_pubkey: self.nodes[recipient].account_id(),
                amount_motes: amount_vylt * MOTES_PER_VYLT,
                memo_tag: Some(self.tick),
            }];
            let binding =
                compute_pq_transparent_tx_binding(&sender_id, nonce, &outputs, DEFAULT_FEE_MOTES);
            let sig = self.nodes[sender]
                .keypair
                .sign(&mut self.rng, MLDSA65_TRANSPARENT_TX_DOMAIN, &binding)
                .map_err(|e| format!("sign pq tx: {e}"))?;
            let tx = VeyTx::PqTransparent {
                from_pubkey: Box::new(self.nodes[sender].keypair.public_key()),
                nonce,
                outputs,
                fee_motes: DEFAULT_FEE_MOTES,
                signature: Box::new(sig),
            };
            let tx_digest = tx
                .binding_digest()
                .unwrap_or_else(|| hash32(b"veylith.sim.tx", &[&self.tick.to_le_bytes()]));
            meta.push((sender, amount_vylt, tx_digest));
            raw_txs.push(tx);
        }

        let t_exec = Instant::now();
        let verified_results = if raw_txs.len() >= 16 {
            VerifiedCryptoTx::verify_batch_parallel(raw_txs)
        } else {
            raw_txs.into_iter().map(VerifiedCryptoTx::verify).collect()
        };

        let mut tick_verified = 0u64;
        let mut verified_routes = Vec::with_capacity(meta.len());
        for (res, (sender, amount_vylt, tx_digest)) in verified_results.into_iter().zip(meta) {
            let vtx = res.map_err(|e| format!("verify generated pq tx: {e}"))?;
            match self.ledger.apply_verified_tx(&vtx) {
                Ok(()) => {
                    tick_verified = tick_verified.saturating_add(1);
                    self.verified_txs = self.verified_txs.saturating_add(1);
                    self.push_pending_tx(tx_digest);
                    verified_routes.push((sender, tx_digest, amount_vylt));
                }
                Err(err) => {
                    self.rejected_txs = self.rejected_txs.saturating_add(1);
                    self.push_log("warn", format!("Generated tx rejected: {err}"));
                }
            }
        }
        let exec_elapsed = t_exec.elapsed();

        let route_stride = (verified_routes.len() / 24).max(1);
        for (idx, (sender, tx_digest, amount_vylt)) in verified_routes.into_iter().enumerate() {
            if idx % route_stride == 0 {
                let short = format!("{amount_vylt}V");
                self.route_tx_via_dandelion(sender, tx_digest, amount_vylt, &short);
            }
        }

        if self.tick.is_multiple_of(2) {
            self.advance_dag_round()?;
        }

        if tick_verified > 0 {
            let secs = exec_elapsed.as_secs_f64().max(1e-6);
            self.last_measured_tps = ((tick_verified as f64) / secs).round() as u64;
            self.last_verify_us =
                (exec_elapsed.as_micros() / u128::from(tick_verified)).max(1) as u64;
        } else {
            self.last_measured_tps = 0;
        }

        if self.tps_history.len() >= MAX_TPS_HISTORY {
            self.tps_history.pop_front();
        }
        self.tps_history.push_back(TpsSample {
            tick: self.tick,
            measured_tps: self.last_measured_tps,
            delivered_pkts: self.delivered_packets.saturating_sub(prev_deliv),
            dropped_pkts: self.dropped_packets.saturating_sub(prev_drop),
            rejected_txs: self.rejected_txs.saturating_sub(prev_rej),
        });
        Ok(())
    }

    pub fn run_burst(&mut self, count: u16) -> Result<u64, String> {
        let count = usize::from(count.clamp(1, 2_000));
        self.tick = self.tick.saturating_add(1);
        let prev_deliv = self.delivered_packets;
        let prev_drop = self.dropped_packets;
        let prev_rej = self.rejected_txs;
        let node_count = self.nodes.len();

        let mut built_meta = Vec::with_capacity(count);
        let mut raw_txs = Vec::with_capacity(count);
        for i in 0..count {
            let sender = i % node_count;
            if !self.nodes[sender].alive {
                continue;
            }
            let recipient = (sender + 1) % node_count;
            let sender_id = self.nodes[sender].account_id();
            let base_nonce = self
                .ledger
                .transparent_accounts
                .get(&sender_id)
                .map(|a| a.nonce)
                .unwrap_or(0);
            let pending_for_sender = built_meta.iter().filter(|(s, _)| *s == sender).count() as u64;
            let nonce = base_nonce + pending_for_sender;
            let outputs = vec![TransparentOutput {
                to_pubkey: self.nodes[recipient].account_id(),
                amount_motes: 1_000 * MOTES_PER_VYLT,
                memo_tag: None,
            }];
            let binding =
                compute_pq_transparent_tx_binding(&sender_id, nonce, &outputs, DEFAULT_FEE_MOTES);
            let sig = self.nodes[sender]
                .keypair
                .sign(&mut self.rng, MLDSA65_TRANSPARENT_TX_DOMAIN, &binding)
                .map_err(|e| format!("sign burst tx: {e}"))?;
            let tx = VeyTx::PqTransparent {
                from_pubkey: Box::new(self.nodes[sender].keypair.public_key()),
                nonce,
                outputs,
                fee_motes: DEFAULT_FEE_MOTES,
                signature: Box::new(sig),
            };
            let digest = tx
                .binding_digest()
                .unwrap_or_else(|| hash32(b"veylith.sim.burst", &[&(i as u64).to_le_bytes()]));
            built_meta.push((sender, digest));
            raw_txs.push(tx);
        }

        let t0 = Instant::now();
        let verified = VerifiedCryptoTx::verify_batch_parallel(raw_txs);
        let mut applied = 0u64;
        let mut burst_hops = Vec::new();
        for (idx, (res, (sender, digest))) in verified.into_iter().zip(built_meta).enumerate() {
            if let Ok(vtx) = res {
                if self.ledger.apply_verified_tx(&vtx).is_ok() {
                    applied = applied.saturating_add(1);
                    self.verified_txs = self.verified_txs.saturating_add(1);
                    self.push_pending_tx(digest);
                    if idx % 20 == 0 {
                        burst_hops.push((idx, sender));
                    }
                }
            }
        }
        let elapsed = t0.elapsed();
        for (idx, sender) in burst_hops {
            let dst = (sender + 1) % node_count;
            let _ = self.transmit_hop(
                sender,
                dst,
                PacketKind::FluffTx,
                1_000,
                format!("burst:{idx}"),
            );
        }
        let secs = elapsed.as_secs_f64().max(1e-6);
        let tps = ((applied as f64) / secs).round() as u64;
        self.last_measured_tps = tps;
        if applied > 0 {
            self.last_verify_us = (elapsed.as_micros() / u128::from(applied)) as u64;
        }
        self.advance_dag_round()?;

        if self.tps_history.len() >= MAX_TPS_HISTORY {
            self.tps_history.pop_front();
        }
        self.tps_history.push_back(TpsSample {
            tick: self.tick,
            measured_tps: tps,
            delivered_pkts: self.delivered_packets.saturating_sub(prev_deliv),
            dropped_pkts: self.dropped_packets.saturating_sub(prev_drop),
            rejected_txs: self.rejected_txs.saturating_sub(prev_rej),
        });
        self.push_log(
            "info",
            format!("Burst applied {applied} ML-DSA-65 txs in {elapsed:?} ({tps} tx/s)"),
        );
        Ok(tps)
    }

    pub fn run_spam_attack(&mut self, count: u16) -> Result<(), String> {
        let bad_count = (count / 5).clamp(3, 18);
        let good_count = count.saturating_sub(bad_count).clamp(20, 200);
        let _ = self.run_burst(good_count)?;
        let kinds = [
            BadTxKind::BadSignature,
            BadTxKind::NonceReplay,
            BadTxKind::InsufficientBalance,
            BadTxKind::TurnstileUnderflow,
            BadTxKind::ClassicalSunset,
        ];
        for i in 0..bad_count {
            let kind = kinds[(i as usize) % kinds.len()];
            let target = (i as usize) % self.nodes.len();
            let _ = self.inject_bad_tx(kind, Some(target));
        }
        self.push_log(
            "warn",
            format!("Spam flood: {good_count} valid + {bad_count} invalid vectors"),
        );
        Ok(())
    }

    pub fn equivocate_node(&mut self, node_id: usize) -> Result<(), String> {
        let node = self
            .nodes
            .get(node_id)
            .ok_or_else(|| format!("unknown node {node_id}"))?;
        if node.role != SimNodeRole::Validator || !node.in_committee {
            return Err(format!(
                "{} is not an active epoch committee validator",
                node.label
            ));
        }
        if node.slashed {
            return Err(format!("{} is already slashed", node.label));
        }
        self.nodes[node_id].alive = true;
        let quorum = self.dag.quorum();
        let mut target_round = self.current_round.min(EPOCH_ROUNDS.saturating_sub(1));
        while target_round > 0 {
            let parent_cnt = self
                .dag
                .headers
                .iter()
                .filter(|((r, _), _)| *r == target_round - 1)
                .count();
            if parent_cnt >= quorum {
                break;
            }
            target_round -= 1;
        }
        let parents: Vec<[u8; 32]> = if target_round == 0 {
            Vec::new()
        } else {
            self.dag
                .headers
                .iter()
                .filter_map(|((r, _), h)| (*r == target_round - 1).then_some(h.digest()))
                .take(quorum)
                .collect()
        };

        let val_id = self.nodes[node_id].validator_id();
        if !self.dag.headers.contains_key(&(target_round, val_id)) {
            let h1 = self.sign_pq_header(node_id, target_round, parents.clone(), [0xA1; 32])?;
            let _ = self.dag.insert_header(h1);
        }
        let h2 = self.sign_pq_header(node_id, target_round, parents, [0xE2; 32])?;
        match self.dag.insert_header(h2) {
            Ok(Some(evidence)) => {
                self.ledger
                    .apply_tx(&evidence.slash_tx)
                    .map_err(|e| format!("apply PqSlash: {e}"))?;
                self.nodes[node_id].slashed = true;
                for dst in self.link_neighbors(node_id) {
                    let _ = self.transmit_hop(
                        node_id,
                        dst,
                        PacketKind::SlashEvidence,
                        STAKE_PER_VALIDATOR_VYLT,
                        format!("slash:{}", self.nodes[node_id].label),
                    );
                }
                self.push_log(
                    "slash",
                    format!(
                        "Double-sign on {} caught at r={target_round}: burned {} VYLT",
                        self.nodes[node_id].label,
                        self.ledger.total_slashed_motes / MOTES_PER_VYLT
                    ),
                );
                Ok(())
            }
            Ok(None) => Err(String::from("equivocation did not trigger SlashEvidence")),
            Err(e) => Err(format!("equivocation rejected before catch: {e}")),
        }
    }

    pub fn inject_bad_tx(&mut self, kind: BadTxKind, target_node: Option<usize>) -> String {
        let node_count = self.nodes.len();
        let sender = target_node.filter(|&id| id < node_count).unwrap_or(0);
        let recipient = (sender + 1) % node_count;
        let sender_id = self.nodes[sender].account_id();
        let recipient_id = self.nodes[recipient].account_id();
        let current_nonce = self
            .ledger
            .transparent_accounts
            .get(&sender_id)
            .map(|a| a.nonce)
            .unwrap_or(0);

        let err_msg = match kind {
            BadTxKind::BadSignature => {
                let outputs = vec![TransparentOutput {
                    to_pubkey: recipient_id,
                    amount_motes: 5_000,
                    memo_tag: Some(1),
                }];
                let binding = compute_pq_transparent_tx_binding(
                    &sender_id,
                    current_nonce,
                    &outputs,
                    DEFAULT_FEE_MOTES,
                );
                let wrong_signer = (sender + 1) % node_count;
                match self.nodes[wrong_signer].keypair.sign(
                    &mut self.rng,
                    MLDSA65_TRANSPARENT_TX_DOMAIN,
                    &binding,
                ) {
                    Ok(sig) => {
                        let tx = VeyTx::PqTransparent {
                            from_pubkey: Box::new(self.nodes[sender].keypair.public_key()),
                            nonce: current_nonce,
                            outputs,
                            fee_motes: DEFAULT_FEE_MOTES,
                            signature: Box::new(sig),
                        };
                        match VerifiedCryptoTx::verify(tx) {
                            Err(e) => format!("{e}"),
                            Ok(_) => String::from("unexpected verification pass"),
                        }
                    }
                    Err(e) => format!("sign error: {e}"),
                }
            }
            BadTxKind::NonceReplay => {
                let stale_nonce = current_nonce.saturating_sub(1);
                let outputs = vec![TransparentOutput {
                    to_pubkey: recipient_id,
                    amount_motes: 5_000,
                    memo_tag: Some(2),
                }];
                let binding = compute_pq_transparent_tx_binding(
                    &sender_id,
                    stale_nonce,
                    &outputs,
                    DEFAULT_FEE_MOTES,
                );
                match self.nodes[sender].keypair.sign(
                    &mut self.rng,
                    MLDSA65_TRANSPARENT_TX_DOMAIN,
                    &binding,
                ) {
                    Ok(sig) => {
                        let tx = VeyTx::PqTransparent {
                            from_pubkey: Box::new(self.nodes[sender].keypair.public_key()),
                            nonce: stale_nonce,
                            outputs,
                            fee_motes: DEFAULT_FEE_MOTES,
                            signature: Box::new(sig),
                        };
                        match self.ledger.apply_tx(&tx) {
                            Err(e) => format!("{e}"),
                            Ok(()) => String::from("unexpected replay pass"),
                        }
                    }
                    Err(e) => format!("sign error: {e}"),
                }
            }
            BadTxKind::InsufficientBalance => {
                let over_amount = u64::MAX / 4;
                let outputs = vec![TransparentOutput {
                    to_pubkey: recipient_id,
                    amount_motes: over_amount,
                    memo_tag: Some(3),
                }];
                let binding = compute_pq_transparent_tx_binding(
                    &sender_id,
                    current_nonce,
                    &outputs,
                    DEFAULT_FEE_MOTES,
                );
                match self.nodes[sender].keypair.sign(
                    &mut self.rng,
                    MLDSA65_TRANSPARENT_TX_DOMAIN,
                    &binding,
                ) {
                    Ok(sig) => {
                        let tx = VeyTx::PqTransparent {
                            from_pubkey: Box::new(self.nodes[sender].keypair.public_key()),
                            nonce: current_nonce,
                            outputs,
                            fee_motes: DEFAULT_FEE_MOTES,
                            signature: Box::new(sig),
                        };
                        match self.ledger.apply_tx(&tx) {
                            Err(e) => format!("{e}"),
                            Ok(()) => String::from("unexpected overdraft pass"),
                        }
                    }
                    Err(e) => format!("sign error: {e}"),
                }
            }
            BadTxKind::TurnstileUnderflow => {
                let anchor_root = self.ledger.pq_note_tree.root();
                let over_pool = self
                    .ledger
                    .pq_shielded_pool_motes
                    .saturating_add(MOTES_PER_VYLT);
                let tx = VeyTx::PqUnshield {
                    anchor_root,
                    shielded_change: Vec::new(),
                    transparent_outputs: vec![TransparentOutput {
                        to_pubkey: recipient_id,
                        amount_motes: over_pool,
                        memo_tag: None,
                    }],
                    fee_motes: DEFAULT_FEE_MOTES,
                    proof: Box::new(NoteV2TransferProof {
                        public_inputs: NoteV2PublicInputs {
                            fcmp_root: anchor_root,
                            init_nf_digest: [0u64; 4],
                            final_nf_digest: [0u64; 4],
                            init_out_digest: [0u64; 4],
                            final_out_digest: [0u64; 4],
                            transparent_in_motes: 0,
                            transparent_out_motes: over_pool,
                            fee_motes: DEFAULT_FEE_MOTES,
                            spend_count: 1,
                            output_count: 0,
                            tx_binding_digest: [0u64; 4],
                            trace_rows: 128,
                        },
                        nullifiers: vec![[1u64; 4]],
                        output_commitments: Vec::new(),
                        proof_json: vec![0xDE, 0xAD],
                    }),
                };
                match self.ledger.apply_tx(&tx) {
                    Err(e) => format!("{e}"),
                    Ok(()) => String::from("unexpected turnstile pass"),
                }
            }
            BadTxKind::ClassicalSunset => {
                let tx = VeyTx::Transparent {
                    from_pubkey: [1u8; 32],
                    nonce: 0,
                    outputs: vec![TransparentOutput {
                        to_pubkey: [2u8; 32],
                        amount_motes: 1_000,
                        memo_tag: None,
                    }],
                    fee_motes: DEFAULT_FEE_MOTES,
                    sig_r: [3u8; 32],
                    sig_s: [4u8; 32],
                };
                match self.ledger.apply_tx(&tx) {
                    Err(e) => format!("{e}"),
                    Ok(()) => String::from("unexpected classical pass"),
                }
            }
        };

        self.rejected_txs = self.rejected_txs.saturating_add(1);
        let id = self.next_packet_id;
        self.next_packet_id = self.next_packet_id.saturating_add(1);
        self.push_packet(SimPacketEvent {
            id,
            tick: self.tick,
            from: recipient,
            to: sender,
            kind: PacketKind::RejectedTx,
            outcome: PacketOutcome::RejectedInvalid,
            amount_vylt: 0,
            label: err_msg.clone(),
        });
        self.push_log(
            "reject",
            format!(
                "Rejected {kind:?} at {}: {err_msg}",
                self.nodes[sender].label
            ),
        );
        err_msg
    }

    pub fn apply_control(&mut self, req: SimControlRequest) -> Result<(), String> {
        match req {
            SimControlRequest::SetParams {
                drop_rate_bps,
                tx_per_tick,
                partition_mode,
                auto_chaos,
                stress_mode,
            } => {
                if let Some(d) = drop_rate_bps {
                    self.drop_rate_bps = d.min(9_500);
                    self.chaos_restore_drop_tick = None;
                }
                if let Some(t) = tx_per_tick {
                    self.tx_per_tick = t.min(100);
                }
                if let Some(p) = partition_mode {
                    self.partition_mode = p;
                    self.chaos_heal_tick = None;
                    self.push_log("warn", format!("Partition mode -> {p:?}"));
                }
                if let Some(ac) = auto_chaos {
                    self.auto_chaos = ac;
                    self.push_log(
                        "info",
                        format!("Auto chaos -> {}", if ac { "ON" } else { "OFF" }),
                    );
                }
                if let Some(st) = stress_mode {
                    self.stress_mode = st;
                    self.push_log(
                        "warn",
                        format!("Stress mode -> {}", if st { "ON" } else { "OFF" }),
                    );
                }
                Ok(())
            }
            SimControlRequest::KillNode { node_id } => {
                let node = self
                    .nodes
                    .get_mut(node_id)
                    .ok_or_else(|| format!("unknown node_id {node_id}"))?;
                node.alive = false;
                let label = node.label.clone();
                self.push_log("warn", format!("Killed node {label}"));
                Ok(())
            }
            SimControlRequest::ReviveNode { node_id } => {
                let node = self
                    .nodes
                    .get_mut(node_id)
                    .ok_or_else(|| format!("unknown node_id {node_id}"))?;
                if node.slashed {
                    return Err(format!("{} is slashed and cannot rejoin", node.label));
                }
                node.alive = true;
                let label = node.label.clone();
                self.push_log("info", format!("Revived node {label}"));
                Ok(())
            }
            SimControlRequest::EquivocateNode { node_id } => self.equivocate_node(node_id),
            SimControlRequest::JoinNode { role } => {
                let _ = self.join_node(role)?;
                Ok(())
            }
            SimControlRequest::SendTx {
                from_node,
                to_node,
                amount_vylt,
            } => self.send_custom_tx(from_node, to_node, amount_vylt),
            SimControlRequest::FaucetDrip {
                node_id,
                amount_vylt,
            } => self.faucet_drip_node(node_id, amount_vylt),
            SimControlRequest::ShieldPq {
                node_id,
                amount_vylt,
            } => self.shield_pq_vylt(node_id, amount_vylt),
            SimControlRequest::SpamAttack { count } => self.run_spam_attack(count),
            SimControlRequest::InjectBadTx { kind, target_node } => {
                let _ = self.inject_bad_tx(kind, target_node);
                Ok(())
            }
            SimControlRequest::Burst { count } => {
                let _ = self.run_burst(count)?;
                Ok(())
            }
            SimControlRequest::Reset { seed } => {
                let next_seed = seed.unwrap_or(self.seed);
                *self = Self::new(next_seed)?;
                Ok(())
            }
        }
    }

    pub fn snapshot(&self) -> SimSnapshot {
        self.snapshot_since(0)
    }

    pub fn snapshot_since(&self, since_pkt: u64) -> SimSnapshot {
        let mut nodes = Vec::with_capacity(self.nodes.len());
        for n in &self.nodes {
            let acct = self
                .ledger
                .transparent_accounts
                .get(&n.account_id())
                .copied()
                .unwrap_or_default();
            let stake_vylt = if n.role == SimNodeRole::Validator && n.in_committee && !n.slashed {
                STAKE_PER_VALIDATOR_VYLT
            } else {
                0
            };
            let total_rounds = n.proposed_headers + n.missed_rounds;
            let liveness_pct = (n.proposed_headers * 100)
                .checked_div(total_rounds)
                .unwrap_or(100);
            nodes.push(SimNodeView {
                id: n.id,
                label: n.label.clone(),
                role: n.role,
                status: n.status(),
                in_committee: n.in_committee,
                joined_tick: n.joined_tick,
                partition_group: self.partition_group(n.id),
                x: n.x,
                y: n.y,
                z: n.z,
                validator_short: format!(
                    "{:02x}{:02x}{:02x}{:02x}",
                    n.validator_id()[0],
                    n.validator_id()[1],
                    n.validator_id()[2],
                    n.validator_id()[3]
                ),
                stake_vylt,
                balance_vylt: acct.balance_motes / MOTES_PER_VYLT,
                nonce: acct.nonce,
                proposed_headers: n.proposed_headers,
                missed_rounds: n.missed_rounds,
                liveness_pct,
                rx_packets: n.rx_packets,
                dropped_packets: n.dropped_packets,
            });
        }

        let mut active_stem_edges = HashSet::new();
        for p in self.recent_packets.iter().rev().take(28) {
            if p.kind == PacketKind::StemTx && p.outcome == PacketOutcome::Delivered {
                active_stem_edges.insert((p.from.min(p.to), p.from.max(p.to)));
            }
        }
        let links = self
            .links
            .iter()
            .map(|&(a, b)| SimLinkView {
                a,
                b,
                severed: self.partition_group(a) != self.partition_group(b),
                stem_active: active_stem_edges.contains(&(a, b)),
            })
            .collect();

        let mut dag_rows = Vec::new();
        let mut row_by_validator = HashMap::new();
        for n in &self.nodes {
            if n.role == SimNodeRole::Validator && n.in_committee {
                let row_idx = dag_rows.len();
                row_by_validator.insert(n.id, row_idx);
                dag_rows.push(DagRowView {
                    validator_id: n.id,
                    label: n.label.clone(),
                    slashed: n.slashed,
                });
            }
        }

        let min_round = self.current_round.saturating_sub(MAX_VISIBLE_DAG_ROUNDS);
        let mut grouped: BTreeMap<(u64, usize), Vec<&DagHeader>> = BTreeMap::new();
        for hdr in self.dag.all_headers() {
            if hdr.round < min_round {
                continue;
            }
            if let Some(&v_idx) = self.validator_idx_by_id.get(&hdr.author_burn_commitment) {
                grouped.entry((hdr.round, v_idx)).or_default().push(hdr);
            }
        }

        let committed_set: HashSet<u64> = self.dag.committed_rounds.iter().copied().collect();
        let mut dag_cells = Vec::with_capacity(grouped.len());
        for ((round, v_idx), hdrs) in grouped {
            let Some(&row_index) = row_by_validator.get(&v_idx) else {
                continue;
            };
            let leader = self
                .dag
                .round_leader(round)
                .and_then(|id| self.validator_idx_by_id.get(&id).copied())
                == Some(v_idx);
            let mut digests = Vec::with_capacity(hdrs.len());
            let mut parents = Vec::new();
            for h in &hdrs {
                let d = h.digest();
                digests.push(format!("{:02x}{:02x}{:02x}", d[0], d[1], d[2]));
                for p in &h.parents {
                    if let Some(ph) = self.dag.headers_by_digest.get(p) {
                        if let Some(&pv) = self.validator_idx_by_id.get(&ph.author_burn_commitment)
                        {
                            if let Some(&p_row) = row_by_validator.get(&pv) {
                                if !parents.contains(&p_row) {
                                    parents.push(p_row);
                                }
                            }
                        }
                    }
                }
            }
            dag_cells.push(DagCellView {
                round,
                validator_id: v_idx,
                row_index,
                equivocated: digests.len() > 1,
                digests,
                parents,
                is_leader: leader,
                committed: committed_set.contains(&round),
            });
        }

        let active_validators = self
            .nodes
            .iter()
            .filter(|n| n.role == SimNodeRole::Validator && n.in_committee && n.alive && !n.slashed)
            .count();
        let wallet_count = self
            .nodes
            .iter()
            .filter(|n| n.role == SimNodeRole::Wallet)
            .count();
        let faucet_balance_vylt = self
            .ledger
            .transparent_accounts
            .get(&self.faucet.account_id())
            .map(|a| a.balance_motes / MOTES_PER_VYLT)
            .unwrap_or(0);

        SimSnapshot {
            seed: self.seed,
            tick: self.tick,
            epoch: self.epoch,
            round: self.current_round,
            epoch_rounds: EPOCH_ROUNDS,
            quorum: self.dag.quorum(),
            active_validators,
            total_nodes: self.nodes.len(),
            wallet_count,
            auto_chaos: self.auto_chaos,
            stress_mode: self.stress_mode,
            partition_mode: self.partition_mode,
            drop_rate_bps: self.drop_rate_bps,
            tx_per_tick: self.tx_per_tick,
            pq_only_mode: self.dag.pq_only_mode,
            committed_rounds: self.dag.committed_rounds.clone(),
            total_committed_anchors: self.total_committed_anchors,
            verified_txs: self.verified_txs,
            rejected_txs: self.rejected_txs,
            delivered_packets: self.delivered_packets,
            dropped_packets: self.dropped_packets,
            last_measured_tps: self.last_measured_tps,
            last_verify_us: self.last_verify_us,
            faucet_balance_vylt,
            transparent_pool_vylt: self.ledger.transparent_pool_motes / MOTES_PER_VYLT,
            pq_shielded_pool_vylt: self.ledger.pq_shielded_pool_motes / MOTES_PER_VYLT,
            total_slashed_vylt: self.ledger.total_slashed_motes / MOTES_PER_VYLT,
            burned_fees_vylt: self.ledger.burned_fees_motes / MOTES_PER_VYLT,
            nodes,
            links,
            packets: self
                .recent_packets
                .iter()
                .filter(|p| p.id > since_pkt)
                .cloned()
                .collect(),
            dag_rows,
            dag_cells,
            tps_history: self.tps_history.iter().cloned().collect(),
            logs: self.logs.iter().cloned().collect(),
        }
    }
}

fn handle_viz_request(
    req: http::HttpRequest,
    stream: &mut http::ServerStream,
    cluster: &Arc<Mutex<SimCluster>>,
) -> std::io::Result<()> {
    if req.method == "POST" {
        if let Err((status, msg)) = http::validate_post_security(&req) {
            return http::json_err(stream, status, msg);
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => http::write_http_response(
            stream,
            "200 OK",
            "text/html; charset=utf-8",
            EMBEDDED_VIZ_HTML.as_bytes(),
        ),
        ("GET", "/api/sim/state") => {
            let guard = match cluster.lock() {
                Ok(g) => g,
                Err(_) => {
                    return http::json_err(stream, "500 Internal Server Error", "sim lock poisoned")
                }
            };
            let snap = guard.snapshot();
            http::json_ok(stream, &snap)
        }
        ("POST", "/api/sim/tick") => {
            let (steps, since_pkt) = if req.body.is_empty() {
                (1u16, 0u64)
            } else {
                match serde_json::from_slice::<TickRequest>(&req.body) {
                    Ok(t) => (t.steps.unwrap_or(1).clamp(1, 10), t.since_pkt.unwrap_or(0)),
                    Err(_) => {
                        return http::json_err(stream, "400 Bad Request", "invalid tick JSON")
                    }
                }
            };
            let mut guard = match cluster.lock() {
                Ok(g) => g,
                Err(_) => {
                    return http::json_err(stream, "500 Internal Server Error", "sim lock poisoned")
                }
            };
            for _ in 0..steps {
                if let Err(err) = guard.step_tick() {
                    return http::json_err(stream, "500 Internal Server Error", &err);
                }
            }
            let snap = guard.snapshot_since(since_pkt);
            http::json_ok(stream, &snap)
        }
        ("POST", "/api/sim/control") => {
            let ctrl = match serde_json::from_slice::<SimControlRequest>(&req.body) {
                Ok(c) => c,
                Err(e) => {
                    return http::json_err(
                        stream,
                        "400 Bad Request",
                        &format!("invalid control JSON: {e}"),
                    )
                }
            };
            let mut guard = match cluster.lock() {
                Ok(g) => g,
                Err(_) => {
                    return http::json_err(stream, "500 Internal Server Error", "sim lock poisoned")
                }
            };
            if let Err(err) = guard.apply_control(ctrl) {
                return http::json_err(stream, "400 Bad Request", &err);
            }
            let snap = guard.snapshot();
            http::json_ok(stream, &snap)
        }
        _ => http::json_err(stream, "404 Not Found", "unknown visualizer route"),
    }
}

pub fn run_viz_server(bind_addr: &str, seed: u64) -> Result<(), String> {
    let listener = TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    let local = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?;
    if !local.ip().is_loopback() {
        return Err(format!(
            "visualizer server only binds to loopback addresses (refusing non-loopback {local})"
        ));
    }
    let cluster = Arc::new(Mutex::new(SimCluster::new(seed)?));
    println!("Veylith 3D Protocol Simulator listening on http://{local} (seed={seed})");
    println!("Press Ctrl+C to stop.");

    let port = local.port();
    let options = http::HttpServerOptions {
        allowed_hosts: vec![
            local.to_string(),
            format!("localhost:{port}"),
            format!("127.0.0.1:{port}"),
            format!("[::1]:{port}"),
        ],
        ..http::HttpServerOptions::default()
    };
    http::serve_http_with_options(listener, MAX_SIM_BODY_BYTES, options, move |req, stream| {
        handle_viz_request(req, stream, &cluster)
    })
    .map_err(|e| format!("serve http: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    fn http_req(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let payload = body.unwrap_or("");
        let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        if method == "POST" {
            raw.push_str("Origin: http://");
            raw.push_str(&addr.to_string());
            raw.push_str("\r\nContent-Type: application/json\r\n");
            raw.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        raw.push_str("\r\n");
        raw.push_str(payload);
        s.write_all(raw.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        let code = resp
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (code, resp)
    }

    #[test]
    fn sim_cluster_never_stalls_across_long_chaos_and_supports_stark_shield() {
        let mut a = SimCluster::new(42).unwrap();
        let mut b = SimCluster::new(42).unwrap();
        for _ in 0..40 {
            a.step_tick().unwrap();
            b.step_tick().unwrap();
        }
        let sa = a.snapshot();
        let sb = b.snapshot();
        assert_eq!(sa.tick, sb.tick);
        assert_eq!(sa.verified_txs, sb.verified_txs);
        assert_eq!(sa.total_nodes, sb.total_nodes);
        assert!(sa.faucet_balance_vylt > 30_000_000);
        assert!(sa.pq_shielded_pool_vylt >= 2_500);
        assert!(sa.total_committed_anchors >= 3);
        assert!(sa.epoch >= 2);

        a.apply_control(SimControlRequest::SetParams {
            drop_rate_bps: Some(0),
            tx_per_tick: Some(2),
            partition_mode: Some(PartitionMode::None),
            auto_chaos: Some(false),
            stress_mode: None,
        })
        .unwrap();

        a.send_custom_tx(0, 1, 50_000).unwrap();
        a.faucet_drip_node(1, 100_000).unwrap();
        a.shield_pq_vylt(0, 1_000).unwrap();
        a.run_spam_attack(30).unwrap();

        // Partition then heal: round backfill must resume commits without permanent Round 1 stall.
        a.apply_control(SimControlRequest::SetParams {
            drop_rate_bps: Some(0),
            tx_per_tick: Some(2),
            partition_mode: Some(PartitionMode::SplitHalf),
            auto_chaos: Some(false),
            stress_mode: None,
        })
        .unwrap();
        for _ in 0..4 {
            a.step_tick().unwrap();
        }
        let before_heal_anchors = a.snapshot().total_committed_anchors;
        a.apply_control(SimControlRequest::SetParams {
            drop_rate_bps: Some(0),
            tx_per_tick: Some(2),
            partition_mode: Some(PartitionMode::None),
            auto_chaos: Some(false),
            stress_mode: Some(true),
        })
        .unwrap();
        assert!(a.snapshot().stress_mode);
        for _ in 0..8 {
            a.step_tick().unwrap();
        }
        assert!(
            a.snapshot().total_committed_anchors > before_heal_anchors,
            "healing partition must backfill stalled rounds and resume commits"
        );
    }

    #[test]
    fn sim_viz_http_routes_serve_html_and_interactions() {
        let cluster = Arc::new(Mutex::new(SimCluster::new(99).unwrap()));
        let cluster_srv = Arc::clone(&cluster);
        let (addr, _h) = http::spawn_http_with_options(
            "127.0.0.1:0",
            MAX_SIM_BODY_BYTES,
            http::HttpServerOptions::default(),
            move |req, stream| handle_viz_request(req, stream, &cluster_srv),
        )
        .unwrap();

        let (code_html, html_resp) = http_req(addr, "GET", "/", None);
        assert_eq!(code_html, 200);
        assert!(html_resp.contains("net3d"));

        let (code_tick, tick_resp) = http_req(addr, "POST", "/api/sim/tick", Some("{\"steps\":4}"));
        assert_eq!(code_tick, 200);
        let body = tick_resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap();
        let val: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(val["tick"], 4);
        assert!(val["verified_txs"].as_u64().unwrap() > 0);

        let (code_send, _) = http_req(
            addr,
            "POST",
            "/api/sim/control",
            Some("{\"action\":\"send_tx\",\"from_node\":0,\"to_node\":1,\"amount_vylt\":10000}"),
        );
        assert_eq!(code_send, 200);

        let (code_drip, _) = http_req(
            addr,
            "POST",
            "/api/sim/control",
            Some("{\"action\":\"faucet_drip\",\"node_id\":1,\"amount_vylt\":100000}"),
        );
        assert_eq!(code_drip, 200);

        let (code_spam, spam_resp) = http_req(
            addr,
            "POST",
            "/api/sim/control",
            Some("{\"action\":\"spam_attack\",\"count\":30}"),
        );
        assert_eq!(code_spam, 200);
        assert!(spam_resp.contains("pq_shielded_pool_vylt"));
    }
}
