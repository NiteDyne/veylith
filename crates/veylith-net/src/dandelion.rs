use std::collections::BTreeMap;
use std::net::SocketAddr;

use veylith_crypto::hash32;
use veylith_ledger::VeyTx;
use zeroize::Zeroize;

const MAX_EMBARGO_ENTRIES: usize = 4_096;

/// Configuration parameters for adaptive Dandelion++ routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DandelionConfig {
    /// Number of stem relays selected per epoch from the peer table.
    pub stem_out_degree: usize,
    /// Probability in basis points (`0..=10_000`) of transitioning a stem tx to fluff.
    pub fluff_prob_bps: u16,
    /// Embargo fallback duration in milliseconds before an un-fluffed stem tx automatically fluffs.
    pub embargo_ms: u64,
}

impl Default for DandelionConfig {
    fn default() -> Self {
        Self {
            stem_out_degree: 2,
            fluff_prob_bps: 2500,
            embargo_ms: 5000,
        }
    }
}

/// Decision returned by a Dandelion++ router when handling a transaction in Stem phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteAction {
    Stem(SocketAddr),
    Fluff,
}

/// Private per-node Dandelion++ router with epoch-rotated stem relays and embargo timers.
#[derive(Clone, Debug)]
pub struct DandelionRouter {
    node_secret: [u8; 32],
    config: DandelionConfig,
    embargo_deadlines: BTreeMap<[u8; 32], (u64, VeyTx)>,
}

impl Drop for DandelionRouter {
    fn drop(&mut self) {
        self.node_secret.zeroize();
    }
}

impl DandelionRouter {
    /// Creates a new Dandelion++ router from a node-local secret seed and config.
    pub fn new(node_seed: u64, config: DandelionConfig) -> Self {
        Self {
            node_secret: hash32(b"veylith.net.node_secret.v1", &[&node_seed.to_le_bytes()]),
            config,
            embargo_deadlines: BTreeMap::new(),
        }
    }

    /// Selects up to `stem_out_degree` stem relay peers deterministically for `epoch`.
    pub fn stem_relays_for_epoch(&self, epoch: u64, peers: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut unique = BTreeMap::new();
        for peer in peers {
            let key = hash32(
                b"veylith.net.stem_epoch.v1",
                &[
                    &self.node_secret,
                    &epoch.to_le_bytes(),
                    peer.to_string().as_bytes(),
                ],
            );
            unique.entry(key).or_insert(*peer);
        }
        let degree = self.config.stem_out_degree.max(1);
        unique.into_values().take(degree).collect()
    }

    /// Selects a stem relay specifically for local origin submission (always starts in Stem when peers exist).
    pub fn origin_stem_relay(
        &self,
        tx_digest: &[u8; 32],
        epoch: u64,
        peers: &[SocketAddr],
    ) -> RouteAction {
        let relays = self.stem_relays_for_epoch(epoch, peers);
        if relays.is_empty() {
            return RouteAction::Fluff;
        }
        let pick_digest = hash32(
            b"veylith.net.origin_stem.v1",
            &[&self.node_secret, &epoch.to_le_bytes(), tx_digest],
        );
        let mut idx_bytes = [0u8; 8];
        idx_bytes.copy_from_slice(&pick_digest[..8]);
        let idx = (u64::from_le_bytes(idx_bytes) as usize) % relays.len();
        RouteAction::Stem(relays[idx])
    }

    /// Privately decides whether to forward an inbound Stem transaction to a single stem relay or Fluff it.
    pub fn decide_stem_action(
        &self,
        tx_digest: &[u8; 32],
        epoch: u64,
        peers: &[SocketAddr],
    ) -> RouteAction {
        let relays = self.stem_relays_for_epoch(epoch, peers);
        if relays.is_empty() {
            return RouteAction::Fluff;
        }
        let coin = hash32(
            b"veylith.net.stem_coin.v1",
            &[&self.node_secret, &epoch.to_le_bytes(), tx_digest],
        );
        let mut roll_bytes = [0u8; 8];
        roll_bytes.copy_from_slice(&coin[..8]);
        let roll = u64::from_le_bytes(roll_bytes) % 10_000;
        if roll < u64::from(self.config.fluff_prob_bps.min(10_000)) {
            return RouteAction::Fluff;
        }

        let mut pick_bytes = [0u8; 8];
        pick_bytes.copy_from_slice(&coin[8..16]);
        let idx = (u64::from_le_bytes(pick_bytes) as usize) % relays.len();
        RouteAction::Stem(relays[idx])
    }

    /// Records a stem embargo deadline (`now_ms + embargo_ms`) so stalled stem paths fail-open to Fluff.
    pub fn track_embargo(&mut self, tx_digest: [u8; 32], tx: VeyTx, now_ms: u64) {
        if !self.embargo_deadlines.contains_key(&tx_digest)
            && self.embargo_deadlines.len() >= MAX_EMBARGO_ENTRIES
        {
            if let Some(oldest) = self
                .embargo_deadlines
                .iter()
                .min_by_key(|(_, (d, _))| *d)
                .map(|(k, _)| *k)
            {
                self.embargo_deadlines.remove(&oldest);
            }
        }
        let deadline = now_ms.saturating_add(self.config.embargo_ms);
        self.embargo_deadlines
            .entry(tx_digest)
            .or_insert((deadline, tx));
    }

    /// Cancels an active stem embargo once the transaction has fluffed.
    pub fn clear_embargo(&mut self, tx_digest: &[u8; 32]) {
        self.embargo_deadlines.remove(tx_digest);
    }

    /// Drains all transactions whose stem embargo expired at or before `now_ms`.
    pub fn expired_embargoes(&mut self, now_ms: u64) -> Vec<([u8; 32], VeyTx)> {
        let due: Vec<[u8; 32]> = self
            .embargo_deadlines
            .iter()
            .filter_map(|(digest, (deadline, _))| (*deadline <= now_ms).then_some(*digest))
            .collect();
        let mut drained = Vec::with_capacity(due.len());
        for digest in due {
            if let Some((_, tx)) = self.embargo_deadlines.remove(&digest) {
                drained.push((digest, tx));
            }
        }
        drained
    }
}
