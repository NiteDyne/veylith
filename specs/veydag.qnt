// Formal Quint specification for VeyDAG: uncertified 3-round wave causal DAG-BFT.
// Models 4 validators (f = 1 Byzantine, Quorum = 2f + 1 = 3, WAVE_ROUNDS = 3) matching crates/veylith-consensus,
// including independent two-node asynchronous commit agreement.

module veydag {
  pure val COMMITTEE: Set[str] = Set("v0", "v1", "v2", "v3")
  pure val BYZANTINE: Set[str] = Set("v3")
  pure val HONEST: Set[str] = COMMITTEE.exclude(BYZANTINE)
  pure val QUORUM: int = 3
  pure val WAVE_ROUNDS: int = 3
  pure val MAX_ROUND: int = 8

  type HeaderId = {
    author: str,
    round: int,
    batch: int,
  }

  type Header = {
    id: HeaderId,
    round: int,
    author: str,
    parents: Set[HeaderId],
    batch: int,
  }

  type SlashPair = {
    author: str,
    round: int,
    id_a: HeaderId,
    id_b: HeaderId,
  }

  var headers: Set[Header]
  var committed_a: int -> HeaderId
  var committed_b: int -> HeaderId
  var slash_evidence: Set[SlashPair]

  pure def header_id(author: str, round: int, batch: int): HeaderId = {
    { author: author, round: round, batch: batch }
  }

  pure def wave_leader(r: int): str = {
    val wave = r / WAVE_ROUNDS
    val m = wave % 4
    if (m == 0) "v0"
    else if (m == 1) "v1"
    else if (m == 2) "v2"
    else "v3"
  }

  def headers_at_in(pool: Set[Header], r: int): Set[Header] = {
    pool.filter(h => h.round == r)
  }

  def headers_at(r: int): Set[Header] = {
    headers_at_in(headers, r)
  }

  def ids_at(r: int): Set[HeaderId] = {
    headers_at(r).map(h => h.id)
  }

  // Returns true iff anchor_id at target_round has >= QUORUM distinct-author voters at target_round + 1
  // and >= QUORUM distinct-author certifiers at target_round + 2 each referencing >= QUORUM voters.
  def has_direct_wave_commit(pool: Set[Header], target_round: int, anchor_id: HeaderId): bool = {
    val voter_headers = headers_at_in(pool, target_round + 1).filter(h => h.parents.contains(anchor_id))
    val voter_authors = voter_headers.map(h => h.author)
    val certifiers = headers_at_in(pool, target_round + 2).filter(h => {
      val voted_authors = voter_headers.filter(vh => h.parents.contains(vh.id)).map(vh => vh.author)
      voted_authors.size() >= QUORUM
    })
    val certifier_authors = certifiers.map(h => h.author)
    voter_authors.size() >= QUORUM and certifier_authors.size() >= QUORUM
  }

  action init: bool = all {
    headers' = Set(),
    committed_a' = Map(),
    committed_b' = Map(),
    slash_evidence' = Set(),
  }

  action propose(author: str, r: int, ps: Set[HeaderId], batch: int): bool = {
    val hid = header_id(author, r, batch)
    val new_hdr = { id: hid, round: r, author: author, parents: ps, batch: batch }
    val conflicts = headers.filter(h => h.author == author and h.round == r and h.id != hid)
    val new_slashes = conflicts.map(c => { author: author, round: r, id_a: c.id, id_b: hid })
    val parent_authors = headers.filter(ph => ps.contains(ph.id)).map(ph => ph.author)
    all {
      COMMITTEE.contains(author),
      r >= 0,
      r <= MAX_ROUND,
      not(headers.exists(h => h.id == hid)),
      if (r == 0) ps == Set()
      else ps.subseteq(ids_at(r - 1)) and parent_authors.size() >= QUORUM and parent_authors.size() == ps.size(),
      if (HONEST.contains(author)) not(headers.exists(h => h.author == author and h.round == r))
      else true,
      headers' = headers.union(Set(new_hdr)),
      slash_evidence' = slash_evidence.union(new_slashes),
      committed_a' = committed_a,
      committed_b' = committed_b,
    }
  }

  // Causal closure check: every parent referenced by a header in `view` is also in `view`.
  def is_causally_closed(view: Set[Header]): bool = {
    val view_ids = view.map(h => h.id)
    view.forall(h => h.parents.subseteq(view_ids))
  }

  // Computes all header IDs in the transitive causal cone of `start_id` inside `pool`.
  def causal_cone_ids(pool: Set[Header], start_id: HeaderId): Set[HeaderId] = {
    0.to(MAX_ROUND).foldl(Set(start_id), (acc, _step) =>
      acc.union(pool.filter(h => acc.contains(h.id)).map(h => h.parents).flatten())
    )
  }

  // Returns true iff `prev_anchor_id` at wave round `prev_round` has >= QUORUM distinct-author
  // voters at `prev_round + 1` inside the transitive causal cone of a directly committed later
  // wave anchor `later_anchor_id` at `later_round > prev_round` (supporting multi-wave skips,
  // matching `VeyDag::collect_indirect_anchors`).
  def has_indirect_wave_commit(
    pool: Set[Header],
    prev_round: int,
    prev_anchor_id: HeaderId,
    later_round: int,
    later_anchor_id: HeaderId,
  ): bool = {
    val cone = causal_cone_ids(pool, later_anchor_id)
    val voter_headers = pool.filter(h =>
      cone.contains(h.id) and h.round == prev_round + 1 and h.parents.contains(prev_anchor_id)
    )
    val voter_authors = voter_headers.map(h => h.author)
    prev_round >= 0 and
    prev_round % WAVE_ROUNDS == 0 and
    later_round > prev_round and
    later_round % WAVE_ROUNDS == 0 and
    has_direct_wave_commit(pool, later_round, later_anchor_id) and
    voter_authors.size() >= QUORUM
  }

  // Independent node commit rule for wave anchor at target_round (target_round % WAVE_ROUNDS == 0).
  // Models asynchronous partial views by checking direct wave quorum support over an arbitrary
  // causally-closed view subset, while prohibiting omission of any uncommitted prior wave anchor
  // (across one or more skipped waves) that is indirectly committable inside `view`.
  action commit_anchor_for(is_node_a: bool, target_round: int, view: Set[Header]): bool = {
    val leader = wave_leader(target_round)
    val anchors = view.filter(h => h.round == target_round and h.author == leader)
    val cur_committed = if (is_node_a) committed_a else committed_b
    val prior_wave_rounds = 0.to(target_round - 1).filter(r => r % WAVE_ROUNDS == 0)
    if (anchors.size() == 0) {
      all {
        committed_a' = committed_a,
        committed_b' = committed_b,
        headers' = headers,
        slash_evidence' = slash_evidence,
        false,
      }
    } else {
      nondet anchor = anchors.oneOf()
      val next_committed = cur_committed.put(target_round, anchor.id)
      val skipped_indirect = prior_wave_rounds.exists(pr => {
        val pl = wave_leader(pr)
        val pas = view.filter(h => h.round == pr and h.author == pl)
        not(cur_committed.keys().contains(pr)) and
        pas.exists(pa => has_indirect_wave_commit(view, pr, pa.id, target_round, anchor.id))
      })
      all {
        view.subseteq(headers),
        is_causally_closed(view),
        target_round >= 0,
        target_round % WAVE_ROUNDS == 0,
        target_round + 2 <= MAX_ROUND,
        not(cur_committed.keys().contains(target_round)),
        cur_committed.keys().forall(cr => cr < target_round),
        not(skipped_indirect),
        has_direct_wave_commit(view, target_round, anchor.id),
        committed_a' = if (is_node_a) next_committed else committed_a,
        committed_b' = if (is_node_a) committed_b else next_committed,
        headers' = headers,
        slash_evidence' = slash_evidence,
      }
    }
  }

  // Indirect commit action matching VeyDag::collect_indirect_anchors: commits a skipped prior wave
  // anchor at any wave-aligned `prev_round < target_round` (including multi-wave skips) alongside
  // a directly committed wave at `target_round`, forbidding omission of any other indirectly
  // committable intermediate wave.
  action commit_indirect_and_direct_for(
    is_node_a: bool,
    prev_round: int,
    target_round: int,
    view: Set[Header],
  ): bool = {
    val leader = wave_leader(target_round)
    val prev_leader = wave_leader(prev_round)
    val anchors = view.filter(h => h.round == target_round and h.author == leader)
    val prev_anchors = view.filter(h => h.round == prev_round and h.author == prev_leader)
    val cur_committed = if (is_node_a) committed_a else committed_b
    val other_prior_waves =
      0.to(target_round - 1).filter(r => r % WAVE_ROUNDS == 0 and r != prev_round)
    if (anchors.size() == 0 or prev_anchors.size() == 0) {
      all {
        committed_a' = committed_a,
        committed_b' = committed_b,
        headers' = headers,
        slash_evidence' = slash_evidence,
        false,
      }
    } else {
      nondet anchor = anchors.oneOf()
      nondet prev_anchor = prev_anchors.oneOf()
      val next_committed = cur_committed.put(prev_round, prev_anchor.id).put(target_round, anchor.id)
      val skipped_other_indirect = other_prior_waves.exists(or => {
        val ol = wave_leader(or)
        val oas = view.filter(h => h.round == or and h.author == ol)
        not(cur_committed.keys().contains(or)) and
        oas.exists(oa => has_indirect_wave_commit(view, or, oa.id, target_round, anchor.id))
      })
      all {
        view.subseteq(headers),
        is_causally_closed(view),
        prev_round >= 0,
        prev_round % WAVE_ROUNDS == 0,
        target_round > prev_round,
        target_round % WAVE_ROUNDS == 0,
        target_round + 2 <= MAX_ROUND,
        not(cur_committed.keys().contains(prev_round)),
        not(cur_committed.keys().contains(target_round)),
        cur_committed.keys().forall(cr => cr < prev_round),
        not(skipped_other_indirect),
        has_indirect_wave_commit(view, prev_round, prev_anchor.id, target_round, anchor.id),
        committed_a' = if (is_node_a) next_committed else committed_a,
        committed_b' = if (is_node_a) committed_b else next_committed,
        headers' = headers,
        slash_evidence' = slash_evidence,
      }
    }
  }

  action step: bool = any {
    nondet author = COMMITTEE.oneOf()
    nondet r = 0.to(MAX_ROUND).oneOf()
    nondet batch = Set(1, 2).oneOf()
    val prev_ids = if (r == 0) Set() else ids_at(r - 1)
    nondet ps = prev_ids.powerset().oneOf()
    propose(author, r, ps, batch),

    nondet is_a = Set(true, false).oneOf()
    nondet tr = Set(0, 3, 6).oneOf()
    nondet view = headers.powerset().oneOf()
    commit_anchor_for(is_a, tr, view),

    nondet is_a = Set(true, false).oneOf()
    nondet pr = Set(0, 3).oneOf()
    nondet tr = Set(3, 6).oneOf()
    nondet view = headers.powerset().oneOf()
    commit_indirect_and_direct_for(is_a, pr, tr, view),
  }

  // Invariant 1: Any two quorums intersect in at least one honest validator.
  val inv_quorum_intersection: bool = {
    val quorums = COMMITTEE.powerset().filter(s => s.size() >= QUORUM)
    quorums.forall(q1 => quorums.forall(q2 => q1.intersect(q2).intersect(HONEST).size() >= 1))
  }

  // Invariant 2: Honest validators never produce conflicting headers in the same round.
  val inv_honest_no_equivocation: bool = {
    HONEST.forall(v =>
      0.to(MAX_ROUND).forall(r =>
        headers.filter(h => h.author == v and h.round == r).size() <= 1
      )
    )
  }

  // Invariant 3: Every non-genesis header references >= QUORUM distinct-author parents from round r - 1.
  val inv_valid_parent_quorum: bool = {
    headers.forall(h => {
      if (h.round == 0) h.parents.size() == 0
      else {
        val p_authors = headers.filter(ph => h.parents.contains(ph.id)).map(ph => ph.author)
        h.parents.subseteq(ids_at(h.round - 1)) and p_authors.size() >= QUORUM and p_authors.size() == h.parents.size()
      }
    })
  }

  // Invariant 4: Every committed wave anchor lies on a valid 3-round wave boundary
  // and is supported either by a direct wave commit or by a causal voter quorum inside a later direct commit.
  def is_supported_commit(committed_map: int -> HeaderId, r: int): bool = {
    val aid = committed_map.get(r)
    r % WAVE_ROUNDS == 0 and (
      has_direct_wave_commit(headers, r, aid) or
      committed_map.keys().exists(lr =>
        lr > r and has_indirect_wave_commit(headers, r, aid, lr, committed_map.get(lr))
      )
    )
  }

  val inv_committed_anchors_supported: bool = {
    committed_a.keys().forall(r => is_supported_commit(committed_a, r)) and
    committed_b.keys().forall(r => is_supported_commit(committed_b, r))
  }

  // Invariant 5: Every Byzantine double-sign in the same round emits SlashEvidence.
  val inv_equivocation_generates_evidence: bool = {
    headers.forall(h1 =>
      headers.forall(h2 =>
        if (h1.author == h2.author and h1.round == h2.round and h1.id != h2.id)
          slash_evidence.exists(e =>
            e.author == h1.author and e.round == h1.round and
            ((e.id_a == h1.id and e.id_b == h2.id) or (e.id_a == h2.id and e.id_b == h1.id))
          )
        else true
      )
    )
  }

  // Invariant 6: Committed anchors always require >= QUORUM - |BYZANTINE| honest validators voting at r+1.
  val inv_byzantine_cannot_forge_quorum_alone: bool = {
    committed_a.keys().union(committed_b.keys()).forall(r => {
      val ids_for_r =
        (if (committed_a.keys().contains(r)) Set(committed_a.get(r)) else Set())
          .union(if (committed_b.keys().contains(r)) Set(committed_b.get(r)) else Set())
      ids_for_r.forall(anchor_id => {
        val voter_headers = headers_at(r + 1).filter(h => h.parents.contains(anchor_id))
        val honest_voters = voter_headers.map(h => h.author).intersect(HONEST)
        honest_voters.size() >= QUORUM - BYZANTINE.size()
      })
    })
  }

  // Invariant 7: Two independent nodes agree on every committed wave anchor and never diverge on
  // skipped-wave prefixes up to their common committed horizon.
  val inv_two_node_agreement: bool = {
    val ka = committed_a.keys()
    val kb = committed_b.keys()
    val common_ok = ka.intersect(kb).forall(r => committed_a.get(r) == committed_b.get(r))
    val prefix_ok =
      if (ka.size() == 0 or kb.size() == 0) true
      else {
        val max_a = ka.fold(0, (acc, r) => if (r > acc) r else acc)
        val max_b = kb.fold(0, (acc, r) => if (r > acc) r else acc)
        val horizon = if (max_a < max_b) max_a else max_b
        ka.filter(r => r <= horizon) == kb.filter(r => r <= horizon)
      }
    common_ok and prefix_ok
  }

  val all_invariants: bool = all {
    inv_quorum_intersection,
    inv_honest_no_equivocation,
    inv_valid_parent_quorum,
    inv_committed_anchors_supported,
    inv_equivocation_generates_evidence,
    inv_byzantine_cannot_forge_quorum_alone,
    inv_two_node_agreement,
  }

  run honestCommitTest = {
    val r0_parents = Set(header_id("v0", 0, 1), header_id("v1", 0, 1), header_id("v2", 0, 1))
    val r1_parents = Set(header_id("v0", 1, 1), header_id("v1", 1, 1), header_id("v2", 1, 1))
    init
      .then(propose("v0", 0, Set(), 1))
      .then(propose("v1", 0, Set(), 1))
      .then(propose("v2", 0, Set(), 1))
      .then(propose("v0", 1, r0_parents, 1))
      .then(propose("v1", 1, r0_parents, 1))
      .then(propose("v2", 1, r0_parents, 1))
      .then(propose("v0", 2, r1_parents, 1))
      .then(propose("v1", 2, r1_parents, 1))
      .then(propose("v2", 2, r1_parents, 1))
      .then(commit_anchor_for(true, 0, headers))
      .then(commit_anchor_for(false, 0, headers))
      .then(all {
        assert(committed_a.keys().contains(0)),
        assert(committed_a.get(0) == header_id("v0", 0, 1)),
        assert(committed_b.get(0) == committed_a.get(0)),
        assert(all_invariants),
        headers' = headers,
        committed_a' = committed_a,
        committed_b' = committed_b,
        slash_evidence' = slash_evidence,
      })
  }

  run byzantineEquivocationSlashTest = {
    init
      .then(propose("v3", 0, Set(), 1))
      .then(propose("v3", 0, Set(), 2))
      .then(all {
        assert(slash_evidence.size() == 1),
        assert(all_invariants),
        headers' = headers,
        committed_a' = committed_a,
        committed_b' = committed_b,
        slash_evidence' = slash_evidence,
      })
  }
}
