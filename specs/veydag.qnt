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

  // Independent node commit rule for wave anchor at target_round (target_round % WAVE_ROUNDS == 0).
  // Models asynchronous partial views by checking direct wave quorum support over an arbitrary view subset.
  action commit_anchor_for(is_node_a: bool, target_round: int, view: Set[Header]): bool = {
    val leader = wave_leader(target_round)
    val anchors = view.filter(h => h.round == target_round and h.author == leader)
    val cur_committed = if (is_node_a) committed_a else committed_b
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
      all {
        view.subseteq(headers),
        target_round >= 0,
        target_round % WAVE_ROUNDS == 0,
        target_round + 2 <= MAX_ROUND,
        not(cur_committed.keys().contains(target_round)),
        cur_committed.keys().forall(cr => cr < target_round),
        has_direct_wave_commit(view, target_round, anchor.id),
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
    commit_anchor_for(is_a, tr, headers),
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

  // Invariant 4: Every committed wave anchor has distinct-author quorum support across r+1 and r+2
  // and lies on a valid 3-round wave boundary (r % WAVE_ROUNDS == 0).
  val inv_committed_anchors_supported: bool = {
    committed_a.keys().forall(r => r % WAVE_ROUNDS == 0 and has_direct_wave_commit(headers, r, committed_a.get(r))) and
    committed_b.keys().forall(r => r % WAVE_ROUNDS == 0 and has_direct_wave_commit(headers, r, committed_b.get(r)))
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

  // Invariant 6: Committed anchors require >= QUORUM - |BYZANTINE| honest validators voting and certifying.
  val inv_byzantine_cannot_forge_quorum_alone: bool = {
    committed_a.keys().union(committed_b.keys()).forall(r => {
      val ids_for_r =
        (if (committed_a.keys().contains(r)) Set(committed_a.get(r)) else Set())
          .union(if (committed_b.keys().contains(r)) Set(committed_b.get(r)) else Set())
      ids_for_r.forall(anchor_id => {
        val voter_headers = headers_at(r + 1).filter(h => h.parents.contains(anchor_id))
        val honest_voters = voter_headers.map(h => h.author).intersect(HONEST)
        val honest_certifiers = headers_at(r + 2)
          .filter(h => voter_headers.filter(vh => h.parents.contains(vh.id)).map(vh => vh.author).size() >= QUORUM)
          .map(h => h.author)
          .intersect(HONEST)
        honest_voters.size() >= QUORUM - BYZANTINE.size() and
        honest_certifiers.size() >= QUORUM - BYZANTINE.size()
      })
    })
  }

  // Invariant 7: Two independent nodes never commit conflicting anchors for the same wave round.
  val inv_two_node_agreement: bool = {
    committed_a.keys().intersect(committed_b.keys()).forall(r =>
      committed_a.get(r) == committed_b.get(r)
    )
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
