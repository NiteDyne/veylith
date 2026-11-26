// Formal Quint specification for VeyDAG: uncertified 3-round causal DAG-BFT.
// Models 4 validators (f = 1 Byzantine, Quorum = 2f + 1 = 3) matching crates/veylith-consensus.

module veydag {
  pure val COMMITTEE: Set[str] = Set("v0", "v1", "v2", "v3")
  pure val BYZANTINE: Set[str] = Set("v3")
  pure val HONEST: Set[str] = COMMITTEE.exclude(BYZANTINE)
  pure val QUORUM: int = 3
  pure val MAX_ROUND: int = 6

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
  var committed: int -> HeaderId
  var slash_evidence: Set[SlashPair]

  pure def header_id(author: str, round: int, batch: int): HeaderId = {
    { author: author, round: round, batch: batch }
  }

  pure def round_leader(r: int): str = {
    val m = r % 4
    if (m == 0) "v0"
    else if (m == 1) "v1"
    else if (m == 2) "v2"
    else "v3"
  }

  def headers_at(r: int): Set[Header] = {
    headers.filter(h => h.round == r)
  }

  def ids_at(r: int): Set[HeaderId] = {
    headers_at(r).map(h => h.id)
  }

  action init: bool = all {
    headers' = Set(),
    committed' = Map(),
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
      committed' = committed,
    }
  }

  action commit_anchor(target_round: int): bool = {
    val leader = round_leader(target_round)
    val anchors = headers.filter(h => h.round == target_round and h.author == leader)
    if (anchors.size() == 0) {
      all {
        committed' = committed,
        headers' = headers,
        slash_evidence' = slash_evidence,
        false,
      }
    } else {
      nondet anchor = anchors.oneOf()
      val voter_headers = headers_at(target_round + 1).filter(h => h.parents.contains(anchor.id))
      val voter_authors = voter_headers.map(h => h.author)
      val certifiers = headers_at(target_round + 2).filter(h => {
        val voted_authors = voter_headers.filter(vh => h.parents.contains(vh.id)).map(vh => vh.author)
        voted_authors.size() >= QUORUM
      })
      val certifier_authors = certifiers.map(h => h.author)
      all {
        target_round >= 0,
        target_round + 2 <= MAX_ROUND,
        not(committed.keys().contains(target_round)),
        committed.keys().forall(cr => cr < target_round),
        voter_authors.size() >= QUORUM,
        certifier_authors.size() >= QUORUM,
        committed' = committed.put(target_round, anchor.id),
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

    nondet tr = 0.to(MAX_ROUND - 2).oneOf()
    commit_anchor(tr),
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

  // Invariant 4: Every committed round anchor has distinct-author quorum support across r+1 and r+2.
  val inv_committed_anchors_supported: bool = {
    committed.keys().forall(r => {
      val anchor_id = committed.get(r)
      val voter_headers = headers_at(r + 1).filter(h => h.parents.contains(anchor_id))
      val certifiers = headers_at(r + 2).filter(h =>
        voter_headers.filter(vh => h.parents.contains(vh.id)).map(vh => vh.author).size() >= QUORUM
      )
      voter_headers.map(h => h.author).size() >= QUORUM and
      certifiers.map(h => h.author).size() >= QUORUM
    })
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
    committed.keys().forall(r => {
      val anchor_id = committed.get(r)
      val voter_headers = headers_at(r + 1).filter(h => h.parents.contains(anchor_id))
      val honest_voters = voter_headers.map(h => h.author).intersect(HONEST)
      val honest_certifiers = headers_at(r + 2)
        .filter(h => voter_headers.filter(vh => h.parents.contains(vh.id)).map(vh => vh.author).size() >= QUORUM)
        .map(h => h.author)
        .intersect(HONEST)
      honest_voters.size() >= QUORUM - BYZANTINE.size() and
      honest_certifiers.size() >= QUORUM - BYZANTINE.size()
    })
  }

  val all_invariants: bool = all {
    inv_quorum_intersection,
    inv_honest_no_equivocation,
    inv_valid_parent_quorum,
    inv_committed_anchors_supported,
    inv_equivocation_generates_evidence,
    inv_byzantine_cannot_forge_quorum_alone,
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
      .then(commit_anchor(0))
      .then(all {
        assert(committed.keys().contains(0)),
        assert(committed.get(0) == header_id("v0", 0, 1)),
        assert(all_invariants),
        headers' = headers,
        committed' = committed,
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
        committed' = committed,
        slash_evidence' = slash_evidence,
      })
  }
}
