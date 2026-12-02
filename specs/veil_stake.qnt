// Formal Quint specification for VeilStake: Confidential PoS with pre-committed
// epoch slope schedules and 2-of-2 algebraic trapdoor slashing.

module veil_stake {
  pure val VALIDATORS: Set[str] = Set("v0", "v1", "v2", "v3")
  pure val BYZANTINE: Set[str] = Set("v3")
  pure val HONEST: Set[str] = VALIDATORS.exclude(BYZANTINE)
  pure val STAKE_AMOUNT: int = 50000
  pure val EPOCH_ROUNDS: int = 8

  type RoundSig = {
    round: int,
    author: str,
    digest: int,
    slope_id: int,
  }

  var staked: str -> int
  var slashed: str -> bool
  var committed_slopes: (str, int) -> int
  var sigs: Set[RoundSig]
  var extracted_secrets: Set[str]
  var total_slashed: int

  pure def expected_slope(v: str, r: int): int = r

  action init: bool = all {
    staked' = VALIDATORS.mapBy(_ => STAKE_AMOUNT),
    slashed' = VALIDATORS.mapBy(_ => false),
    committed_slopes' = tuples(VALIDATORS, 0.to(EPOCH_ROUNDS - 1)).mapBy(vr => expected_slope(vr._1, vr._2)),
    sigs' = Set(),
    extracted_secrets' = Set(),
    total_slashed' = 0,
  }

  // Only signatures matching the pre-committed epoch_slope_root slope_id are accepted.
  action sign_round(author: str, round: int, digest: int, slope_id: int): bool = {
    val sig = { round: round, author: author, digest: digest, slope_id: slope_id }
    val valid_slope = committed_slopes.get((author, round)) == slope_id
    val prior_conflict = sigs.exists(s => s.author == author and s.round == round and s.digest != digest)
    all {
      VALIDATORS.contains(author),
      round >= 0,
      round < EPOCH_ROUNDS,
      valid_slope,
      if (HONEST.contains(author)) not(sigs.exists(s => s.author == author and s.round == round))
      else true,
      sigs' = sigs.union(Set(sig)),
      extracted_secrets' = if (prior_conflict) extracted_secrets.union(Set(author)) else extracted_secrets,
      staked' = staked,
      slashed' = slashed,
      committed_slopes' = committed_slopes,
      total_slashed' = total_slashed,
    }
  }

  // Anyone observing extracted_secrets can submit a SlashTx to slash the cheater's stake once.
  // In veylith-ledger, total_slashed is split 90% permanent burn + 10% whistleblower bounty.
  action apply_slash(v: str): bool = all {
    VALIDATORS.contains(v),
    extracted_secrets.contains(v),
    not(slashed.get(v)),
    slashed' = slashed.put(v, true),
    total_slashed' = total_slashed + staked.get(v),
    staked' = staked,
    committed_slopes' = committed_slopes,
    sigs' = sigs,
    extracted_secrets' = extracted_secrets,
  }

  action step: bool = any {
    nondet author = VALIDATORS.oneOf()
    nondet r = 0.to(EPOCH_ROUNDS - 1).oneOf()
    nondet digest = Set(101, 202).oneOf()
    nondet slope_id = Set(expected_slope(author, r), 999).oneOf()
    sign_round(author, r, digest, slope_id),

    nondet v = VALIDATORS.oneOf()
    apply_slash(v),
  }

  // Invariant 1: Honest validators sign at most once per round so their burn secret stays hidden.
  val inv_honest_never_extracted: bool = {
    HONEST.forall(v => not(extracted_secrets.contains(v)) and not(slashed.get(v)))
  }

  // Invariant 2: Any validator signing two conflicting digests in the same round leaks its trapdoor.
  val inv_double_sign_extracts_secret: bool = {
    VALIDATORS.forall(v =>
      0.to(EPOCH_ROUNDS - 1).forall(r => {
        val round_digests = sigs.filter(s => s.author == v and s.round == r).map(s => s.digest)
        if (round_digests.size() >= 2) extracted_secrets.contains(v)
        else true
      })
    )
  }

  // Invariant 3: Slashed total equals the exact sum of slashed stakes (zero double-slashing).
  val inv_slashed_conservation: bool = {
    val expected_total = VALIDATORS.filter(v => slashed.get(v)).fold(0, (acc, v) => acc + staked.get(v))
    total_slashed == expected_total
  }

  // Invariant 4: No accepted signature uses an uncommitted slope_id.
  val inv_only_committed_slopes_accepted: bool = {
    sigs.forall(s => s.slope_id == committed_slopes.get((s.author, s.round)))
  }

  val all_invariants: bool = all {
    inv_honest_never_extracted,
    inv_double_sign_extracts_secret,
    inv_slashed_conservation,
    inv_only_committed_slopes_accepted,
  }

  run honestSignTest = {
    init
      .then(sign_round("v0", 0, 101, expected_slope("v0", 0)))
      .then(sign_round("v1", 0, 101, expected_slope("v1", 0)))
      .then(all {
        assert(not(extracted_secrets.contains("v0"))),
        assert(total_slashed == 0),
        assert(all_invariants),
        staked' = staked,
        slashed' = slashed,
        committed_slopes' = committed_slopes,
        sigs' = sigs,
        extracted_secrets' = extracted_secrets,
        total_slashed' = total_slashed,
      })
  }

  run doubleSignExtractsAndSlashesOnceTest = {
    init
      .then(sign_round("v3", 2, 101, expected_slope("v3", 2)))
      .then(sign_round("v3", 2, 202, expected_slope("v3", 2)))
      .then(apply_slash("v3"))
      .then(all {
        assert(extracted_secrets.contains("v3")),
        assert(slashed.get("v3")),
        assert(total_slashed == STAKE_AMOUNT),
        assert(all_invariants),
        staked' = staked,
        slashed' = slashed,
        committed_slopes' = committed_slopes,
        sigs' = sigs,
        extracted_secrets' = extracted_secrets,
        total_slashed' = total_slashed,
      })
  }
}
