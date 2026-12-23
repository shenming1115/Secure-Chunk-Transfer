"""Statistical procedures used by the pre-registered analysis."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from scipy import stats

BOOTSTRAP_RESAMPLES = 10_000
BOOTSTRAP_SEED = 24018566  # decided 2026-10-08 (matrix base seed)
ALPHA = 0.05


@dataclass
class Proportion:
    successes: int
    trials: int
    estimate: float | None
    ci_low: float | None
    ci_high: float | None


def clopper_pearson(successes: int, trials: int, confidence: float = 0.95) -> Proportion:
    """Exact (Clopper-Pearson) binomial interval."""
    if trials < 0 or successes < 0 or successes > trials:
        raise ValueError("invalid successes/trials")
    if trials == 0:
        return Proportion(successes, trials, None, None, None)
    alpha = 1 - confidence
    low = 0.0 if successes == 0 else float(stats.beta.ppf(alpha / 2, successes, trials - successes + 1))
    high = 1.0 if successes == trials else float(stats.beta.ppf(1 - alpha / 2, successes + 1, trials - successes))
    return Proportion(successes, trials, successes / trials, low, high)


MWU_RESAMPLES = 100_000
MWU_SEED = BOOTSTRAP_SEED
# |U − n_a·n_b/2| of a permutation counts as "at least as extreme" when it is
# within this tolerance of the observed value (U is a multiple of 0.5, but the
# rank sums are floats).
MWU_TOLERANCE = 1e-9
_MWU_CHUNK = 25_000


@dataclass
class MannWhitney:
    n_a: int
    n_b: int
    u: float | None
    p_value: float | None
    method: str = "permutation"
    resamples: int | None = None
    seed: int | None = None


def mann_whitney(a, b, resamples: int = MWU_RESAMPLES, seed: int = MWU_SEED) -> MannWhitney:
    """Two-sided Mann-Whitney U with a Monte Carlo permutation p-value.

    U is the statistic of group a on mid-ranks (ties share their average
    rank). The p-value permutes the group labels `resamples` times
    (numpy Generator, fixed seed) and counts permutations with
    |U − n_a·n_b/2| at least the observed value:
        p = (count + 1) / (resamples + 1).
    This is valid with ties, unlike the normal approximation (which is
    anti-conservative on tie-heavy data, e.g. 0.019 vs exact 0.047)."""
    a, b = np.asarray(list(a), dtype=float), np.asarray(list(b), dtype=float)
    n_a, n_b = len(a), len(b)
    if n_a == 0 or n_b == 0:
        return MannWhitney(n_a, n_b, None, None, resamples=resamples, seed=seed)
    centre = n_a * n_b / 2
    pooled = np.concatenate([a, b])
    if np.all(pooled == pooled[0]):
        # All values identical: every permutation is as extreme, p = 1.
        return MannWhitney(n_a, n_b, float(centre), 1.0, resamples=resamples, seed=seed)
    ranks = stats.rankdata(pooled)
    offset = n_a * (n_a + 1) / 2
    u = float(ranks[:n_a].sum() - offset)
    observed = abs(u - centre)
    rng = np.random.default_rng(seed)
    extreme, done = 0, 0
    while done < resamples:
        size = min(_MWU_CHUNK, resamples - done)
        shuffled = rng.permuted(np.tile(ranks, (size, 1)), axis=1)
        permuted_u = shuffled[:, :n_a].sum(axis=1) - offset
        extreme += int(np.count_nonzero(np.abs(permuted_u - centre) >= observed - MWU_TOLERANCE))
        done += size
    return MannWhitney(n_a, n_b, u, (extreme + 1) / (resamples + 1), resamples=resamples, seed=seed)


def holm(p_values: dict[str, float | None], alpha: float = ALPHA) -> dict[str, dict]:
    """Holm step-down adjustment over a fixed family.

    A missing p-value (test not computable) does not shrink the family: it
    enters as p = 1 (never rejected) and is flagged `missing`, so the family
    size is always len(p_values). Rejection is strict: p_holm < alpha."""
    m = len(p_values)
    entries = sorted(((1.0 if p is None else float(p)), name) for name, p in p_values.items())
    out: dict[str, dict] = {}
    running = 0.0
    for rank, (p, name) in enumerate(entries):
        # Adjusted p-values are made monotone, so "p_holm < alpha" is
        # exactly Holm's sequential rejection rule.
        running = max(running, min(1.0, (m - rank) * p))
        out[name] = {"p": p_values[name], "p_used": p, "p_holm": running, "reject": running < alpha,
                     "missing": p_values[name] is None, "family_size": m}
    return out


@dataclass
class BootstrapCI:
    estimate: float | None
    ci_low: float | None
    ci_high: float | None
    resamples: int
    seed: int


def bootstrap_median_difference(a, b, resamples: int = BOOTSTRAP_RESAMPLES, seed: int = BOOTSTRAP_SEED, confidence: float = 0.95) -> BootstrapCI:
    """median(a) − median(b) with a percentile bootstrap interval; each group
    is resampled independently with replacement; fixed seed."""
    a, b = np.asarray(list(a), dtype=float), np.asarray(list(b), dtype=float)
    if len(a) == 0 or len(b) == 0:
        return BootstrapCI(None, None, None, resamples, seed)
    rng = np.random.default_rng(seed)
    ia = rng.integers(0, len(a), size=(resamples, len(a)))
    ib = rng.integers(0, len(b), size=(resamples, len(b)))
    diffs = np.median(a[ia], axis=1) - np.median(b[ib], axis=1)
    tail = (1 - confidence) / 2 * 100
    low, high = np.percentile(diffs, [tail, 100 - tail])
    return BootstrapCI(float(np.median(a) - np.median(b)), float(low), float(high), resamples, seed)


@dataclass
class Fisher:
    table: list[list[int]]
    odds_ratio: float | None
    p_value: float | None


def fisher_exact(successes_a: int, n_a: int, successes_b: int, n_b: int) -> Fisher:
    """Two-sided Fisher exact test on [[s_a, n_a−s_a], [s_b, n_b−s_b]]."""
    table = [[successes_a, n_a - successes_a], [successes_b, n_b - successes_b]]
    if n_a == 0 or n_b == 0:
        return Fisher(table, None, None)
    result = stats.fisher_exact(table, alternative="two-sided")
    odds = float(result.statistic)
    return Fisher(table, odds if np.isfinite(odds) else None, float(result.pvalue))


# --- S2 supplementary study (pre-registration S2 v0.2.1) -------------------


@dataclass
class ProportionDifference:
    """p_a − p_b with a Newcombe hybrid score interval (method 10)."""
    successes_a: int
    trials_a: int
    successes_b: int
    trials_b: int
    estimate: float | None
    ci_low: float | None
    ci_high: float | None
    method: str = "newcombe-hybrid-score (method 10)"


def wilson_interval(successes: int, trials: int, confidence: float = 0.95) -> tuple[float, float] | None:
    """Wilson score interval for one proportion (no continuity correction)."""
    if trials <= 0:
        return None
    z = float(stats.norm.ppf(0.5 + confidence / 2))
    p = successes / trials
    centre = (p + z * z / (2 * trials)) / (1 + z * z / trials)
    half = z * np.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials)) / (1 + z * z / trials)
    return max(0.0, float(centre - half)), min(1.0, float(centre + half))


def newcombe_difference(successes_a: int, trials_a: int, successes_b: int, trials_b: int, confidence: float = 0.95) -> ProportionDifference:
    """Newcombe (1998) method 10: the interval for p_a − p_b built from the two
    Wilson score intervals. Defined for every k/n including 0/n and n/n."""
    wa = wilson_interval(successes_a, trials_a, confidence)
    wb = wilson_interval(successes_b, trials_b, confidence)
    if wa is None or wb is None:
        return ProportionDifference(successes_a, trials_a, successes_b, trials_b, None, None, None)
    pa, pb = successes_a / trials_a, successes_b / trials_b
    (la, ua), (lb, ub) = wa, wb
    d = pa - pb
    low = d - float(np.sqrt((pa - la) ** 2 + (ub - pb) ** 2))
    high = d + float(np.sqrt((ua - pa) ** 2 + (pb - lb) ** 2))
    return ProportionDifference(successes_a, trials_a, successes_b, trials_b, d, max(-1.0, low), min(1.0, high))
