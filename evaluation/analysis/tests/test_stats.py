import unittest

import numpy as np
from scipy import stats as sps

from trustan import stats


class ClopperPearsonTest(unittest.TestCase):
    def test_twenty_of_twenty(self):
        ci = stats.clopper_pearson(20, 20)
        self.assertEqual((ci.estimate, ci.ci_high), (1.0, 1.0))
        self.assertAlmostEqual(ci.ci_low, 0.8315665, places=6)  # (0.025)^(1/20)

    def test_zero_and_middle(self):
        zero = stats.clopper_pearson(0, 20)
        self.assertEqual(zero.ci_low, 0.0)
        self.assertAlmostEqual(zero.ci_high, 1 - 0.8315665, places=6)
        mid = stats.clopper_pearson(10, 20)
        exact = sps.binomtest(10, 20).proportion_ci(method="exact")
        self.assertAlmostEqual(mid.ci_low, exact.low, places=9)
        self.assertAlmostEqual(mid.ci_high, exact.high, places=9)

    def test_empty_and_invalid(self):
        self.assertIsNone(stats.clopper_pearson(0, 0).estimate)
        with self.assertRaises(ValueError):
            stats.clopper_pearson(3, 2)


class MannWhitneyTest(unittest.TestCase):
    def test_matches_scipy_exact_without_ties(self):
        a, b = [1.1, 2.3, 3.1, 4.8, 5.0], [6.2, 7.1, 8.4, 9.0]
        result = stats.mann_whitney(a, b)
        reference = sps.mannwhitneyu(a, b, alternative="two-sided", method="exact")
        self.assertEqual(result.u, reference.statistic)
        self.assertEqual((result.method, result.resamples, result.seed), ("permutation", 100_000, 24018566))
        # exact: complete separation, 2 / C(9, 4); Monte Carlo error ~ 0.0004
        self.assertAlmostEqual(result.p_value, 2 / 126, delta=0.002)
        self.assertAlmostEqual(result.p_value, reference.pvalue, delta=0.002)

    def test_tie_heavy_case_is_not_anti_conservative(self):
        """a = 20 zeros, b = 15 zeros + 5 ones. The normal approximation
        gives p ~ 0.019; the exact permutation p is 2 C(20,5) / C(40,5) ~ 0.047
        (U is fixed by the number of ones drawn into a: hypergeometric)."""
        a, b = [0.0] * 20, [0.0] * 15 + [1.0] * 5
        asymptotic = sps.mannwhitneyu(a, b, alternative="two-sided", method="asymptotic").pvalue
        self.assertAlmostEqual(asymptotic, 0.0195, places=3)
        exact = 2 * sps.hypergeom.pmf(0, 40, 5, 20)
        self.assertAlmostEqual(exact, 0.04712, places=4)
        result = stats.mann_whitney(a, b)
        self.assertEqual(result.u, 150.0)  # 20*20/2 - 20*5/2
        self.assertAlmostEqual(result.p_value, exact, delta=0.004)
        self.assertGreater(result.p_value, 0.04)  # no longer "significant" by the approximation

    def test_deterministic_and_p_formula(self):
        a, b = [1, 2, 2, 3, 5], [2, 4, 4, 6, 7, 7]
        one, two = stats.mann_whitney(a, b), stats.mann_whitney(a, b)
        self.assertEqual(one.p_value, two.p_value)
        # p = (count + 1) / (resamples + 1): never 0, a multiple of 1/(R+1)
        small = stats.mann_whitney([1, 2, 3], [4, 5, 6], resamples=999, seed=1)
        self.assertGreater(small.p_value, 0)
        self.assertAlmostEqual(small.p_value * 1000, round(small.p_value * 1000))
        self.assertAlmostEqual(small.p_value, 0.1, delta=0.03)  # exact 2/20

    def test_degenerate_inputs(self):
        self.assertIsNone(stats.mann_whitney([], [1]).p_value)
        same = stats.mann_whitney([2, 2, 2], [2, 2])
        self.assertEqual((same.p_value, same.u), (1.0, 3.0))


class HolmTest(unittest.TestCase):
    def test_known_adjustment(self):
        out = stats.holm({"a": 0.01, "b": 0.04, "c": 0.03})
        self.assertAlmostEqual(out["a"]["p_holm"], 0.03)
        self.assertAlmostEqual(out["c"]["p_holm"], 0.06)
        self.assertAlmostEqual(out["b"]["p_holm"], 0.06)  # monotone: max(0.04, 0.06)
        self.assertEqual([out[k]["reject"] for k in "abc"], [True, False, False])

    def test_missing_p_enters_as_one_and_keeps_the_family_size(self):
        out = stats.holm({"a": 0.02, "b": None, "c": 0.01})
        self.assertAlmostEqual(out["c"]["p_holm"], 0.03)
        self.assertAlmostEqual(out["a"]["p_holm"], 0.04)  # 2 x 0.02: the family is still 3
        self.assertEqual((out["b"]["p_holm"], out["b"]["reject"], out["b"]["missing"]), (1.0, False, True))
        self.assertEqual({v["family_size"] for v in out.values()}, {3})
        self.assertFalse(out["a"]["missing"])

    def test_rejection_is_strict(self):
        out = stats.holm({"a": 0.025, "b": 0.5})  # p_holm(a) = 0.05 exactly
        self.assertAlmostEqual(out["a"]["p_holm"], 0.05)
        self.assertFalse(out["a"]["reject"])
        self.assertTrue(stats.holm({"a": 0.0249, "b": 0.5})["a"]["reject"])


class BootstrapTest(unittest.TestCase):
    def test_deterministic_with_fixed_seed(self):
        a, b = [10, 12, 11, 13, 15, 14], [20, 21, 19, 22, 25]
        one = stats.bootstrap_median_difference(a, b)
        two = stats.bootstrap_median_difference(a, b)
        self.assertEqual((one.ci_low, one.ci_high), (two.ci_low, two.ci_high))
        self.assertEqual((one.resamples, one.seed), (10_000, stats.BOOTSTRAP_SEED))
        self.assertEqual(one.estimate, float(np.median(a) - np.median(b)))
        self.assertLess(one.ci_high, 0)
        self.assertLessEqual(one.ci_low, one.estimate)
        self.assertNotEqual(stats.bootstrap_median_difference(a, b, seed=1).ci_low, None)

    def test_identical_groups_give_zero_width_interval(self):
        out = stats.bootstrap_median_difference([3, 3, 3], [3, 3])
        self.assertEqual((out.estimate, out.ci_low, out.ci_high), (0.0, 0.0, 0.0))
        self.assertIsNone(stats.bootstrap_median_difference([], [1]).estimate)


class FisherTest(unittest.TestCase):
    def test_matches_scipy(self):
        out = stats.fisher_exact(18, 20, 9, 20)
        reference = sps.fisher_exact([[18, 2], [9, 11]])
        self.assertAlmostEqual(out.p_value, reference.pvalue)
        self.assertEqual(out.table, [[18, 2], [9, 11]])

    def test_empty_group(self):
        self.assertIsNone(stats.fisher_exact(1, 2, 0, 0).p_value)


if __name__ == "__main__":
    unittest.main()
