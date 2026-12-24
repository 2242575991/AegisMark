"""Exact binomial pilot tests, distinct from payload authentication."""

from __future__ import annotations

import math


def binomial_tail(matches: int, trials: int) -> float:
    """P[X >= matches] for independent fair bits, using integer arithmetic.

    The numerator is exact before float conversion. This null model is not a
    universal false-positive guarantee for correlated or adversarial images.
    """
    if not 0 <= matches <= trials or trials < 0:
        raise ValueError("require 0 <= matches <= trials")
    numerator = sum(math.comb(trials, k) for k in range(matches, trials + 1))
    return numerator / (1 << trials)
