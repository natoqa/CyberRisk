"""Exact normalized geometric coverage for rectangular signal domains."""

from fractions import Fraction as Q

from .policy import Priority


def _cdf(y, x_span, y_span):
    def positive_square(value):
        return max(value, 0) ** 2

    return (positive_square(y) - positive_square(y - x_span)
            - positive_square(y - y_span) + positive_square(y - x_span - y_span)
            ) / (2 * x_span * y_span)


def geometric_coverage(policy):
    totals = {label: Q(0) for label in Priority}
    x_span, y_span = policy.epss, policy.cvss * policy.vmax
    for c in policy.levels:
        origin = policy.criticality * c
        for label, low, high in policy.bands:
            upper = Q(1) if high is None else _cdf(high - origin, x_span, y_span)
            totals[label] += upper - _cdf(low - origin, x_span, y_span)
    return {label: measure / len(policy.levels) for label, measure in totals.items()}
