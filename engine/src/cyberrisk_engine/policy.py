"""Policy contract, stable decision codes and exact wire representation."""

from dataclasses import asdict, dataclass, fields, is_dataclass, replace
from decimal import Decimal
from enum import StrEnum
from fractions import Fraction as Q


class Priority(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Alert(StrEnum):
    CERTAIN = "CERTAIN"
    RULED_OUT = "RULED_OUT"
    INDETERMINATE = "INDETERMINATE"


def rational(value):
    if isinstance(value, bool) or not isinstance(value, (str, int, Decimal, Q)):
        raise ValueError("Use an integer, exact decimal or fraction p/q")
    if isinstance(value, str) and (len(value) > 80 or "e" in value.lower()):
        raise ValueError("Use plain decimal or fractional notation")
    try:
        return Q(value)
    except (ValueError, ZeroDivisionError, OverflowError) as error:
        raise ValueError("Invalid rational value") from error


@dataclass(frozen=True, slots=True)
class Policy:
    kev: Q = Q(50)
    epss: Q = Q(25)
    cvss: Q = Q(3, 2)
    criticality: Q = Q(2)
    medium: Q = Q(30)
    high: Q = Q(55)
    critical: Q = Q(80)
    alert: Q = Q(1, 2)
    cap: Q = Q(100)
    vmax: Q = Q(10)
    levels: tuple[int, ...] = (1, 2, 3, 4, 5)
    rho: Q = Q(0)

    def __post_init__(self):
        for field in fields(self):
            if field.name != "levels":
                object.__setattr__(self, field.name, rational(getattr(self, field.name)))
        if not isinstance(self.levels, (tuple, list)) or not self.levels:
            raise ValueError("At least one criticality level is required")
        if any(type(c) is not int or not 1 <= c <= 5 for c in self.levels):
            raise ValueError("Criticality levels must be integers from 1 to 5")
        if len(set(self.levels)) != len(self.levels):
            raise ValueError("Criticality levels must be distinct")
        object.__setattr__(self, "levels", tuple(sorted(self.levels)))
        if min(self.kev, self.epss, self.cvss, self.criticality) <= 0:
            raise ValueError("Weights must be positive")
        if not 0 < self.medium < self.high < self.critical <= self.cap:
            raise ValueError("Thresholds must satisfy 0 < medium < high < critical <= cap")
        if not 0 < self.alert < 1 or not 0 < self.vmax <= 10 or not 0 <= self.rho < 1:
            raise ValueError("Invalid alert, CVSS domain or perturbation")

    @property
    def bands(self):
        return (
            (Priority.LOW, Q(0), self.medium),
            (Priority.MEDIUM, self.medium, self.high),
            (Priority.HIGH, self.high, self.critical),
            (Priority.CRITICAL, self.critical, None),
        )

    @classmethod
    def from_mapping(cls, values):
        if set(values) - {field.name for field in fields(cls)}:
            raise ValueError("Unknown policy field")
        return cls(**values)


ORIGINAL = Policy()
NOMINAL = replace(ORIGINAL, high=Q(40))
ROBUST = replace(ORIGINAL, high=Q(345, 8), rho=Q(1, 10))
PRESETS = {"original": ORIGINAL, "nominal": NOMINAL, "robust": ROBUST}


def exact(value):
    """Encode rational results without binary floating-point conversion."""
    if isinstance(value, Q):
        if value.denominator == 1:
            return str(value.numerator)
        remainder = value.denominator
        twos = fives = 0
        while remainder % 2 == 0:
            twos += 1
            remainder //= 2
        while remainder % 5 == 0:
            fives += 1
            remainder //= 5
        if remainder != 1:
            return str(value)
        width = max(twos, fives)
        scaled = abs(value.numerator) * (10 ** width // value.denominator)
        digits = str(scaled).zfill(width + 1)
        sign = "-" if value < 0 else ""
        return sign + digits[:-width] + "." + digits[-width:]
    if is_dataclass(value) and not isinstance(value, type):
        return exact(asdict(value))
    if isinstance(value, dict):
        return {key: exact(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [exact(item) for item in value]
    return value
