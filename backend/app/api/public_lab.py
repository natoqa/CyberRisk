from collections import Counter
from fractions import Fraction as Q
from functools import lru_cache
from itertools import product

from fastapi import APIRouter, HTTPException

from cyberrisk_engine.audit import audit
from cyberrisk_engine.experiments import grid
from cyberrisk_engine.policy import ORIGINAL, PRESETS, Priority, exact
from cyberrisk_engine.scoring import evaluate

from .policies import Simulation

router = APIRouter(prefix="/public", tags=["public lab"])


@router.post("/regions")
def regions(data: Simulation):
    policy = data.config.policy() if data.config else PRESETS[data.preset]
    if data.k is None or data.c is None:
        raise HTTPException(422, "SELECT_KEV_AND_CRITICALITY")
    points = []
    for i, j in product(range(21), repeat=2):
        e, v = Q(i, 20), policy.vmax * Q(j, 20)
        points.append((e, v, evaluate(data.k, e, v, data.c, policy).priority))
    return exact({"points": points, "alert": policy.alert, "vmax": policy.vmax})


@router.get("/compare")
@lru_cache(maxsize=1)
def compare():
    result = {}
    original = tuple(row[6] for row in grid(ORIGINAL, (0, 1)))
    for name, policy in PRESETS.items():
        counts, transitions = Counter(), Counter()
        for before, row in zip(original, grid(policy, (0, 1)), strict=True):
            after = row[6]
            counts[after] += 1
            if before != after:
                transitions[before + "→" + after] += 1
        result[name] = {"threshold": policy.high, "audit": audit(policy),
                        "distribution": {label: counts[label] for label in Priority},
                        "transitions_from_original": dict(transitions)}
    return exact(result)
