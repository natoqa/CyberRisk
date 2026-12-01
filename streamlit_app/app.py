"""Standalone public lab for the V7 article."""

import json
import time
from collections import defaultdict
from dataclasses import replace
from fractions import Fraction as Q
from itertools import product
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from cyberrisk_engine import __version__
from cyberrisk_engine.audit import audit
from cyberrisk_engine.experiments import EXPERIMENTS
from cyberrisk_engine.policy import PRESETS, Policy, Priority, exact
from cyberrisk_engine.robust import synthesize
from cyberrisk_engine.scoring import evaluate
from cyberrisk_engine.uncertainty import uncertainty

ROOT = Path(__file__).resolve().parents[1]
st.set_page_config(page_title="CyberRisk Intelligence — Scientific Lab", page_icon="🔬", layout="wide")
language = st.sidebar.radio("Idioma / Language", ["Español", "English"])


def tr(es, en):
    return es if language == "Español" else en


LABELS = {
    Priority.LOW: tr("Baja", "Low"),
    Priority.MEDIUM: tr("Media", "Medium"),
    Priority.HIGH: tr("Alta", "High"),
    Priority.CRITICAL: tr("Crítica", "Critical"),
}
COLORS = ["#1c8a64", "#b9892d", "#d7682e", "#b93e59"]
EXPERIMENT_NAMES = {
    "baseline": tr("Política original y nominal", "Original and nominal policies"),
    "factorial": tr("Enumeración factorial", "Factorial enumeration"),
    "boundaries": tr("Casos de frontera", "Boundary cases"),
    "oracle": tr("Oráculo Fourier–Motzkin", "Fourier–Motzkin oracle"),
    "missing": tr("Señales ausentes", "Missing signals"),
    "sensitivity": tr("Sensibilidad y cobertura", "Sensitivity and coverage"),
}


def title():
    st.title("CyberRisk Intelligence — Scientific Lab")
    st.caption(tr("Universidad Nacional de Trujillo · Especificación matemática V7", "Universidad Nacional de Trujillo · Mathematical specification V7"))
    st.info(tr("Los experimentos usan estados sintéticos deterministas. R es un índice ordinal de política.",
               "The experiments use deterministic synthetic states. R is an ordinal policy index."))


def download(result, label, filename, key):
    st.download_button(label, json.dumps(exact(result), ensure_ascii=False, indent=2), filename,
                       mime="application/json", key=key)


def as_row(result):
    return {key: json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else value
            for key, value in exact(result).items()}


def show_table(rows):
    st.dataframe(pd.DataFrame([as_row(row) for row in rows]), hide_index=True, width="stretch")


def theory():
    st.subheader(tr("Verificación formal y síntesis robusta de umbrales en políticas aditivas de priorización de vulnerabilidades",
                    "Formal Verification and Robust Threshold Synthesis for Additive Vulnerability Prioritization Policies"))
    st.write("Ericson Renato Quiñones Arriaga · Ernesto David Guevara Sánchez")
    st.write(tr("Las proposiciones caracterizan la alcanzabilidad, la coherencia con la alerta y la síntesis escalar ante cambios de pesos.",
                "The propositions characterize reachability, alert consistency and scalar synthesis under changing weights."))
    st.latex(r"R = \min\{100,50K+25E+1.5V+2C\},\qquad A=\mathbf{1}(K=1\ ee\ E\ge 0.5)")
    st.markdown(tr(
        "**Proposición 1.** Las bandas semiabiertas se intersectan con la unión de intervalos por criticidad. "
        "**Proposición 2.** Alta o Crítica implica alerta exactamente cuando el umbral Alta es al menos el supremo sin alerta. "
        "**Proposición 3.** Una caja de pesos admisible permite exigir cobertura geométrica positiva usando L ≤ t < B.",
        "**Proposition 1.** Intersect the half-open bands with the union of intervals by criticality. "
        "**Proposition 2.** High or Critical implies alert exactly when the High threshold is at least the no-alert supremum. "
        "**Proposition 3.** For an admissible weight box, positive geometric coverage requires L ≤ t < B."))
    st.markdown(tr("Fuentes de señales del contrato", "Signal sources in the contract"))
    st.markdown("- [NIST NVD](https://nvd.nist.gov/developers/vulnerabilities)\n"
                "- [FIRST CVSS](https://www.first.org/cvss/) · [FIRST EPSS](https://www.first.org/epss/)\n"
                "- [CISA KEV](https://github.com/cisagov/kev-data)")


@st.cache_data(max_entries=12)
def classification_plot(policy, k, c):
    values = defaultdict(list)
    for i, j in product(range(21), repeat=2):
        e, v = Q(i, 20), policy.vmax * j / 20
        result = evaluate(k, e, v, c, policy)
        values[result.priority].append((float(e), float(v)))
    return dict(values)


def make_map(policy, k, c):
    fig = go.Figure()
    points = classification_plot(policy, k, c)
    for label, color, symbol in zip(Priority, COLORS, ("circle", "diamond", "square", "triangle-up"), strict=True):
        rows = np.asarray(points.get(label, []))
        if rows.size:
            fig.add_trace(go.Scatter(x=rows[:, 0], y=rows[:, 1], name=LABELS[label], mode="markers",
                                     marker={"color": color, "symbol": symbol, "size": 7}))
    fig.add_vline(x=float(policy.alert), line_dash="dash", annotation_text=tr("Umbral de alerta", "Alert threshold"))
    fig.update_layout(xaxis_title="EPSS", yaxis_title="CVSS", height=430)
    st.plotly_chart(fig, width="stretch")


def input_policy():
    name = st.selectbox(tr("Política", "Policy"), list(PRESETS), index=1)
    policy = PRESETS[name]
    with st.expander(tr("Editar pesos, umbrales y dominio", "Edit weights, thresholds and domain")):
        columns = st.columns(3)
        fields = {}
        names = {
            "kev": tr("Peso KEV", "KEV weight"), "epss": tr("Peso EPSS", "EPSS weight"),
            "cvss": tr("Peso CVSS", "CVSS weight"), "criticality": tr("Peso criticidad", "Criticality weight"),
            "medium": LABELS[Priority.MEDIUM], "high": LABELS[Priority.HIGH], "critical": LABELS[Priority.CRITICAL],
            "vmax": tr("CVSS máximo", "Maximum CVSS"), "cap": tr("Tope", "Cap"),
            "alert": tr("Umbral alerta", "Alert threshold"), "rho": tr("Perturbación", "Perturbation"),
        }
        for i, (field, text) in enumerate(names.items()):
            fields[field] = columns[i % 3].text_input(text, exact(getattr(policy, field)), key=name + field)
        fields["levels"] = st.multiselect(tr("Criticidades", "Criticalities"), list(range(1, 6)),
                                         list(policy.levels), key=name + "levels")
    return Policy.from_mapping(fields)


def evaluator():
    try:
        policy = input_policy()
    except ValueError as error:
        st.error(str(error))
        return
    fields = st.columns(4)
    k = fields[0].selectbox("KEV", [0, 1, None], format_func=lambda value: tr("Desconocido", "Unknown") if value is None else str(value))
    c = fields[1].selectbox(tr("Criticidad", "Criticality"), [*policy.levels, None],
                            index=len(policy.levels) - 1, format_func=lambda value: tr("Desconocida", "Unknown") if value is None else str(value))
    missing_e = fields[2].checkbox(tr("EPSS ausente", "Missing EPSS"))
    e = fields[2].text_input("EPSS", "0.6", disabled=missing_e)
    missing_v = fields[3].checkbox(tr("CVSS ausente", "Missing CVSS"))
    v = fields[3].text_input("CVSS", exact(policy.vmax), disabled=missing_v)
    try:
        result = uncertainty(k, None if missing_e else e, None if missing_v else v, c, policy)
    except ValueError as error:
        st.error(str(error))
        return
    summary = exact(result)
    scores = summary["score"]
    st.metric(tr("Índice ordinal", "Ordinal score"), "—" if scores is None else " – ".join(dict.fromkeys(scores)))
    st.write(" · ".join(LABELS[p] for p in result["possible_priorities"]))
    st.write(tr("Alerta", "Alert"), summary["alert"])
    st.json(summary, expanded=False)
    if st.toggle(tr("Ver mapa de regiones", "View region map")) and k is not None and c is not None:
        make_map(policy, k, c)
    report = audit(policy)
    st.subheader(tr("Proposiciones 1–3 y oráculo", "Propositions 1–3 and oracle"))
    col_a, col_b, col_c = st.columns(3)
    col_a.metric(tr("Máximo no‑KEV", "Non-KEV maximum"), exact(report["reachability"]["max_non_kev"]))
    col_b.metric(tr("Supremo sin alerta", "No-alert supremum"), exact(report["consistency"]["upper_supremum_raw"]))
    col_c.metric(tr("Máxima holgura", "Maximum slack threshold"), exact(report["robustness"].get("optimal_threshold")) or "—")
    for key, label in (("reachability", tr("Alcanzabilidad exacta", "Exact reachability")),
                       ("consistency", tr("Coherencia y contraejemplo", "Consistency and counterexample")),
                       ("robustness", tr("Síntesis robusta", "Robust synthesis")),
                       ("oracle", tr("Oráculo racional", "Rational oracle")),
                       ("coverage", tr("Cobertura geométrica", "Geometric coverage"))):
        with st.expander(label):
            st.json(exact(report[key]))
    download({"policy": policy, "evaluation": result, "audit": report}, tr("Guardar evaluación JSON", "Download assessment JSON"), "scientific-assessment.json", "audit-download")


@st.cache_data(max_entries=len(EXPERIMENTS))
def experiment(slug):
    started = time.perf_counter_ns()
    result = EXPERIMENTS[slug]()
    return result, (time.perf_counter_ns() - started) // 1_000_000


def run_experiment():
    slug = st.selectbox(tr("Experimento", "Experiment"), list(EXPERIMENTS), format_func=EXPERIMENT_NAMES.get)
    if st.button(tr("Ejecutar experimento", "Run experiment"), type="primary"):
        with st.spinner(tr("Ejecutando el motor", "Running the engine")):
            st.session_state["latest_experiment"] = slug
            experiment(slug)
    if st.session_state.get("latest_experiment") != slug:
        return
    result, duration = experiment(slug)
    st.caption(f"v{__version__} · {duration} ms")
    if slug == "sensitivity":
        rows = result["weighted_coverage"]
        fig = go.Figure()
        for name in dict.fromkeys(row["measure"] for row in rows):
            measures = [row for row in rows if row["measure"] == name]
            fig.add_trace(go.Scatter(x=[float(row["threshold"]) for row in measures],
                                     y=[float(row["coverage"] * 100) for row in measures],
                                     mode="lines+markers", name=name))
        fig.update_layout(xaxis_title="t", yaxis_title="Alta / High (%)")
        st.plotly_chart(fig, width="stretch")
        show_table(rows)
    elif slug == "boundaries":
        show_table(result)
    elif slug == "oracle":
        show_table(result["groups"])
    elif slug == "factorial":
        st.metric(tr("Coincidencias exactas", "Exact agreements"), result["agreements"])
        show_table(result["cases"])
    elif slug == "missing":
        show_table(result["patterns"])
    else:
        show_table(result["thresholds"])
    st.json(exact(result), expanded=False)
    rows = result if isinstance(result, list) else [result]
    table = pd.DataFrame([as_row(row) for row in rows])
    st.download_button(tr("Descargar CSV", "Download CSV"), table.to_csv(index=False), slug + ".csv", "text/csv")
    download({"slug": slug, "version": __version__, "duration_ms": duration, "result": result},
             tr("Descargar JSON", "Download JSON"), slug + ".json", "experiment-download")


def comparison():
    measure = st.text_input(tr("Perturbación relativa exacta (ρ)", "Exact relative perturbation (ρ)"), "0.10")
    rows = []
    try:
        for name, policy in PRESETS.items():
            report = audit(policy)
            box = synthesize(replace(policy, rho=measure))
            rows.append({"policy": name, "t": policy.high, "consistency": report["consistency"]["consistent"],
                         "reachable": report["reachability"]["reachable"],
                         "geometric_high": report["coverage"][Priority.HIGH],
                         "robustness": box["applicable"] and box["policy_threshold_robust"],
                         "L": box.get("L"), "B": box.get("B"), "t*": box.get("optimal_threshold")})
    except ValueError as error:
        st.error(str(error))
        return
    show_table(rows)
    download(rows, tr("Descargar comparación", "Download comparison"), "comparison.json", "compare-download")


def datasets():
    manifest = ROOT / "datasets" / "metadata" / "manifest.json"
    if not manifest.is_file():
        st.info(tr("Genera los datasets con scripts/generate_datasets.py.", "Generate datasets with scripts/generate_datasets.py."))
        return
    entries = json.loads(manifest.read_text(encoding="utf-8"))["items"]
    show_table(entries)
    for entry in entries:
        file = ROOT / "datasets" / entry["area"] / entry["file"]
        st.download_button(file.name, file.read_bytes(), file.name,
                           "application/gzip" if file.suffix == ".gz" else "text/csv", key=file.name)


title()
pages = {
    tr("Fundamentos", "Foundations"): theory,
    tr("Evaluador y proposiciones", "Evaluator and propositions"): evaluator,
    tr("Comparador", "Comparison"): comparison,
    tr("Experimentos", "Experiments"): run_experiment,
    "Datasets": datasets,
}
pages[st.sidebar.radio(tr("Navegación", "Navigation"), list(pages))]()
