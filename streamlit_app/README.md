# Scientific Lab

Run from the repository root.

```sh
python -m pip install -r streamlit_app/requirements.txt
python -m streamlit run streamlit_app/app.py
```

Use **Foundations** for the formal contract, **Evaluator and propositions** for exact decisions and witnesses, **Comparison** for preset policies and the relative-weight box, **Experiments** for article reproductions, and **Datasets** for versioned files and SHA-256. The sidebar offers Spanish and English. The Streamlit Settings menu controls the light, dark and system themes.

The standalone lab imports the same engine as the REST API and runs without PostgreSQL or an external AI service. The public data area only uses the repository's generated CSVs and one facts-only CVE record. The in-memory cache is limited to six experiment results and twelve plots.
