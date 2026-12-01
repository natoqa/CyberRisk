# CyberRisk Intelligence

CyberRisk Intelligence supports defensive vulnerability triage by asset–CVE association. It combines an operational React workspace, a FastAPI and PostgreSQL backend, and a standalone Streamlit laboratory. Both applications use the same exact Python engine to verify the rules in the V7 article by Ericson Renato Quiñones Arriaga and Ernesto David Guevara Sánchez.

CVSS measures technical severity. EPSS estimates the likelihood of CVE exploitation, KEV records observed exploitation, asset criticality adds context, and the calculated R score is an ordinal policy index. The experiments measure the deterministic design space of the policy.

## Local start

Place local database and JWT credentials in a copy of `.env.example` named `.env`. Configure the initial administrator email and password to operate the private workspaces.

```sh
docker compose --profile lab up --build
```

Open `http://localhost:5173` for the workspace, `http://localhost:8000/docs` for OpenAPI and `http://localhost:8501` for the Scientific Lab. The seed policies start as drafts. A permitted administrator can approve and activate a version explicitly in Policy Lab. Public simulations and experiments are available before sign-in.

## Scientific results

| Artifact | Reproduction target |
| --- | --- |
| Original policy | High at 55 is unreachable. The maximum non-KEV score is 50. |
| Nominal policy | The only change across 102,010 grid points is Medium → High for 3,117 points. |
| Robust policy | At ±10% weights, the positive-coverage interval is [41.25, 45), with maximum slack at 43.125 and a margin of 1.875. |
| Independent oracle | 111 configurations across the original, directed and rational case groups. |
| Missing data | The reported score interval and jointly feasible priority and alert pairs preserve ambiguity. |

## Documentation

- [Spanish README](README.es.md) and [installation guide](docs/install.md)
- [Software architecture and data dictionary](docs/architecture.md) and [functional specification](docs/functional-spec.md)
- [Scientific traceability](docs/scientific-traceability.md) and [reproducible datasets](datasets/README.md)
- [User guide](docs/user-guide.md), [REST API](docs/api.md) and [Scientific Lab](streamlit_app/README.md)
- [Deployment guide](docs/deployment.md), [security notes](SECURITY.md) and [test results](docs/verification.md)
- [Contributing](CONTRIBUTING.md), [license](LICENSE) and [citation](CITATION.cff)

This product uses the NVD API but is not endorsed or certified by the NVD. EPSS data are attributed to FIRST and Empirical Security. The KEV feed is maintained by CISA.
