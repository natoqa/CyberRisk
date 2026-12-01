# Contrato científico y trazabilidad

Fuente primaria facilitada por el usuario: Ericson Renato Quiñones Arriaga y Ernesto David Guevara Sánchez, Universidad Nacional de Trujillo, «Verificación formal y síntesis robusta de umbrales en políticas aditivas de priorización de vulnerabilidades», versión V7. El artículo documenta la política instrumental y no incluye el módulo original radar.py. La especificación de producto proviene de la solicitud pegada.

La matriz indica destinos y resultados esperados. El informe de reproducción registrará las verificaciones ejecutadas.

| Referencia V7 | Módulo y función | Ruta prevista bajo /api/v1 | Verificación de aceptación |
| --- | --- | --- | --- |
| §3.2, ecuaciones 1–2, Tablas 2–3 | scoring.evaluate | POST /risk/evaluate | Precedencia KEV, límites 30/55/80, alerta cierta con E=1/2 incluso en Baja. |
| Proposición 1 | reachability.reachability | POST /policies/{id}/audit | Alta inalcanzable a 55, máximo no-KEV 50; hueco abierto (35,40), Media inalcanzable para b=36 y t=39 con pesos 5/1/20. |
| Proposición 2 | consistency.consistency | POST /policies/{id}/audit | U=37,5 nominal; t=37,49 contradice con E=0,4998, V=10 y C=5, R=37,495; t=37,5 satisface. |
| Proposición 3, Tablas 9 y 11 | robust.synthesize | POST /policies/synthesize | ±10 %, L=41,25, B=45, t*=43,125, margen=1,875. En ρ=1/7 solo queda 300/7 con cobertura nula; a 15 % el conjunto es vacío. |
| §3.3.2, Tabla 5 | uncertainty.uncertainty | POST /risk/evaluate | E ausente, K=0, V=10, C=5: [25,50], tres etiquetas con t=40, alerta indeterminada. Compatibilidad conjunta exacta. |
| Algoritmo 1, Tablas 3–5 | experiments.baseline y experiments.missing | POST /experiments/{id}/run | 102 010 completos, 2 030 incompletos, transición única Media→Alta (3 117); ambigüedades 478/325/5. |
| Algoritmo 2, Tabla 6 | experiments.factorial | POST /experiments/factorial/run | 24/24 coincidencias, 1 224 120 estados, 6 casos con categoría inalcanzable, 14 contradicciones y 4 conformes. |
| Algoritmo 3, Tablas 7–9 | experiments.boundaries y experiments.sensitivity | POST /experiments/{id}/run | Seis casos, discrepancias de cuadrícula y envolvente, seis ponderaciones, 0–15,84 % a t=40. |
| Algoritmo 4, Tablas 10–11 | oracle.feasible y experiments.oracle_comparison | POST /experiments/oracle/run | 24/24, 6/6, 81/81 coincidencias. Fourier–Motzkin conserva estrictas. |
| §5.2 | policy.audit y robust.synthesize | POST /policies/{id}/activate | Rechazo de categorías globales inalcanzables, contradicciones, y falta de cobertura positiva cuando la caja es obligatoria. |

## Alcance e hipótesis

Los dominios son rectangulares, E∈[0,1], V∈[0,Vmax] y C discreto positivo. Se comprueba el orden 0<b<t<h≤H. Para la proposición 2, 0<a<1 garantiza que U no se alcanza. El límite continuo considera entradas que la rejilla puede perder. El ejemplo de borde de la banda Media usa E=0,0006, V=0 y C=1 para R=2,015.

La proposición 3 requiere m(w)<b<M(w)<h para toda la caja y conectividad uniforme. Los peores extremos son exactos por monotonía. Para cada par de criticidades consecutivas se exige que la amplitud mínima wE+wV·Vmax sea al menos la mayor separación wC·ΔC. La caja perturba wE, wV y wC. El peso KEV no interviene en esas condiciones por precedencia. Aplicar un punto medio interior exige b<L<B<h.

El artículo usa análisis continuo y experimentos de diseño determinista, no datos de prevalencia ni validación predictiva. Referencias oficiales de las señales y cuotas de hosting se documentarán junto con sus integraciones.
