# Plan de trabajo — CAN-Secure

Estado de `main` al 15 de diciembre de 2026: 14/14 pruebas de integración pasan y la comparación
detecta 9/9 ataques (100 %) contra 0/9 sin protección, con 0 alertas falsas en 30 mensajes benignos.

El proyecto no cambia de rumbo. La prioridad es responder la observación del asesor (CAN no tiene
seguridad por diseño) explicando por qué CAN-Secure tiene sentido, y recuperar el trabajo que quedó
fuera de `main`.

## Tareas

Cada tarea se trabaja en su propia rama y entra a `main` por PR (ver [CONTRIBUTING.md](../CONTRIBUTING.md)).
Al crear el issue de una tarea, usa su código en el título: `[O1] Por qué CAN no tiene seguridad`.

| Código | Tarea | Responsable | Rama | Depende de |
|---|---|---|---|---|
| O1 | Investigar por qué CAN se diseñó sin seguridad (red cerrada, tiempo real, 8 bytes, arbitraje, costo), con fuentes | Omar | `docs/por-que-can` | — |
| O2 | Comparar CAN-Secure con AUTOSAR SecOC y CANsec (CiA 613-2): qué hace igual, qué distinto y por qué | Omar | `docs/por-que-can` | — |
| O3 | Alerta autenticada de `failure_policy.py` al IDS y bloqueo temporal del ID, con prueba en `manual_test` | Omar | `feat/alerta-fallos` | — |
| O4 | README final: nueva justificación (O1, O2) y sección de límites | Omar | `docs/readme` | O1, O2, A1 |
| A1 | Modelo de amenazas: qué ataques frena CAN-Secure y cuáles no (DoS solo se detecta; una ECU comprometida conoce la clave compartida) | Andrés | `docs/modelo-amenazas` | — |
| A2 | Recuperar `tests/test_core.py` de `refactor/estructura-ejecutable` adaptado a AES-GCM | Andrés | `test/unitarias` | — |
| A3 | CI en GitHub Actions: pruebas unitarias, `manual_test --all` y `comparison --runs 1` en Windows y Linux | Andrés | `chore/ci` | A2 |
| A4 | Hacer configurable el DoS de `eval.baseline_run` (hoy 10,000 frames) | Andrés | `fix/baseline-dos` | — |
| S1 | Medir el costo de la seguridad: AES-GCM en CAN-FD frente a MAC truncado en CAN clásico (como SecOC) | Said | `feat/costo-seguridad` | — |
| S2 | Recuperar `gui.py` y `core/config.py` de `refactor/estructura-ejecutable` adaptados a AES-GCM; GUI como opción de `run.bat` | Said | `feat/gui-aes-gcm` | A2 |
| S3 | Orden del repositorio: `.gitignore`, `setup_vcan.sh`, `results/`, plantillas, este plan | Said | `chore/organizar-repositorio` | — |
| S4 | Permisos de administrador y protección de `main` (PR obligatorio, 1 aprobación, CI en verde) | Said | — | A3 |
| R1 | Respuesta al asesor con O1, O2, A1 y S1: CAN no tiene seguridad por diseño, la industria la agrega con una capa encima (SecOC, CANsec), y CAN-Secure es esa capa con prevención más detección y límites medidos | Los tres | `docs/respuesta-asesor` | O1, O2, A1, S1 |

## Fases

1. **Investigar y ordenar:** O1, O2, A1 y S1 en paralelo, más S3.
2. **Responder al asesor:** R1, revisada por los tres antes de presentarla.
3. **Recuperar lo perdido:** A2 y después S2.
4. **Completar y automatizar:** A3, S4, O3, A4 y O4.

## Decisiones pendientes

- Quién tiene permisos de administrador en `MrDeveloper25/CAN-SECURE`.
- Fecha de cada fase y de la entrega de R1.
- Hardware del banco de pruebas: el formato AES-GCM necesita CAN-FD y el MCP2515 es CAN clásico.
  Opciones: módulos CAN-FD (por ejemplo MCP2518FD) o un modo con MAC truncado para CAN clásico.
- Cuenta de GitHub de cada integrante.
