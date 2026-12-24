# Plan de trabajo — CAN-Secure

Estado de `main` al 15 de diciembre de 2026: 14/14 pruebas de integración pasan y la comparación
detecta 9/9 ataques (100 %) contra 0/9 sin protección, con 0 alertas falsas en 30 mensajes benignos.

El proyecto no cambia de rumbo. La prioridad es responder la observación del asesor (CAN no tiene
seguridad por diseño) explicando por qué CAN-Secure tiene sentido, y recuperar el trabajo que quedó
fuera de `main`.

## Tareas

Cada tarea se trabaja en su propia rama y entra a `main` por PR (ver [CONTRIBUTING.md](../CONTRIBUTING.md)).
Cada tarea tiene su issue en GitHub, asignado a su responsable, y está en el tablero
[CAN-Secure — Tareas del equipo](https://github.com/users/MrDeveloper25/projects/13).
Las instrucciones completas de cada tarea, como están en Classroom, se guardan en
[tareas-classroom.md](tareas-classroom.md). Los códigos se conservan aunque cambie el responsable.
Al abrir el PR de una tarea, escribe `Closes #N` con el número de su issue para que se cierre al fusionar.

| Código | Issue | Tarea | Responsable | Rama | Depende de |
|---|---|---|---|---|---|
| O1 | #8 | Investigar por qué CAN se diseñó sin seguridad (red cerrada, tiempo real, 8 bytes, arbitraje, costo), con fuentes | Omar | `docs/por-que-can` | — |
| O2 | #9 | Comparar CAN-Secure con AUTOSAR SecOC y CANsec (CiA 613-2): qué hace igual, qué distinto y por qué | Omar | `docs/por-que-can` | — |
| O3 | #15 | Alerta autenticada de `failure_policy.py` al IDS, sin bloquear el ID (bloquearlo permitiría silenciar a una ECU legítima), con prueba en `manual_test` | Omar | `feat/alerta-fallos` | A5, A7 |
| O4 | #20 | README final: nueva justificación (O1, O2) y sección de límites | Omar | `docs/readme` | O1, O2, A1 |
| O5 | #27 | Demostrar los límites del sistema en el bus virtual: `eval/limites.py` y `docs/limites.md` | Omar | `feat/demo-limites` | — |
| A1 | #10 | Modelo de amenazas: qué ataques frena CAN-Secure y cuáles no (DoS solo se detecta; una ECU comprometida conoce la clave compartida) | Andrés | `docs/modelo-amenazas-v2` | — |
| A2 | #13 | Recuperar `tests/test_core.py` de `refactor/estructura-ejecutable` adaptado a AES-GCM | Omar | `test/unitarias` | — |
| A3 | #18 | CI en GitHub Actions: pruebas unitarias, `manual_test --all` y `comparison --runs 1` en Windows y Linux | Said | `chore/ci` | A2 |
| A4 | #14 | Hacer configurable el DoS de `eval.baseline_run` (hoy 10,000 frames) | Andrés | `fix/baseline-dos` | — |
| A5 | #24 | Reforzar el reensamblador: un frame falso no anula un mensaje legítimo y una ráfaga en un ID no bloquea a los demás | Andrés | `fix/reensamblador` | — |
| A6 | #28 | Acelerar las claves persistentes y conservar el anti-replay después de un reinicio | Andrés | `perf/claves-persistentes` | — |
| A7 | #25 | Activar el cambio de velocidad de CAN-FD (`bitrate_switch`) en `SecureECU` | Andrés | `feat/bitrate-switch` | S1 |
| S1 | #11 | Medir el costo de la seguridad: AES-GCM en CAN-FD frente a MAC truncado en CAN clásico (como SecOC) | Said | `feat/costo-seguridad` | — |
| S2 | #17 | Recuperar `gui.py` y `core/config.py` de `refactor/estructura-ejecutable` adaptados a AES-GCM; GUI como opción de `run.bat` | Said | `feat/gui-aes-gcm` | A2 |
| S3 | #12 | Orden del repositorio: `.gitignore`, `setup_vcan.sh`, `results/`, plantillas, este plan | Said | `chore/organizar-repositorio` | — |
| S4 | #19 | Permisos de administrador y protección de `main` (PR obligatorio, 1 aprobación, CI en verde) | Said | — | A3 |
| S5 | #23 | Cerrar la fase 1 en `main` y decidir el hardware del banco de pruebas | Said | — | O1, O2, A1 |
| S6 | #26 | Corregir las falsas alarmas del IDS: umbral configurable y `comparison` procesa todos los frames | Said | `fix/umbral-ids` | — |
| S7 | #29 | Repetir la medición del costo con el sistema corregido | Said | `docs/costo-final` | A5, A7 |
| R1 | #16 | Respuesta al asesor con O1, O2, A1 y S1: CAN no tiene seguridad por diseño, la industria la agrega con una capa encima (SecOC, CANsec), y CAN-Secure es esa capa con prevención más detección y límites medidos | Los tres | `docs/respuesta-asesor` | O1, O2, A1, S1 |

## Reparto

Tareas pendientes de cada quien al 24 de diciembre de 2026. R1 es de los tres.

| Persona | Hasta el 5 de enero | Hasta el 16 de enero | Hasta el 23 de enero |
|---|---|---|---|
| Andrés | Corrección de A1 | A5, A7 | A6, A4 |
| Omar | Corrección de O1 y O2 | A2, O5 | O3, O4 |
| Said | S5 | S6, S2 | S7, A3, S4 |

## Fases

Cada fase es un milestone en GitHub. Las fechas son una propuesta; el equipo las puede mover.

| Fase | Tareas | Fecha límite |
|---|---|---|
| 1. Investigar y ordenar | O1, O2, A1 y S1 en paralelo, más S3 (hecha). Correcciones de O1, O2 y A1, y S5 | 22 de diciembre de 2026; correcciones, 5 de enero de 2027 |
| 2. Responder al asesor | R1, revisada por los tres antes de presentarla | 9 de enero de 2027 |
| 3. Recuperar lo perdido | A2 y después S2, A5, A7, S6 y O5 | 16 de enero de 2027 |
| 4. Completar y automatizar | A3, S4, O3, A4, O4, A6 y S7 | 23 de enero de 2027 |

## Decisiones pendientes

- Confirmar las fechas de las fases con el asesor.
- Hardware del banco de pruebas: el formato AES-GCM necesita CAN-FD y el MCP2515 es CAN clásico.
  Opciones: módulos CAN-FD (por ejemplo MCP2518FD) o un modo con MAC truncado para CAN clásico.
