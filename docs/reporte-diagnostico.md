# CAN-Secure: diagnóstico, plan de mejora y arquitectura propuesta

Estado al 24 de diciembre de 2026.

## Resumen

**CAN-Secure cumple como prototipo académico.** Cifra y autentica los mensajes, rechaza la falsificación y el replay, y detecta inundaciones. Pasa 14 de 14 pruebas de integración y detecta los 9 ataques de la comparación sin aceptar ninguno.

**Todavía no resiste a un atacante que apunte al propio protocolo.** Las pruebas adicionales encontraron cuatro debilidades importantes:

1. Un solo frame falso puede anular un mensaje legítimo.
2. 128 frames falsos bloquean al receptor cerca de 1 segundo.
3. Un receptor que reinicia sin guardar su estado acepta un mensaje repetido.
4. Quien tenga la clave raíz puede suplantar a cualquier ECU, y también dejar fuera a la legítima.

Las tres primeras ya tienen tarea de corrección (A5 y A6). La cuarta es un límite de la clave compartida: se reduce con un cambio de arquitectura.

**Recomendación:** terminar las correcciones antes del 23 de enero sin cambiar el formato, y después evaluar dos cambios de fondo:

- **Un solo frame para mensajes de hasta 38 bytes.** Con 16 bytes, el tiempo de bus bajaría de 472 a 287 µs (39 % menos), y las debilidades 1 y 2 desaparecerían en esos mensajes.
- **Una clave por grupo de mensajes en cada ECU**, en lugar de entregar la clave raíz a todas.

## 1. Qué se ha hecho

| Etapa | Resultado |
|---|---|
| Agosto y septiembre | Diseño inicial, módulos de `core/`, nodos, ataques y simulación con bus virtual |
| Octubre y noviembre | Paso de HMAC a AES-256-GCM, gestión y rotación de claves, estado persistente, 14 pruebas y soporte para Windows |
| 15 de diciembre | Repositorio ordenado, reglas de trabajo, plan por fases e issues |
| 22 y 23 de diciembre | Investigación de CAN (O1), comparación con SecOC y CANsec (O2), modelo de amenazas (A1) y medición del costo (S1) |
| 24 de diciembre | Revisión de todo lo entregado, tareas de corrección y continuación, y reparto parejo |

### Revisión de la fase 1

| Entrega | Lo que aporta | Lo que falta |
|---|---|---|
| O1 y O2, Omar | Explica por qué CAN no tiene seguridad y ubica a CAN-Secure frente a la industria | Pasarla de PDF al repositorio, reforzar dos fuentes y confirmar cada cita |
| A1, Andrés | Primer modelo de amenazas, con pruebas de 10,000 y 20,000 tramas (la de 50,000 hay que repetirla) | Alinearlo con el código: el ID viaja en claro, el DoS solo se detecta y falta el caso de una ECU comprometida |
| S1, Said | Costo medido contra CAN clásico y MAC truncado, con sus límites | Aprobar el PR y comprobar la cita de AUTOSAR |

Ninguna de estas entregas está todavía en `main`.

## 2. Cómo funciona hoy

```mermaid
flowchart LR
    subgraph A[ECU emisora]
        A1[Dato] --> A2[Contador y nonce]
        A2 --> A3[Cifrar con AES-256-GCM]
    end
    A3 -->|"ID: datos cifrados"| BUS[(Bus CAN-FD)]
    A3 -->|"ID+1: nonce y tag"| BUS
    subgraph B[ECU receptora]
        B1[Unir los 2 frames] --> B2[Revisar contador]
        B2 --> B3[Verificar tag y descifrar]
        B3 --> B4[Guardar contador y entregar]
    end
    BUS --> B1
    BUS --> IDS[IDS: repite la verificación y mide la tasa]
```

- **Cada mensaje ocupa dos frames.** El receptor los une por ID y contador, y acepta hasta 59 bytes de datos.
- **Cada ID usa su propia clave,** derivada con HKDF-SHA256 de una clave raíz que hoy comparten todas las ECUs y el IDS.
- **El contador solo avanza después de verificar el tag,** así que un mensaje falso no lo altera.
- **El IDS es pasivo:** detecta y avisa, pero no frena el tráfico.

## 3. Diagnóstico

### Lo que funciona

| Ataque o condición | Resultado |
|---|---|
| Frame sin autenticación o con tag alterado | Rechazado |
| Replay con el receptor encendido | Rechazado |
| Replay después de reiniciar, con estado guardado | Rechazado |
| Ráfaga de DoS | Detectada, no frenada |
| Tráfico benigno, 30 mensajes | Sin alertas falsas a ese ritmo |

### Debilidades de seguridad

| # | Prioridad | Hallazgo | Evidencia | Tarea |
|---|---|---|---|---|
| 1 | Alta | Un frame falso con el siguiente contador ocupa el lugar del legítimo, y ese mensaje se pierde | El receptor entregó el mensaje 1, perdió el 2 y entregó el 3 | A5 |
| 2 | Alta | 128 pares incompletos llenan la tabla del reensamblador, que es común a todos los IDs | Un ataque en `0x200` bloqueó un mensaje de `0x100`; se recuperó tras 1 s | A5 |
| 3 | Alta | El receptor sin estado guardado olvida los contadores al reiniciar | Aceptó el mismo mensaje dos veces | A6 |
| 4 | Alta | La clave raíz permite generar mensajes válidos de cualquier ID | Un nodo suplantó a `0x100`. Como usó un contador muy alto, el emisor real quedó rechazado | Sin tarea; O5 lo demuestra |
| 5 | Media | Bloquear un ID por fallos ayudaría al atacante | Sin clave se provocaron 10 fallos, con un umbral de 3 | O3 ya no bloquea |

### Debilidades de operación

| # | Prioridad | Hallazgo | Evidencia | Tarea |
|---|---|---|---|---|
| 6 | Alta | El IDS confunde tráfico normal con DoS: el umbral es de 50 frames por segundo para todo el bus | Con 30 mensajes legítimos por segundo dio 70 alertas falsas en 2 s | S6 |
| 7 | Alta | Las claves persistentes escriben a disco en cada mensaje | 15.5 ms para enviar y 15.5 ms para recibir (medianas): unos 64 mensajes por segundo como máximo | A6 |
| 8 | Media | `SecureECU` no activa el cambio de velocidad de CAN-FD | Un mensaje de 16 bytes tardaría 1524 µs en vez de 472 µs (calculado) | A7 |
| 9 | Media | La ECU y el IDS repiten el mismo proceso de verificación en dos archivos | `secure_ecu.py` e `ids_monitor.py`; cada corrección se hace dos veces | Sin tarea |

### Debilidades de evaluación

- **El "0 de 9" sin protección no es una medición de detección.** El modo sin protección no tiene ningún clasificador, así que nunca podría detectar algo. Una comparación más justa mediría cuántos mensajes maliciosos acepta una aplicación en cada modo.
- **El "100 %" cubre 3 ataques definidos por el equipo.** No incluye los de las debilidades 1 a 4.
- **En ráfagas grandes, el IDS no procesa todo** porque la comparación solo escucha 0.2 s. Lo corrige S6.
- **No hay hardware.** El tiempo de bus es calculado y el de CPU viene de una PC, no de un microcontrolador.

### Cuellos de botella del equipo

| Cuello de botella | Qué frena | Qué hacer |
|---|---|---|
| PR sin aprobar | Toda la fase 1 sigue fuera de `main` | Revisar en menos de 48 horas |
| A5 y A7 | La corrección de O3 y S7 dependen de ellas | Hacerlas primero en la fase 3 |
| A2 | S2 y A3 dependen de ella, y S4 depende de A3 | Omar la entrega por partes |
| Decisión de hardware | Toda medición física | Tomarla en S5, a más tardar el 5 de enero |
| Conocimiento repartido | Solo una persona puede explicar cada parte | Cada PR lo revisa alguien que no hizo ese módulo |

## 4. Plan de mejora

### Con tarea asignada, hasta el 23 de enero

| Fecha | Andrés | Omar | Said | Resultado |
|---|---|---|---|---|
| 5 ene | Corrección de A1 | Corrección de O1 y O2 | S5 | Fase 1 en `main` |
| 9 ene | R1 | R1 | R1 | Respuesta al asesor |
| 16 ene | A5, A7 | A2, O5 | S6, S2 | Protocolo reforzado y con pruebas |
| 23 ene | A6, A4 | O3, O4 | S7, A3, S4 | Medición final, CI y `main` protegida |

Si falta tiempo, lo primero que se recorta es S2 (interfaz gráfica).

### Propuestas nuevas, sin tarea todavía

| Propuesta | Beneficio | Esfuerzo | Cuándo |
|---|---|---|---|
| Comparar mensajes maliciosos aceptados con una aplicación sin protección | Resultado más fácil de defender ante el asesor | Bajo | Antes de R1, si hay tiempo |
| Un solo proceso de verificación para la ECU y el IDS | Cada corrección se hace una vez | Medio | Después de A5 |
| Formato de un solo frame | 39 % menos tiempo de bus con 16 bytes y sin reensamblado | Medio | Después del 23 de enero |
| Claves por grupo en cada ECU | Una ECU comprometida solo afecta a sus grupos | Medio | Después del 23 de enero |

## 5. Arquitectura propuesta

La idea central es separar cuatro responsabilidades que hoy están mezcladas: el canal seguro, las claves, el transporte y la detección.

```mermaid
flowchart TB
    APP[Aplicación de la ECU]
    CANAL["Canal seguro: envía, verifica y devuelve un resultado"]
    FMT["Formato: 1 frame hasta 38 bytes, 2 frames hasta 59"]
    CLAVES["Almacén de claves: solo las de sus grupos"]
    ESTADO["Contadores: reserva por bloques"]
    TRANS["Transporte: virtual, SocketCAN o CAN-FD físico"]
    IDS["IDS: tasa por ID, alertas y registro"]
    APP --> CANAL
    CANAL --> FMT
    CANAL --> CLAVES
    CANAL --> ESTADO
    FMT --> TRANS
    IDS --> CANAL
    CANAL -.->|"alerta autenticada"| IDS
```

| Decisión | Hoy | Propuesta | Qué resuelve |
|---|---|---|---|
| Verificación | Duplicada en la ECU y el IDS | Un módulo que devuelve: válido, replay, tag inválido o incompleto | 9 |
| Reensamblado | Una tabla común de 128 pares | Cupo por ID y varios candidatos por contador | 1 y 2 |
| Formato | Siempre 2 frames | 1 frame para mensajes cortos | 1, 2 y tiempo de bus |
| Claves | Todas reciben la raíz | Cada ECU recibe solo las claves de sus grupos | Reduce 4 |
| Contadores | Disco en cada mensaje | Reserva por bloques al enviar | 7 |
| DoS | Umbral fijo para todo el bus | Tasa esperada por ID | 6 |
| Configuración | Repartida en el código | Un archivo con IDs, tasas y transporte | Facilita pasar a hardware |

### El formato de un solo frame

El frame lleva 1 byte de tipo, 4 de época, 4 de contador, 1 de longitud y 16 de tag. Quedan 38 bytes para datos. El nonce no se transmite: se forma con la época, el ID y el contador.

| Datos | 2 frames (hoy) | 1 frame (propuesto) | Reducción |
|---:|---:|---:|---:|
| 4 bytes | 420 µs | 218 µs | 48 % |
| 8 bytes | 437 µs | 292 µs | 33 % |
| 16 bytes | 472 µs | 287 µs | 39 % |
| 32 bytes | 577 µs | 354 µs | 39 % |

Tiempos calculados con el método de S1, a 500 kbit/s y 2 Mbit/s para los datos. Un prototipo mínimo cifró, descifró y rechazó un mensaje alterado, pero este formato no está implementado en el proyecto.

**Condición crítica:** la combinación de época, ID y contador nunca puede repetirse con la misma clave, porque AES-GCM pierde su seguridad. Antes de adoptarlo, Andrés debe validar cómo cambia la época en cada reinicio y cómo la comprueba el receptor.

### Lo que esta arquitectura no resuelve

- **DoS físico:** quien ocupa el bus puede impedir la comunicación. Solo se puede detectar o aislar con un gateway.
- **Miembro malicioso del grupo:** con claves simétricas, quien puede verificar un mensaje también puede crearlo.
- **Robo físico de la clave:** requiere un elemento seguro o HSM.

## 6. Evolución

```mermaid
flowchart LR
    E0["Hoy: prototipo funcional"] --> E1["1. Prototipo robusto: 23 de enero"]
    E1 --> E2["2. Arquitectura modular"]
    E2 --> E3["3. Banco CAN-FD"]
    E3 --> E4["4. Integración vehicular"]
```

| Etapa | Qué incluye | Se pasa a la siguiente cuando |
|---|---|---|
| **1. Prototipo robusto** | A5, A6, A7, S6, O3, pruebas unitarias y CI | Las debilidades 1, 2, 3, 6, 7 y 8 tienen una prueba que pasa |
| **2. Arquitectura modular** | Verificación única, claves por grupo, configuración y formato de un frame | Los dos formatos pasan las mismas pruebas y no se repite ningún nonce tras 1,000 reinicios |
| **3. Banco CAN-FD** | Dos nodos con módulos CAN-FD y mediciones reales | El tiempo de bus medido difiere menos de 10 % del calculado |
| **4. Integración vehicular** | HSM o elemento seguro, provisión de claves, gateway y comparación con SecOC y CANsec | Es investigación futura, fuera del alcance actual |

Las etapas 2 a 4 no tienen fecha. Los criterios de paso son una propuesta para que el equipo los ajuste.

Las pruebas de ataque se hacen solo en el bus virtual o en el banco, nunca en un vehículo en marcha.

## 7. Decisiones pendientes

| Decisión | Recomendación | Quién | Fecha |
|---|---|---|---|
| ¿Comprar hardware? | Sí, dos módulos CAN-FD, si el presupuesto lo permite. El MCP2515 solo soporta CAN clásico | Said, con opinión de Andrés | 5 ene |
| ¿Cambiar a un solo frame? | Evaluarlo después del 23 de enero, para no mover el formato durante las correcciones | Andrés | Después de S7 |
| ¿Presentar las debilidades al asesor? | Sí, como límites medidos y con su tarea de corrección | Los tres | 9 ene |
| ¿Aceptar las fechas del plan? | Confirmarlas con el asesor | Said | 5 ene |

## Anexo: cómo se obtuvo la evidencia

- **Pruebas y comparación:** `python -m eval.manual_test --all` y `python -m eval.comparison --runs 3`, repetidas el 24 de diciembre.
- **Debilidades 1 a 7:** pruebas adicionales en el bus virtual, repetidas el mismo día. Sus scripts no están en el repositorio; O5 y las tareas A5, A6 y S6 los convertirán en pruebas permanentes.
- **Tiempo de disco:** varía según el equipo. En una medición anterior dio 12.6 ms para enviar y 16.1 ms para recibir.
- **Costo:** `docs/costo-seguridad.md`, en el [PR de S1](https://github.com/MrDeveloper25/CAN-SECURE/pull/22).
- **Tareas y fechas:** [PLAN.md](PLAN.md) y [tareas-classroom.md](tareas-classroom.md).
- **No comprobado:** el contenido de cada fuente de O1 y O2, y la cita de AUTOSAR de S1.
