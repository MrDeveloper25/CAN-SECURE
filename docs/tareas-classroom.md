# Tareas para Classroom

Actualizado el 24 de diciembre de 2026. Las tareas originales y lo entregado se quedan como están; lo nuevo se agrega aparte.

- **Correcciones publicadas:** A1, O1 + O2 y O3.
- **Continuación publicada:** S5, A5, A7, S6, O5, A6 y S7.
- **Cambiaron de responsable para repartir la carga:** A2 pasa a Omar y A3 a Said.
- **Ya existían en Classroom y no se modificaron:** R1, A4, O4, S4 y S2. Sus bloques de abajo son una propuesta y pueden diferir de lo publicado.

| Persona | Hasta el 5 ene | Hasta el 16 ene | Hasta el 23 ene |
|---|---|---|---|
| Andrés | A1 | A5, A7 | A6, A4 |
| Omar | O1 + O2 | A2, O5 | O3, O4 |
| Said | S5 | S6, S2 | S7, A3, S4 |

R1 (9 ene) es de los tres.

Los códigos que ya existían se conservan aunque cambie el responsable, para no romper los issues ni las ramas.

## Tema: Cierre de la fase 1 (5 de enero)

### [A1] Corregir el modelo de amenazas — Andrés

**Fecha:** 5 ene · **Asignar a:** Andrés

> Responsable: Andrés. Revisa: Said.
>
> Corregir el modelo de amenazas para que coincida con el código:
> - El ID y el contador viajan en claro; no son privados.
> - El DoS solo se detecta (más de 50 frames por segundo), no se frena. El temporizador de pares es del reensamblador.
> - El anti-replay usa un contador creciente por ID, no un identificador generado de la trama.
> - El cifrado es AES-256-GCM. SHA-256 solo se usa para derivar la clave de cada ID.
> - La fila de 50,000 tramas repite la de 10,000: hay que medirla de nuevo.
> - Explicar que CAN-Secure "observó" menos tramas porque el IDS escucha 0.2 s, no porque las bloqueara.
> - Agregar el caso de una ECU comprometida: quien tiene la clave raíz puede suplantar a cualquier ID.
>
> La rama actual no comparte historial con main y no permite abrir un PR. Crear una nueva:
>
> git fetch
> git switch -c docs/modelo-amenazas-v2 origin/main
> git checkout origin/docs/modelo-amenazas -- modelo_amenazas.md
> git mv modelo_amenazas.md docs/modelo-amenazas.md
>
> Entregable: docs/modelo-amenazas.md con la tabla atacante → ataque → resultado con y sin CAN-Secure, y PR abierto. Cada afirmación indica la prueba o el archivo que la respalda.
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/10

### [O1 + O2] Pasar la investigación al repositorio — Omar

**Fecha:** 5 ene · **Asignar a:** Omar

> Responsable: Omar. Revisa: Andrés.
>
> Pasar los dos PDF a un solo archivo Markdown. El contenido está bien; falta:
> - Corregir la numeración de las secciones de O1.
> - Cambiar el glosario de Michelin y el blog de JCOM1939 por fuentes más sólidas, o respaldarlos con otra.
> - Aclarar que O2 describe el perfil 3 de SecOC (MAC de 28 bits) y que la medición de S1 usa el perfil 1 (24 bits).
> - Abrir cada fuente y confirmar el dato que se cita.
>
> Entregable: docs/por-que-can.md con la tabla comparativa, y PR abierto.
> Rama: docs/por-que-can
> Issues: https://github.com/MrDeveloper25/CAN-SECURE/issues/8 y https://github.com/MrDeveloper25/CAN-SECURE/issues/9

### [S5] Cerrar la fase 1 y decidir el hardware — Said

**Fecha:** 5 ene · **Asignar a:** Said

> Responsable: Said.
>
> - Fusionar los PR #21 y #22 cuando tengan una aprobación.
> - Revisar y fusionar los PR de A1, O1 y O2.
> - Decidir el hardware con la opinión técnica de Andrés: comprar módulos CAN-FD (por ejemplo MCP2518FD) o quedarse en simulación. El MCP2515 no soporta CAN-FD.
> - Confirmar con el asesor las fechas de las fases.
>
> Entregable: los cuatro documentos de la fase 1 en main y la decisión de hardware escrita en docs/PLAN.md.
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/23

## Tema: Respuesta al asesor (9 de enero)

### [R1] Respuesta al asesor — los tres

**Fecha:** 9 ene (borrador completo el 7 ene) · **Asignar a:** Said, Omar y Andrés

> Coordina: Said.
> - Omar redacta el documento: por qué CAN no tiene seguridad y cómo se compara CAN-Secure con SecOC y CANsec.
> - Andrés escribe la parte técnica: cómo funciona, qué frena y qué no.
> - Said escribe el costo, los límites medidos y la conclusión, e integra todo.
>
> Presentar las debilidades encontradas como límites medidos, cada una con su tarea de corrección.
>
> Entregable: docs/respuesta-asesor.md aprobado por los tres. Cada uno puede responder las 7 preguntas del documento de defensa sin ayuda.
> Rama: docs/respuesta-asesor
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/16

## Tema: Reforzar el sistema (16 de enero)

### [A5] Reforzar el reensamblador — Andrés

**Fecha:** 16 ene · **Asignar a:** Andrés

> Responsable: Andrés. Revisa: Said.
>
> Hoy un atacante sin clave puede:
> - Anular un mensaje legítimo con un solo frame falso que use el siguiente contador.
> - Bloquear al receptor cerca de 1 segundo con 128 frames falsos, incluso para otros IDs.
>
> Entregable: cambio en core/frame_reassembler.py y dos pruebas nuevas en eval.manual_test:
> 1. Con un frame falso de por medio, el mensaje legítimo se entrega.
> 2. Con 128 pares falsos en 0x200, un mensaje legítimo en 0x100 se entrega.
>
> Documentar qué sigue siendo posible si el atacante inunda el mismo ID. Todas las pruebas anteriores deben seguir pasando.
> Rama: fix/reensamblador
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/24

### [A7] Activar el cambio de velocidad de CAN-FD — Andrés

**Fecha:** 16 ene · **Asignar a:** Andrés

> Responsable: Andrés. Revisa: Said. Tarea corta.
>
> SecureECU no activa bitrate_switch. Sin él, un mensaje de 16 bytes tardaría 1524 µs de bus en lugar de 472 µs (tiempos calculados).
>
> Entregable: bitrate_switch activo en los dos frames de nodes/secure_ecu.py, una comprobación en las pruebas y docs/costo-seguridad.md actualizado.
> Rama: feat/bitrate-switch
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/25

### [A2] Pruebas unitarias — Omar

**Fecha:** 16 ene · **Asignar a:** Omar (antes era de Andrés)

> Responsable: Omar. Revisa: Andrés, que escribió los módulos.
>
> Traer tests/test_core.py de refactor/estructura-ejecutable y adaptarlo a AES-GCM. La versión vieja es para HMAC.
> Empezar por crypto, frame_codec, replay_guard y key_manager. Dejar frame_reassembler al final, porque Andrés lo cambia en A5.
>
> Entregable: python -m unittest pasa en Windows y Linux, y cubre los cinco módulos.
> Rama: test/unitarias
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/13

### [A3] CI en GitHub Actions — Said

**Fecha:** 23 ene · **Asignar a:** Said (antes era de Andrés)

> Responsable: Said. Revisa: Omar.
>
> En cada PR, ejecutar en Windows y Linux las pruebas unitarias, eval.manual_test --all y eval.comparison --runs 1. Depende de A2.
>
> Entregable: el check aparece en verde en un PR.
> Rama: chore/ci
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/18

### [S6] Corregir las falsas alarmas del IDS — Said

**Fecha:** 16 ene · **Asignar a:** Said

> Responsable: Said. Revisa: Andrés.
>
> El IDS alerta DoS con 30 mensajes legítimos por segundo, porque cada uno son 2 frames y el umbral es de 50 frames por segundo para todo el bus. Además, eval.comparison solo escucha 0.2 s y no procesa toda la ráfaga.
>
> Entregable:
> - Umbral configurable en nodes/ids_monitor.py, con el criterio explicado.
> - Prueba nueva: 50 mensajes legítimos por segundo sin alertas falsas, y la ráfaga de DoS sigue detectándose.
> - eval.comparison procesa todos los frames enviados.
> Rama: fix/umbral-ids
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/26

### [O5] Demostrar los límites del sistema — Omar

**Fecha:** 16 ene · **Asignar a:** Omar

> Responsable: Omar. Revisa: Andrés. Continúa O1 y O2: pasar de la teoría a una demostración en el bus virtual.
>
> Crear eval/limites.py, un script que muestre qué pasa en cada caso:
> - Un frame falso con el siguiente contador anula un mensaje legítimo.
> - 128 frames falsos bloquean al receptor cerca de 1 segundo.
> - Un receptor que reinicia sin guardar estado acepta un replay.
> - Un nodo que tiene la clave raíz suplanta a otro ID.
>
> Entregable: el script y docs/limites.md con una tabla: caso, resultado, si se corrige y en qué tarea (A5 o A6). El caso de la clave raíz no se corrige: queda como límite del diseño.
>
> El script no modifica core/ ni nodes/. Sirve para comprobar el antes y el después de A5 y A6. Solo se ejecuta en el bus virtual.
> Rama: feat/demo-limites
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/27

## Tema: Completar y presentar (23 de enero)

### [S7] Repetir la medición del costo con el sistema corregido — Said

**Fecha:** 23 ene · **Asignar a:** Said

> Responsable: Said. Revisa: Andrés. Continúa S1.
>
> Entregable, en docs/costo-seguridad.md:
> - Medición repetida con eval.security_cost después de fusionar A5 y A7, comparada con la de S1. Si A6 ya está fusionada, incluirla.
> - Cita de AUTOSAR SecOC comprobada en el documento original.
> - Explicar por qué S1 usa el perfil 1 de SecOC (MAC de 24 bits) y O2 describe el perfil 3 (MAC de 28 bits).
>
> Empezar después de fusionar A5 y A7.
> Rama: docs/costo-final
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/29

### [A6] Acelerar las claves persistentes y conservar el anti-replay — Andrés

**Fecha:** 23 ene · **Asignar a:** Andrés

> Responsable: Andrés. Revisa: Said.
>
> Con claves persistentes, enviar tarda 12.6 ms y recibir 16.1 ms (medianas en una PC). Además, si el receptor reinicia sin guardar su estado, acepta un mensaje repetido.
>
> Ideas: guardar en memoria la clave derivada de cada ID y reservar los contadores de envío por bloques. En el receptor, escribir menos veces a disco abre una ventana de replay si se interrumpe: hay que decidirlo y documentarlo.
>
> Entregable: medición antes y después, prueba de que un reinicio no repite nonces ni acepta replays, y aviso claro cuando el receptor corre sin estado guardado.
> Rama: perf/claves-persistentes
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/28

### [O3] Corrección: alertar sin bloquear el ID — Omar

**Fecha:** 23 ene · **Asignar a:** Omar

> Responsable: Omar. Andrés aprueba el diseño antes de programar.
>
> Corrige un punto de la tarea O3: ya NO se bloquea el ID que falla. Un atacante sin clave puede provocar esos fallos y silenciar así a una ECU legítima. Lo demás de O3 sigue igual.
>
> Entregable:
> - Al llegar al umbral, la ECU envía al IDS una alerta autenticada, con un límite de alertas por segundo.
> - Prueba nueva en eval.manual_test: la alerta llega y un mensaje legítimo del mismo ID se sigue entregando.
>
> Empezar después de fusionar A5 y A7. Se entrega junto con O3, en el mismo PR.
> Rama: feat/alerta-fallos
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/15

### [A4] Hacer configurable el DoS del baseline — Andrés

**Fecha:** 23 ene · **Asignar a:** Andrés

> Responsable: Andrés. Revisa: Said. Tarea corta.
>
> Agregar --dos-frames a eval.baseline_run, con un valor por defecto menor que 10,000.
>
> Entregable: parámetro funcionando y descrito en el README. eval.comparison sigue dando 0/9 sin protección.
> Rama: fix/baseline-dos
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/14

### [O4] README final — Omar

**Fecha:** 23 ene · **Asignar a:** Omar

> Responsable: Omar. Revisa: Said.
>
> Explicar en el primer párrafo por qué existe CAN-Secure. Agregar la sección "Límites": DoS, clave compartida, simulación y necesidad de CAN-FD.
>
> Entregable: README actualizado con enlaces a los documentos de docs/.
> Rama: docs/readme
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/20

### [S4] Proteger la rama main — Said

**Fecha:** 23 ene · **Asignar a:** Said

> Responsable: Said. Se hace al terminar A3.
>
> Entregable: un push directo a main es rechazado, y un PR sin aprobación o con el CI en rojo no se puede fusionar.
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/19

### [S2] Recuperar la interfaz gráfica — Said (opcional)

**Fecha:** 16 ene · **Asignar a:** Said

> Responsable: Said. Revisa: Omar. Es la primera tarea que se recorta si falta tiempo.
>
> Traer gui.py, run.py y core/config.py de refactor/estructura-ejecutable y adaptarlos a AES-GCM.
>
> Entregable: la interfaz abre desde run.bat y muestra un ataque detectado en simulación.
> Rama: feat/gui-aes-gcm
> Issue: https://github.com/MrDeveloper25/CAN-SECURE/issues/17
