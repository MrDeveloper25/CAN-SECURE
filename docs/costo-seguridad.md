# Costo de la seguridad: AES-GCM en CAN-FD frente a MAC truncado

Tarea S1 ([issue #11](https://github.com/MrDeveloper25/CAN-SECURE/issues/11)). Medido el 22 de diciembre de 2026.

## Conclusión

Para un mensaje de 16 bytes, CAN-Secure usa la mitad de frames que un MAC truncado en CAN clásico
(2 contra 4) y la mitad de tiempo de bus (472 µs contra 926 µs), y además cifra y ofrece 128 bits de
MAC en vez de 24. A cambio, transmite más del doble de bytes (72 contra 32) y necesita hardware CAN-FD.

Esa ventaja tiene tres límites:

- **Con mensajes de 4 bytes se invierte:** CAN-Secure tarda 420 µs y el MAC truncado en CAN clásico, 232 µs.
- **Depende de la velocidad de datos de CAN-FD.** Si todo el frame va a 500 kbit/s, CAN-Secure tarda
  1524 µs con 16 bytes y pierde frente a los 926 µs de CAN clásico. `SecureECU` todavía no activa
  `bitrate_switch`, así que hoy ese sería su comportamiento en hardware.
- **La mejora de tiempo viene de CAN-FD, no de AES-GCM.** En el mismo bus CAN-FD, un MAC truncado es más
  barato (1 frame, 164 µs). Lo que CAN-Secure compra con el segundo frame es cifrado y un MAC completo.

## Qué se comparó

| Esquema | Qué lleva cada mensaje |
|---|---|
| CAN clásico sin protección | Solo datos, hasta 8 bytes por frame |
| CAN clásico + MAC truncado | Por frame: 4 bytes de datos, 1 de contador y 3 de MAC |
| CAN-FD sin protección | Solo datos, hasta 64 bytes por frame |
| CAN-FD + MAC truncado | Por frame: hasta 60 bytes de datos, 1 de contador y 3 de MAC |
| CAN-FD + AES-GCM (CAN-Secure) | Un frame de datos cifrados y otro de autenticación (48 bytes) |

El MAC truncado usa los parámetros de AUTOSAR SecOC Profile 1: AES-128-CMAC, 8 bits de contador y
24 bits de MAC [1]. La fila de CAN-FD + MAC truncado no la pedía la tarea; se agregó para separar el
efecto del bus del efecto del formato.

## Resultados con 16 bytes

Bus a 500 kbit/s, con datos de CAN-FD a 2 Mbit/s, y 5000 mensajes por tamaño.

| Esquema | Frames | Bytes | Tiempo de bus | Preparar (CPU) | Verificar (CPU) | Bits de MAC | ¿Cifra? |
|---|---:|---:|---:|---:|---:|---:|---|
| CAN clásico sin protección | 2 | 16 | 463 µs | 3.6 µs | 1.5 µs | 0 | No |
| CAN clásico + MAC truncado | 4 | 32 | 926 µs | 22.0 µs | 15.5 µs | 24 | No |
| CAN-FD sin protección | 1 | 16 | 145 µs | 3.8 µs | 1.2 µs | 0 | No |
| CAN-FD + MAC truncado | 1 | 20 | 164 µs | 8.6 µs | 4.6 µs | 24 | No |
| **CAN-FD + AES-GCM (CAN-Secure)** | **2** | **72** | **472 µs** | **31.9 µs** | **26.4 µs** | **128** | **Sí** |

Los tiempos de CPU son medianas. "Bytes" cuenta el campo de datos de los frames, con su relleno.

## Resultados por tamaño de mensaje

Frames por mensaje:

| Esquema | 4 bytes | 8 bytes | 16 bytes | 32 bytes | 59 bytes |
|---|---:|---:|---:|---:|---:|
| CAN clásico sin protección | 1 | 1 | 2 | 4 | 8 |
| CAN clásico + MAC truncado | 1 | 2 | 4 | 8 | 15 |
| CAN-FD sin protección | 1 | 1 | 1 | 1 | 1 |
| CAN-FD + MAC truncado | 1 | 1 | 1 | 1 | 1 |
| CAN-FD + AES-GCM (CAN-Secure) | 2 | 2 | 2 | 2 | 2 |

Tiempo de bus por mensaje, en µs, con datos de CAN-FD a 2 Mbit/s:

| Esquema | 4 bytes | 8 bytes | 16 bytes | 32 bytes | 59 bytes |
|---|---:|---:|---:|---:|---:|
| CAN clásico sin protección | 165 | 232 | 463 | 926 | 1769 |
| CAN clásico + MAC truncado | 232 | 463 | 926 | 1852 | 3456 |
| CAN-FD sin protección | 95 | 112 | 145 | 213 | 349 |
| CAN-FD + MAC truncado | 112 | 128 | 164 | 287 | 346 |
| CAN-FD + AES-GCM (CAN-Secure) | 420 | 437 | 472 | 577 | 636 |

Con 59 bytes, las dos primeras filas de CAN-FD llenan el mismo frame de 64 bytes; la diferencia de
3 µs entre ellas se debe a los bits de relleno (*bit stuffing*).

Tiempo de bus si CAN-FD no cambia de velocidad y todo va a 500 kbit/s (500 mensajes por tamaño):

| Esquema | 4 bytes | 8 bytes | 16 bytes | 32 bytes | 59 bytes |
|---|---:|---:|---:|---:|---:|
| CAN clásico + MAC truncado | 232 | 463 | 926 | 1852 | 3456 |
| CAN-FD + AES-GCM (CAN-Secure) | 1316 | 1382 | 1524 | 1943 | 2178 |

## Nivel de seguridad

| Esquema | Bits de MAC | Probabilidad de acertar en un intento | Tiempo para 50 % de éxito |
|---|---:|---:|---:|
| CAN clásico + MAC truncado | 24 | 1 en 16.8 millones | 47 minutos |
| CAN-FD + MAC truncado | 24 | 1 en 16.8 millones | 22 minutos |
| CAN-FD + AES-GCM (CAN-Secure) | 128 | 1 en 3.4 × 10³⁸ | 3 × 10²⁷ años |

El tiempo supone un atacante que prueba valores al azar y ocupa el 100 % del bus, contra un receptor que
nunca lo bloquea. Es el peor caso: ese tráfico es una inundación y un IDS la detectaría. En los
esquemas de 24 bits el límite real lo pone la reacción ante fallos, no el MAC. SecOC señala que, en
general, NIST considera suficientes los MAC de 64 bits o más, y que usar uno más corto requiere el
criterio de un experto [1].

Estos bits miden solo la falsificación por azar. Quien conozca la clave compartida puede generar
mensajes válidos en los tres esquemas.

## De dónde sale el tiempo de CPU

Mediana de cada operación aislada, con 16 bytes:

| Operación | Tiempo |
|---|---:|
| Cifrar y autenticar con AES-256-GCM | 1.2 µs |
| Calcular AES-128-CMAC | 3.1 µs |
| Derivar la clave del ID con HKDF | 5.9 µs |

AES-GCM no es la parte cara. `KeyManager.encrypt` deriva la clave dos veces por mensaje y `decrypt` una;
esas dos derivaciones suman cerca de 12 de los 32 µs de preparación. Guardar en memoria la clave
derivada de cada ID reduciría ese costo sin cambiar el protocolo.

## Cómo se midió

- **Frames y bytes:** se cuentan en los frames que genera cada esquema. CAN-Secure usa los módulos
  reales de `core/`.
- **Tiempo de bus:** se calcula, no se mide. El script cuenta los bits de cada frame, con CRC, bit
  stuffing y espacio entre frames, y los divide entre la velocidad del bus.
- **Tiempo de CPU:** se mide en una PC (AMD Ryzen 7 PRO 4750G, Windows 11, Python 3.14.5). No incluye
  `python-can` ni la consola.
- **Comprobación:** antes de medir, el script confirma que los tres esquemas protegidos aceptan un
  mensaje legítimo y rechazan uno alterado y uno repetido.

## Límites

- Los tiempos de CPU no representan un microcontrolador. Muchos incluyen un acelerador de AES, y ahí la
  relación entre esquemas puede ser otra.
- El tiempo de bus supone un bus libre: no incluye espera por arbitraje, errores ni retransmisiones.
- El modo MAC truncado sigue los parámetros de SecOC Profile 1, pero no es una implementación de AUTOSAR.
  No incluye sincronización de contadores ni gestión de claves. Tampoco deriva una clave por ID, así
  que su tiempo de CPU parte con ventaja.
- En CAN clásico se puso un MAC en cada frame. Enviar un solo MAC por mensaje con un protocolo de
  transporte usaría menos frames con mensajes largos; esa variante no se midió.

## Cómo repetirlo

```bash
python -m eval.security_cost --messages 5000                          # tablas principales
python -m eval.security_cost --messages 500 --data-bitrate 500000     # sin cambio de velocidad
```

El reporte completo queda en `results/costo-seguridad.json`; `--output` cambia la ruta. Los frames y
bytes son siempre iguales. El tiempo de bus varía en décimas de µs porque el nonce es aleatorio, y el
de CPU depende del equipo y de su carga.

## Fuente

[1] AUTOSAR, *Specification of Secure Onboard Communication Protocol*, FO R23-11, documento 969,
secciones 5.1.1 y 5.3.2.
<https://www.autosar.org/fileadmin/standards/R23-11/FO/AUTOSAR_FO_PRS_SecOcProtocol.pdf>
