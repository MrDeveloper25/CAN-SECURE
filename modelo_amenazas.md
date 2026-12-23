# Modelo de amenazas

## Resumen
Este documento describe el comportamiento del proyecto CAN-SECURE ante las amenazas consideradas, que incluyen:
> Ataque DoS
> Ataque Spoofing
> Ataque Replay
Enfocandose en la respuesta especifica esperada y evaluada ante los ataques mencionados.

## Limitaciones
El sistema está diseñado para responder y actuar unica y exclusivamente con los ataques anteriormente mencionados, no proporciona una respuesta general o flexible para otros ataques o alteraciones que se puedan presentar en el uso real.
El proyecto es consciente de su alcanze, está pensado para su ejecución en entornos de prueba ya sea virtual o fisica con dispositivos especializados, más no es apto para su uso en entornos de producción. Se trata de un proyecto de investigación y aprendizaje, por lo que debe ser implementado conforme lo especificado en las especificaciones.

## Comportamiento con ataques
#### DoS
El sistema identifica posibles ataques de denegación de servicios mediante temporizadores entre mensajes y contadores de identificador:
    Al recibir un mensaje, el sistema inicia un temporizador, una ventana de tiempo en la cual se prepara para recibir el mensaje par del anterior, si la trama se encuentra incompleta el mensaje es desechado por completo, así evitando que una trama rota o posiblemente maliciosa alcance el sistema principal. En caso de que la trama se encuentre completa, es decir, se presenta su par dentro de la ventana de tiempo, el sistema registra la ID de tramas recibidas, en caso de que se reciba una segunda o más tramas con la misma ID en el sistema son inmediatamente descartadas.

#### Spoofing
La estructura de mensajes manejada por el sistema permite la asignación de IDs especificas por tipo de dato, utilizando así mismo cifrado mediante AESGCM SHA-256, con un cifrado de punto a punto.
    Al recibir una trama, CAN-SECURE se encarga de validar las ID de mensaje en cada una de las dos partes, este ID nunca es revelado fuera del canal, se reservan estos identificadores como contenido privado, por lo que no es posible que terceros logren una autenticación real sin el conocimiento de estos identificadores. En el caso de que se presenten una serie de ataques con el fin de descifrar o realizar ingenieria inversa con el fin de obtener los identificadores, las protecciones de DoS y replay se encargaran indirectamente de proteger el sistema.

#### Replay
Apoyandose en el registro de mensajes, el sistema recuerda las tramas que han sido enviadas y recibe identificadores unicos por cada uno. Estos identificadores son generados basados en la trama en si misma, razón por la que son unicos.
    Con el fin de mantener la optimización de comunicación, uno de los primeros filtros por los que pasa una trama es la validacion de sus identificadores unicos, la cual es comparada con la base de datos interna generada, en caso de detectar una ID duplicada dentro de un periodo de tiempo se considera como una trama maliciosa o irrelevante, descartandola al instante.

## Tabla comparativa
Con el fin de mantener un registro de las pruebas y sus resultados dentro de un entorno virtual de desarrollo se presenta una tabla comparativa entre las pruebas realizadas y resultados obtenidos entre la ejecución de ataques sin protección adicional (baseline) y bajo la influencia de la capa de protección CAN-SECURE.

| Numero de tramas | Baseline                                                                                                 | CAN-SECURE                                                                                           |
|------------------|----------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------|
| 10,000           | Tramas maliciosas observadas: 30015<br>Tramas maliciosas aceptadas: N/A<br>Latencia media: 0.1489/0.3718 | Tramas maliciosas observadas: 7408<br>Tramas maliciosas aceptadas: 0<br>Latencia media:0.0184/0.1231 |
| 20,000           | Tramas maliciosas observadas: 60015<br>Tramas maliciosas aceptadas: N/A<br>Latencia media: 0.1511/0.3149 | Tramas maliciosas observadas: 7692<br>Tramas maliciosas aceptadas: 0<br>Latencia media: 0.0159/0.056 |
| 50,000           | Tramas maliciosas observadas: 30015<br>Tramas maliciosas aceptadas: N/A<br>Latencia media: 0.1575/0.3933 | Tramas maliciosas observadas: 7408<br>Tramas maliciosas aceptadas: 0<br>Latencia media:0.0152/0.06   |