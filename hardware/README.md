# Circuito de validación física

Esquema del montaje DIY de control de acceso usado para demostrar que el
ataque funciona de extremo a extremo: lectura → autenticación por
sectores → apertura física de una cerradura real.

## Piezas

- Lector NFC ACR122U (USB directo; ver `docs/estado.md` para el cambio
  respecto al PN532 genérico)
- Módulo relé de 1 canal, 5V, con aislamiento por optoacoplador
- Cerradura eléctrica de gancho 12V/2A, 150kg de tracción, tipo
  armario/taquilla (gancho con retención por muelle, no de puerta)
- Transformador 220V → 12V 2A
- Conectores DC macho/hembra con terminales de tornillo (montaje sin soldadura)
- Diodo 1N4007 (protección flyback en paralelo con la bobina de la cerradura)
- Arduino (ya disponible) — hace de "interruptor remoto" entre el ordenador
  (por USB/serie) y el pin `IN` del relé; no corre lógica de NFC ni de
  ataque, solo recibe la orden de abrir y pone un pin digital en HIGH/LOW

### Nota sobre la cerradura elegida

A diferencia de una cerradura solenoide de puerta clásica (que se
mantiene energizada mientras se quiere la puerta abierta), esta es de
**pulso corto**: el fabricante especifica un máximo de **0.2 segundos**
de energizado para no dañar el electroimán. El gancho, una vez
liberado, queda retenido en posición abierta por su propio mecanismo
de muelle hasta que se vuelve a cerrar manualmente — no hace falta
sostener la señal, lo cual encaja bien con la demo (pulso breve,
apertura visible al instante).

Trae un segundo par de cables (contacto NO/C) de feedback de estado de
puerta — no se usa en el MVP, queda como ampliación posible para que
`PhysicalLock` confirme por hardware que la puerta se abrió de verdad.

## Esquema de conexión

Son dos circuitos separados que no se tocan entre sí: uno de control
(bajo voltaje, señal) y otro de potencia (12V, el que mueve la
cerradura).

**Circuito de control:**

```
Arduino (pin digital, p.ej. D7) ──► IN del relé
Arduino 5V                      ──► VCC del relé
Arduino GND                     ──► GND del relé
Arduino ──(cable USB)──► ordenador donde corre KeyForge
```

**Circuito de potencia:**

```
Transformador 220V→12V ──► Conector DC (terminales de tornillo) ──► COM del relé
                                                                          │
                                                (el relé conecta COM↔NO al recibir HIGH en IN)
                                                                          │
                                                                         NO del relé
                                                                          │
                                       cable rojo de la cerradura (conector original cortado y
                                       pelado — no encaja en los tornillos del relé)
                                                                          │
                                       + diodo 1N4007 en paralelo con la bobina (protección)
                                                                          │
                                       cable negro de la cerradura ──► vuelve al − del transformador
```

El Arduino no ejecuta lógica de NFC ni de ataque — es un intermediario
simple entre el ordenador (por USB/serie) y el pin `IN` del relé.
Cuando recibe la orden de `keyforge.devices.lock.PhysicalLock`, pone
ese pin en HIGH durante un pulso breve (máx. 0.2s, forzado por código
— ver `devices/lock.py`) y luego lo vuelve a poner en LOW, liberando
el gancho de la cerradura.

## Regla de oro

`PhysicalLock.open_lock()` **solo** se llama después de una autenticación
completa por sectores sobre la tarjeta (no basta con leer el UID). Esto
es intencional: la demo tiene que demostrar que se ha roto la
autenticación real, no solo que se ha copiado un identificador.

## Sketch de Arduino y prueba manual

- `hardware/arduino/relay_control/relay_control.ino` — sketch mínimo:
  escucha un byte por serie ('o' = pulso de apertura, 'p' = ping) y
  mueve el pin D7 (IN del relé). No corre ninguna lógica de NFC.
- `scripts/test_lock_manual.py` — script de Python (usa
  `keyforge.devices.lock.PhysicalLock`) para probar el circuito ya
  montado sin pasar por el resto de KeyForge: hace ping al Arduino y,
  con confirmación explícita, manda el pulso de apertura. Pensado
  para generar la evidencia ("pruebas con evidencias") de que el
  circuito físico funciona de extremo a extremo.

  ```
  python scripts/test_lock_manual.py /dev/ttyUSB0   # Linux
  python scripts/test_lock_manual.py COM3            # Windows
  ```

## Pendiente

- [x] Montaje físico del circuito completo
- [x] Sketch de Arduino y script de prueba manual escritos
- [x] Prueba manual (con el script) de que el relé activa la cerradura
- [ ] Integración con `PhysicalLock` desde el flujo de ataque
- [ ] Captura en vídeo/fotos como evidencia para la memoria de progreso
