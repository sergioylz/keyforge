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

```
Transformador 220V→12V ──► Conector DC (terminales de tornillo)
                                    │
                                    ▼
                         Entrada 12V del relé (DC+ / DC-)
                                    │
                         Salida del relé (NO / COM)
                                    │
                                    ▼
              Cerradura de gancho (cable rojo/negro de alimentación)
              + diodo 1N4007 en paralelo con la bobina (protección)
```

El pin de control (`IN`) del módulo de relé se conecta a un GPIO del
ordenador/Raspberry Pi donde corre `keyforge.devices.lock.PhysicalLock`.
Cuando ese pin recibe HIGH, el relé cierra el contacto NO↔COM y deja
pasar los 12V hacia la cerradura durante un pulso breve (máx. 0.2s,
forzado por código — ver `devices/lock.py`), que libera el gancho.

## Regla de oro

`PhysicalLock.open_lock()` **solo** se llama después de una autenticación
completa por sectores sobre la tarjeta (no basta con leer el UID). Esto
es intencional: la demo tiene que demostrar que se ha roto la
autenticación real, no solo que se ha copiado un identificador.

## Pendiente

- [ ] Montaje físico del circuito completo
- [ ] Prueba manual (sin código) de que el relé activa la cerradura
- [ ] Integración con `PhysicalLock` desde el flujo de ataque
- [ ] Captura en vídeo/fotos como evidencia para la memoria de progreso
