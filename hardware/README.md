# Circuito de validación física

Esquema del montaje DIY de control de acceso usado para demostrar que el
ataque funciona de extremo a extremo: lectura → autenticación por
sectores → apertura física de una cerradura real.

## Piezas

- Lector PN532 (conectado al ordenador donde corre KeyForge)
- Módulo relé de 1 canal, 5V, con aislamiento por optoacoplador
- Cerradura solenoide 12V
- Transformador 220V → 12V 2A
- Conectores DC macho/hembra con terminales de tornillo (montaje sin soldadura)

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
                         Cerradura solenoide (cable rojo/negro)
```

El pin de control (`IN`) del módulo de relé se conecta a un GPIO del
ordenador/Raspberry Pi donde corre `keyforge.devices.lock.PhysicalLock`.
Cuando ese pin recibe HIGH, el relé cierra el contacto NO↔COM y deja
pasar los 12V hacia la cerradura, que se abre.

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
