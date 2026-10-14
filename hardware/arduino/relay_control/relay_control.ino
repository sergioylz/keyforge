/*
 * relay_control.ino
 *
 * El Arduino actúa SOLO de "interruptor remoto" entre KeyForge (en el
 * ordenador) y el relé que mueve la cerradura. No corre ninguna lógica
 * de NFC ni de ataque: solo escucha un byte por el puerto serie y pone
 * el pin del relé en HIGH durante un pulso breve.
 *
 * Protocolo (muy simple a propósito, para poder probarlo a mano con el
 * Monitor Serie del IDE de Arduino sin necesidad de Python):
 *   - Enviar 'o'  -> pulso de apertura (PULSE_MS) y luego respuesta "OK\n"
 *   - Enviar 'p'  -> responde "PONG\n" (para comprobar que el Arduino
 *                    está vivo y escuchando, sin mover el relé)
 *
 * Coincide con MAX_PULSE_SECONDS=0.2 definido en
 * src/keyforge/devices/lock.py — si cambias uno, cambia el otro.
 */

const int RELAY_PIN = 7;        // Arduino D7 -> IN del relé
const unsigned long PULSE_MS = 150;  // 0.15s, por debajo del máx. 0.2s de la cerradura

void setup() {
  pinMode(RELAY_PIN, OUTPUT);
  digitalWrite(RELAY_PIN, LOW);  // relé desactivado al arrancar
  Serial.begin(9600);
}

void loop() {
  if (Serial.available() > 0) {
    char cmd = Serial.read();

    if (cmd == 'o') {
      digitalWrite(RELAY_PIN, HIGH);
      delay(PULSE_MS);
      digitalWrite(RELAY_PIN, LOW);
      Serial.println("OK");
    } else if (cmd == 'p') {
      Serial.println("PONG");
    }
    // cualquier otro byte se ignora
  }
}
