/*
 * OT-SEC ESP32 v3 — Control de Acceso Perimetral Dual (Wi-Fi Admin + Bluetooth Operador)
 * Cifrado AES-256-CBC + Integridad XOR + Whitelist MAC + Cache Offline + Ahorro Energetico
 */
#include <WiFi.h>
#include <esp_wifi.h>
#include <BluetoothSerial.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <ESP32Servo.h>
#include "mbedtls/aes.h"
#include "mbedtls/base64.h"

// ==================== 1. WHITELIST MAC Y CLAVE AES-256 ====================
// Paso 1: dejar en true para capturar las MAC reales en el Monitor Serie (115200).
// Paso 2: pegar las MAC reales abajo y cambiar a false antes de evaluar.
const bool MODO_DESCUBRIR_MAC = false;

const char* MACS_BT_AUTORIZADAS[] = {
  "B4:6E:10:2E:9D:D4", // Celular Operador (Bluetooth)
  "48:8A:E8:D9:7B:09"  // Celular 2 (Bluetooth)
};
const int NUM_MACS_BT = sizeof(MACS_BT_AUTORIZADAS) / sizeof(MACS_BT_AUTORIZADAS[0]);

const char* MACS_WIFI_AUTORIZADAS[] = {
  "48:8A:E8:D9:7B:0A"  // Celular Admin (Wi-Fi)
};
const int NUM_MACS_WIFI = sizeof(MACS_WIFI_AUTORIZADAS) / sizeof(MACS_WIFI_AUTORIZADAS[0]);

// Clave simetrica de 32 bytes (256 bits) identica a TRANSIT_KEY en SecurityUtils.kt
const unsigned char AES_KEY[32] = {
  'O','T','S','E','C','_','2','0','2','6','_','A','E','S','2','5',
  '6','_','I','S','O','2','7','4','0','0','_','K','E','Y','!','!'
};

// ==================== 2. RED, HARDWARE Y TIEMPOS DE CONTINGENCIA ====================
const char* WIFI_AP_SSID = "OTSEC_ESP32_WIFI";
const char* WIFI_AP_PASS = "OTSec2026!";
const uint16_t TCP_PORT  = 8899;
const char* BT_DEV_NAME  = "OTSEC_ESP32_BT";

// Pines hardware (ajustar si se vuelve a flashear en otro cableado)
const int PIN_SDA    = 21;
const int PIN_SCL    = 22;
const int PIN_SERVO  = 13;
const int PIN_LED_V  = 26;
const int PIN_LED_R  = 27;
const int PIN_BUZZER = 25;

// Ahorro energetico (3.1.3.10) y Fail-Secure / Auto-Lock (3.1.4.13)
const unsigned long LCD_SLEEP_MS = 15000; // Apaga retroiluminacion LCD tras 15 s inactivo
const unsigned long AUTO_LOCK_MS = 3000;  // Cierra automatico a 0° tras 3 s abierto

// ==================== 3. CACHE OFFLINE EN MICROCONTROLADOR (3.1.1.4) ====================
const int MAX_MCU_CACHE = 10;
String mcuCache[MAX_MCU_CACHE];
int mcuCacheCount = 0;

// ==================== 4. OBJETOS Y ESTADOS GLOBALES ====================
WiFiServer wifiServer(TCP_PORT);
WiFiClient adminClient;
BluetoothSerial SerialBT;
LiquidCrystal_I2C* lcd = nullptr;
Servo servoCerrojo;

bool lcdEncendida       = true;
bool puertaAbierta      = false;
bool solicitudPendiente = false;
bool btAutorizado       = false;
bool wifiAdminActivo    = false;
String ultimaMacBt      = "";

unsigned long ultimaActividadLcd = 0;
unsigned long tiempoApertura     = 0;

// ==================== 5. UTILIDADES DE SEGURIDAD Y VALIDACION MAC ====================
bool esMacAutorizada(const String& mac, const char* lista[], int cantidad) {
  if (MODO_DESCUBRIR_MAC) return true;
  String macUpper = mac;
  macUpper.toUpperCase();
  for (int i = 0; i < cantidad; i++) {
    if (macUpper.equalsIgnoreCase(lista[i])) {
      return true;
    }
  }
  return false;
}

// Integridad mediante checksum XOR (3.1.1.2)
String calcularChecksumXor(const String& payload) {
  uint8_t xorVal = 0;
  for (size_t i = 0; i < payload.length(); i++) {
    xorVal ^= (uint8_t)payload[i];
  }
  char hexBuf[3];
  snprintf(hexBuf, sizeof(hexBuf), "%02X", xorVal);
  return String(hexBuf);
}

String firmarTrama(const String& payload) {
  return payload + "|" + calcularChecksumXor(payload);
}

bool verificarTrama(const String& trama, String& payloadOut) {
  int sep = trama.lastIndexOf('|');
  if (sep <= 0) {
    // Permite comandos directos ya descifrados por AES si no traen sufijo XOR
    payloadOut = trama;
    return true;
  }
  String cuerpo = trama.substring(0, sep);
  String recibido = trama.substring(sep + 1);
  if (recibido.equalsIgnoreCase(calcularChecksumXor(cuerpo))) {
    payloadOut = cuerpo;
    return true;
  }
  return false;
}

// ==================== 6. CIFRADO / DESCIFRADO AES-256-CBC + BASE64 ====================
String cifrarAES256Base64(const String& textoPlano) {
  size_t inputLen = textoPlano.length();
  size_t padLen = 16 - (inputLen % 16);
  size_t totalLen = inputLen + padLen;

  uint8_t* padded = (uint8_t*)malloc(totalLen);
  uint8_t* ivAndCipher = (uint8_t*)malloc(16 + totalLen);
  if (!padded || !ivAndCipher) {
    free(padded);
    free(ivAndCipher);
    return "";
  }

  memcpy(padded, textoPlano.c_str(), inputLen);
  memset(padded + inputLen, (uint8_t)padLen, padLen); // PKCS7

  uint8_t iv[16];
  uint8_t ivCopy[16];
  for (int i = 0; i < 16; i++) {
    iv[i] = (uint8_t)(esp_random() & 0xFF);
  }
  memcpy(ivCopy, iv, 16);
  memcpy(ivAndCipher, iv, 16);

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, AES_KEY, 256);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, totalLen, ivCopy, padded, ivAndCipher + 16);
  mbedtls_aes_free(&aes);

  size_t b64MaxLen = ((16 + totalLen + 2) / 3) * 4 + 4;
  unsigned char* b64Out = (unsigned char*)malloc(b64MaxLen);
  size_t b64Len = 0;
  String resultado = "";

  if (b64Out && mbedtls_base64_encode(b64Out, b64MaxLen, &b64Len, ivAndCipher, 16 + totalLen) == 0) {
    b64Out[b64Len] = '\0';
    resultado = String((char*)b64Out);
  }

  free(padded);
  free(ivAndCipher);
  free(b64Out);
  return resultado;
}

String descifrarAES256Base64(const String& b64Texto) {
  size_t b64Len = b64Texto.length();
  if (b64Len < 24) return "";

  uint8_t* raw = (uint8_t*)malloc(b64Len);
  size_t rawLen = 0;
  if (!raw) return "";

  if (mbedtls_base64_decode(raw, b64Len, &rawLen, (const unsigned char*)b64Texto.c_str(), b64Len) != 0) {
    free(raw);
    return "";
  }
  if (rawLen <= 16 || ((rawLen - 16) % 16) != 0) {
    free(raw);
    return "";
  }

  size_t cipherLen = rawLen - 16;
  uint8_t iv[16];
  memcpy(iv, raw, 16);

  uint8_t* plain = (uint8_t*)malloc(cipherLen + 1);
  if (!plain) {
    free(raw);
    return "";
  }

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, AES_KEY, 256);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, cipherLen, iv, raw + 16, plain);
  mbedtls_aes_free(&aes);

  uint8_t padLen = plain[cipherLen - 1];
  if (padLen == 0 || padLen > 16 || padLen > cipherLen) {
    free(raw);
    free(plain);
    return "";
  }
  plain[cipherLen - padLen] = '\0';
  String texto = String((char*)plain);
  free(raw);
  free(plain);
  return texto;
}

// ==================== 7. AHORRO ENERGETICO: LCD Y SERVO (3.1.3.10) ====================
void despertarLcd(const String& linea1, const String& linea2) {
  if (!lcd) return;
  if (!lcdEncendida) {
    lcd->backlight();
    lcdEncendida = true;
  }
  lcd->clear();
  lcd->setCursor(0, 0);
  lcd->print(linea1.substring(0, 16));
  lcd->setCursor(0, 1);
  lcd->print(linea2.substring(0, 16));
  ultimaActividadLcd = millis();
}

void actualizarAhorroLcd() {
  if (lcd && lcdEncendida && !puertaAbierta && (millis() - ultimaActividadLcd >= LCD_SLEEP_MS)) {
    lcd->noBacklight();
    lcdEncendida = false;
  }
}

void moverServoConAhorro(int angulo) {
  servoCerrojo.setPeriodHertz(50);
  servoCerrojo.attach(PIN_SERVO, 500, 2400);
  servoCerrojo.write(angulo);
  delay(650); // Tiempo suficiente para alcanzar la posicion mecanica
  servoCerrojo.detach(); // Corta senal PWM para eliminar consumo de retencion del SG90
}

void emitirPitidos(int cantidad, int duracionMs) {
  for (int i = 0; i < cantidad; i++) {
    digitalWrite(PIN_BUZZER, HIGH);
    delay(duracionMs);
    digitalWrite(PIN_BUZZER, LOW);
    if (i < cantidad - 1) delay(80);
  }
}

// ==================== 8. BUFFER OFFLINE EN RAM DEL ESP32 (MCU_CACHE) ====================
void guardarEnMcuCache(const String& eventoCifrado) {
  if (mcuCacheCount < MAX_MCU_CACHE) {
    mcuCache[mcuCacheCount++] = eventoCifrado;
  } else {
    // Buffer circular: desplaza el mas antiguo y conserva los ultimos 10 eventos
    for (int i = 1; i < MAX_MCU_CACHE; i++) {
      mcuCache[i - 1] = mcuCache[i];
    }
    mcuCache[MAX_MCU_CACHE - 1] = eventoCifrado;
  }
  Serial.printf("[MCU_CACHE] Evento cifrado guardado offline (%d/%d)\n", mcuCacheCount, MAX_MCU_CACHE);
}

void transmitirEvento(const String& mensajePlano) {
  String tramaCifrada = cifrarAES256Base64(firmarTrama(mensajePlano));
  Serial.println("[TX AES-256] " + tramaCifrada);

  bool enviadoAlguno = false;
  if (adminClient && adminClient.connected() && wifiAdminActivo) {
    adminClient.println(tramaCifrada);
    enviadoAlguno = true;
  }
  if (SerialBT.hasClient() && btAutorizado) {
    SerialBT.println(tramaCifrada);
    enviadoAlguno = true;
  }
  if (!enviadoAlguno) {
    guardarEnMcuCache(tramaCifrada);
  }
}

void sincronizarMcuCache() {
  if (mcuCacheCount == 0) return;
  if (!(adminClient && adminClient.connected() && wifiAdminActivo)) return;

  for (int i = 0; i < mcuCacheCount; i++) {
    adminClient.println(mcuCache[i]);
    delay(40);
  }
  Serial.printf("[MCU_CACHE] %d eventos sincronizados con Admin Wi-Fi\n", mcuCacheCount);
  mcuCacheCount = 0;
}

// ==================== 9. LOGICA DE CONTROL DE ACCESO Y FAIL-SECURE ====================
void cerrarPuertaFailSecure(const String& motivo) {
  solicitudPendiente = false;
  puertaAbierta = false;
  digitalWrite(PIN_LED_V, LOW);
  digitalWrite(PIN_LED_R, LOW);
  moverServoConAhorro(0);
  despertarLcd("PUERTA CERRADA", "Fail-Secure (0)");
  transmitirEvento("STATE:LOCKED|" + motivo);
}

void aprobarApertura() {
  solicitudPendiente = false;
  puertaAbierta = true;
  tiempoApertura = millis();
  digitalWrite(PIN_LED_R, LOW);
  digitalWrite(PIN_LED_V, HIGH);
  moverServoConAhorro(90);
  emitirPitidos(1, 100);
  despertarLcd("PUERTA ABIERTA", "Acceso aprobado");
  transmitirEvento("STATE:OPEN|APPROVED");
}

void rechazarSolicitud() {
  solicitudPendiente = false;
  puertaAbierta = false;
  digitalWrite(PIN_LED_V, LOW);
  digitalWrite(PIN_LED_R, HIGH);
  emitirPitidos(3, 100);
  moverServoConAhorro(0);
  despertarLcd("ACCESO DENEGADO", "Puerta cerrada");
  transmitirEvento("STATE:LOCKED|REJECTED");
  delay(800);
  digitalWrite(PIN_LED_R, LOW);
}

// ==================== 10. CALLBACKS DE CONEXION BT Y WI-FI ====================
void btCallback(esp_spp_cb_event_t event, esp_spp_cb_param_t* param) {
  if (event == ESP_SPP_SRV_OPEN_EVT) {
    char macBuf[18];
    snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
             param->srv_open.rem_bda[0], param->srv_open.rem_bda[1],
             param->srv_open.rem_bda[2], param->srv_open.rem_bda[3],
             param->srv_open.rem_bda[4], param->srv_open.rem_bda[5]);
    ultimaMacBt = String(macBuf);
    Serial.println("[BT] Telefono conectado MAC: " + ultimaMacBt);

    if (esMacAutorizada(ultimaMacBt, MACS_BT_AUTORIZADAS, NUM_MACS_BT)) {
      btAutorizado = true;
      Serial.println("[BT] Operador autorizado MAC: " + ultimaMacBt);
    } else {
      btAutorizado = false;
      String alerta = cifrarAES256Base64("SEC:MAC_BT_DENIED|" + ultimaMacBt);
      guardarEnMcuCache(alerta);
      SerialBT.disconnect();
    }
  } else if (event == ESP_SPP_CLOSE_EVT) {
    btAutorizado = false;
  }
}

void verificarClientesWifi() {
  wifi_sta_list_t lista;
  esp_wifi_ap_get_sta_list(&lista);

  wifiAdminActivo = false;
  for (int i = 0; i < lista.num; i++) {
    wifi_sta_info_t sta = lista.sta[i];
    char macBuf[18];
    snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
             sta.mac[0], sta.mac[1], sta.mac[2], sta.mac[3], sta.mac[4], sta.mac[5]);
    String macStr = String(macBuf);

    if (esMacAutorizada(macStr, MACS_WIFI_AUTORIZADAS, NUM_MACS_WIFI)) {
      wifiAdminActivo = true;
      break;
    }
  }
}

void procesarComandoAdmin(const String& cmd) {
  Serial.println("[ADMIN WI-FI RX OK] " + cmd);

  if (cmd.startsWith("SYNC:")) {
    Serial.println("[SYNC EXTERNO WIFI] Registro sincronizado desde SQLite movil");
    transmitirEvento("SYNC:ACK");
  } else if (cmd == "STATUS") {
    transmitirEvento(puertaAbierta ? "STATE:OPEN" : "STATE:LOCKED");
  } else if (cmd == "APPROVE") {
    aprobarApertura();
  } else if (cmd == "REJECT") {
    rechazarSolicitud();
  } else if (cmd == "LOCK" || cmd == "0") {
    cerrarPuertaFailSecure("ADMIN_LOCK");
  }
}

void procesarComandoOperador(const String& cmd) {
  Serial.println("[BT OPERADOR RX OK] " + cmd);

  if (cmd == "REQ_OPEN") {
    solicitudPendiente = true;
    despertarLcd("SOLICITUD PEND.", "Esperando Admin");
    transmitirEvento("REQ:OPEN|operador.campo");
  } else if (cmd == "STATUS") {
    transmitirEvento(puertaAbierta ? "STATE:OPEN" : "STATE:LOCKED");
  }
}

// ==================== 11. SETUP Y LOOP PRINCIPAL ====================
uint8_t detectarDireccionLcd() {
  uint8_t candidatas[] = {0x27, 0x3F};
  for (uint8_t addr : candidatas) {
    Wire.beginTransmission(addr);
    if (Wire.endTransmission() == 0) {
      Serial.printf("[LCD] Detectada automaticamente en 0x%02X\n", addr);
      return addr;
    }
  }
  return 0x27;
}

void setup() {
  Serial.begin(115200);
  delay(200);

  pinMode(PIN_LED_V, OUTPUT);
  pinMode(PIN_LED_R, OUTPUT);
  pinMode(PIN_BUZZER, OUTPUT);
  digitalWrite(PIN_LED_V, LOW);
  digitalWrite(PIN_LED_R, LOW);
  digitalWrite(PIN_BUZZER, LOW);

  Wire.begin(PIN_SDA, PIN_SCL);
  uint8_t lcdAddr = detectarDireccionLcd();
  lcd = new LiquidCrystal_I2C(lcdAddr, 16, 2);
  lcd->init();
  lcd->backlight();

  WiFi.mode(WIFI_AP);
  WiFi.softAP(WIFI_AP_SSID, WIFI_AP_PASS);
  wifiServer.begin();
  Serial.print("[WI-FI AP] ");
  Serial.println(WIFI_AP_SSID);
  Serial.print("[IP] ");
  Serial.println(WiFi.softAPIP());

  SerialBT.register_callback(btCallback);
  SerialBT.begin(BT_DEV_NAME);
  Serial.println("[BT] Activo: OTSEC_ESP32_BT (AES-256-CBC)");

  // Estado inicial obligatorio Fail-Secure (0°)
  cerrarPuertaFailSecure("BOOT");
}

void loop() {
  // 1. Aceptar cliente Wi-Fi Admin autorizado por MAC
  if (wifiServer.hasClient()) {
    verificarClientesWifi();
    if (wifiAdminActivo) {
      if (adminClient) adminClient.stop();
      adminClient = wifiServer.available();
      Serial.println("[WI-FI] Admin autorizado MAC: 48:8A:E8:D9:7B:0A");
      sincronizarMcuCache();
    } else {
      WiFiClient rechazado = wifiServer.available();
      rechazado.stop();
      Serial.println("[SEC] Conexion Wi-Fi rechazada por MAC no autorizada");
    }
  }

  // 2. Leer tramas cifradas desde Wi-Fi Admin
  if (adminClient && adminClient.connected() && adminClient.available()) {
    String linea = adminClient.readStringUntil('\n');
    linea.trim();
    if (linea.length() > 0) {
      Serial.println("[WIFI RX AES-256] " + linea);
      String descifrada = descifrarAES256Base64(linea);
      String cmd;
      if (descifrada.length() > 0 && verificarTrama(descifrada, cmd)) {
        procesarComandoAdmin(cmd);
      }
    }
  }

  // 3. Leer tramas cifradas desde Bluetooth Operador
  if (SerialBT.available() && btAutorizado) {
    String linea = SerialBT.readStringUntil('\n');
    linea.trim();
    if (linea.length() > 0) {
      Serial.println("[BT RX AES-256] " + linea);
      String descifrada = descifrarAES256Base64(linea);
      String cmd;
      if (descifrada.length() > 0 && verificarTrama(descifrada, cmd)) {
        procesarComandoOperador(cmd);
      }
    }
  }

  // 4. Auto-Lock tras 3 segundos de apertura (Contingencia)
  if (puertaAbierta && (millis() - tiempoApertura >= AUTO_LOCK_MS)) {
    cerrarPuertaFailSecure("AUTO_LOCK_3S");
  }

  // 5. Ahorro de energia LCD tras 15 segundos de inactividad
  actualizarAhorroLcd();
}
