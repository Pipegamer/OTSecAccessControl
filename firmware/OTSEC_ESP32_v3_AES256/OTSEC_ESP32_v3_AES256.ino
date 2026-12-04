#include <WiFi.h>
#include <esp_wifi.h>
#if __has_include(<esp_random.h>)
  #include <esp_random.h>
#else
  #include <esp_system.h>
#endif
#include <BluetoothSerial.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <ESP32Servo.h>
#include "mbedtls/aes.h"
#include "mbedtls/base64.h"

// ================= 1. SEGURIDAD: WHITELIST MAC Y CLAVE AES-256 =================
// Paso 1: dejar en true para capturar las MAC reales en el Monitor Serie (115200).
// Paso 2: pegar las MAC reales abajo y cambiar a false antes de evaluar.
const bool MODO_DESCUBRIR_MAC = true;

const char* MACS_BT_AUTORIZADAS[] = {
  "AA:BB:CC:DD:EE:01", // MAC Bluetooth real del telefono Usuario
  "AA:BB:CC:DD:EE:02"
};
const int NUM_MACS_BT = 2;

const char* MACS_WIFI_AUTORIZADAS[] = {
  "11:22:33:44:55:01"  // MAC Wi-Fi real del telefono Admin
};
const int NUM_MACS_WIFI = 1;

// Clave simetrica de 32 bytes (256 bits), identica a TRANSIT_KEY en SecurityUtils.kt
const unsigned char AES_KEY[32] = {
  'O','T','S','e','c','I','n','d','u','s','t','r','i','a','l','K',
  'e','y','2','0','2','6','_','I','S','O','2','7','4','0','0','!'
};

// ================= 2. RED WI-FI (1 CLIENTE MAXIMO POR SEGURIDAD) =================
const char* AP_SSID = "OTSEC_ESP32_WIFI";
const char* AP_PASS = "Otsec2026!";
const uint16_t TCP_PORT = 8899;

WiFiServer adminServer(TCP_PORT);
WiFiClient adminClient;
BluetoothSerial SerialBT;

// ================= 3. HARDWARE Y AHORRO ENERGETICO =================
LiquidCrystal_I2C* lcd = nullptr;
bool lcdDisponible = false;
bool backlightEncendido = false;
unsigned long ultimaActividadMs = 0;
const unsigned long LCD_SLEEP_MS = 15000;

Servo cerrojo;
bool servoActivo = false;
unsigned long tiempoServoMs = 0;
const unsigned long SERVO_DETACH_MS = 650;

const int PIN_SERVO     = 13;
const int PIN_BUZZER    = 25;
const int PIN_LED_VERDE = 26;
const int PIN_LED_ROJO  = 27;

// ================= 4. ESTADO Y COLA OFFLINE DEL MCU =================
volatile bool eventoNuevaConexionBT = false;
volatile bool btMacAutorizada = false;
char ultimaMacBT[18] = "00:00:00:00:00:00";

bool solicitudPendiente = false;
String usuarioSolicitante = "";
String macSolicitante = "";

bool puertaAbierta = false;
unsigned long tiempoAperturaMs = 0;
const unsigned long AUTO_LOCK_MS = 3000;

const int MAX_OFFLINE_QUEUE = 10;
String colaOfflineAdmin[MAX_OFFLINE_QUEUE];
int colaInicio = 0;
int colaCantidad = 0;

String bufferBT = "";
String bufferAdmin = "";

// ================= CIFRADO AES-256-CBC + CHECKSUM XOR =================
String calcularChecksum(const String &payload) {
  uint8_t x = 0;
  for (size_t i = 0; i < payload.length(); i++) {
    x ^= (uint8_t)payload[i];
  }
  char hexBuf[3];
  snprintf(hexBuf, sizeof(hexBuf), "%02X", x);
  return String(hexBuf);
}

bool verificarChecksum(const String &raw, String &payloadSinCs) {
  int ultimoSep = raw.lastIndexOf('|');
  if (ultimoSep <= 0 || ultimoSep >= (int)raw.length() - 1) return false;
  payloadSinCs = raw.substring(0, ultimoSep);
  String csRecibido = raw.substring(ultimoSep + 1);
  csRecibido.trim();
  return csRecibido.equalsIgnoreCase(calcularChecksum(payloadSinCs));
}

String encryptAES256(const String &plain) {
  size_t plainLen = plain.length();
  if (plainLen > 240) plainLen = 240;

  uint8_t padLen = 16 - (plainLen % 16);
  size_t paddedLen = plainLen + padLen;

  uint8_t plainBuf[256];
  memcpy(plainBuf, plain.c_str(), plainLen);
  for (size_t i = plainLen; i < paddedLen; i++) {
    plainBuf[i] = padLen;
  }

  uint8_t combined[272]; // 16 bytes IV + hasta 256 bytes cifrados
  uint8_t ivWork[16];
  for (int i = 0; i < 16; i++) {
    combined[i] = (uint8_t)(esp_random() & 0xFF);
    ivWork[i] = combined[i];
  }

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, AES_KEY, 256);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, paddedLen, ivWork, plainBuf, combined + 16);
  mbedtls_aes_free(&aes);

  unsigned char b64Out[400];
  size_t b64Len = 0;
  if (mbedtls_base64_encode(b64Out, sizeof(b64Out) - 1, &b64Len, combined, 16 + paddedLen) != 0) {
    return "";
  }
  b64Out[b64Len] = '\0';
  return String((char*)b64Out);
}

bool decryptAES256(const String &b64In, String &plainOut) {
  if (b64In.length() == 0) return false;

  unsigned char combined[320];
  size_t combinedLen = 0;
  int ret = mbedtls_base64_decode(
    combined, sizeof(combined), &combinedLen,
    (const unsigned char*)b64In.c_str(), b64In.length()
  );
  if (ret != 0 || combinedLen < 32 || ((combinedLen - 16) % 16 != 0)) {
    return false;
  }

  uint8_t ivWork[16];
  memcpy(ivWork, combined, 16);
  size_t cipherLen = combinedLen - 16;
  uint8_t plainBuf[320];

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, AES_KEY, 256);
  ret = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, cipherLen, ivWork, combined + 16, plainBuf);
  mbedtls_aes_free(&aes);
  if (ret != 0) return false;

  uint8_t padLen = plainBuf[cipherLen - 1];
  if (padLen == 0 || padLen > 16 || padLen > cipherLen) return false;
  for (size_t i = cipherLen - padLen; i < cipherLen; i++) {
    if (plainBuf[i] != padLen) return false;
  }

  size_t actualLen = cipherLen - padLen;
  plainBuf[actualLen] = '\0';
  plainOut = String((char*)plainBuf);
  return true;
}

String construirTramaSegura(const String &estado, int angulo, const String &tag, const String &msg) {
  // Sanitiza '|' y acota longitud antes de firmar para que el checksum XOR nunca se corte
  String msgSeguro = msg;
  msgSeguro.replace("|", "/");
  if (msgSeguro.length() > 180) {
    msgSeguro = msgSeguro.substring(0, 180);
  }
  String cuerpo = estado + "|" + String(angulo) + "|" + tag + "|" + msgSeguro;
  String firmada = cuerpo + "|" + calcularChecksum(cuerpo);
  return encryptAES256(firmada);
}

// ================= COLA OFFLINE EN MICROCONTROLADOR =================
void encolarParaAdmin(const String &tramaCifrada) {
  int idx = (colaInicio + colaCantidad) % MAX_OFFLINE_QUEUE;
  if (colaCantidad < MAX_OFFLINE_QUEUE) {
    colaOfflineAdmin[idx] = tramaCifrada;
    colaCantidad++;
  } else {
    colaOfflineAdmin[colaInicio] = tramaCifrada;
    colaInicio = (colaInicio + 1) % MAX_OFFLINE_QUEUE;
  }
  Serial.println("[MCU_CACHE] Evento cifrado guardado offline (" + String(colaCantidad) + "/" + String(MAX_OFFLINE_QUEUE) + ")");
}

void vaciarColaAdmin() {
  if (!(adminClient && adminClient.connected()) || colaCantidad == 0) return;
  Serial.println("[MCU_CACHE] Sincronizando " + String(colaCantidad) + " evento(s) AES-256 con Admin...");
  while (colaCantidad > 0) {
    adminClient.println(colaOfflineAdmin[colaInicio]);
    colaInicio = (colaInicio + 1) % MAX_OFFLINE_QUEUE;
    colaCantidad--;
    delay(30);
  }
}

// ================= HARDWARE AUXILIAR =================
void despertarLCD() {
  ultimaActividadMs = millis();
  if (lcdDisponible && !backlightEncendido) {
    lcd->backlight();
    backlightEncendido = true;
  }
}

void mostrarLCD(const char* l1, const char* l2) {
  despertarLCD();
  if (!lcdDisponible) return;
  lcd->clear();
  lcd->setCursor(0, 0);
  lcd->print(l1);
  lcd->setCursor(0, 1);
  lcd->print(l2);
}

void moverServoConAhorro(int angulo) {
  if (!cerrojo.attached()) {
    cerrojo.setPeriodHertz(50);
    cerrojo.attach(PIN_SERVO, 500, 2400);
  }
  cerrojo.write(angulo);
  servoActivo = true;
  tiempoServoMs = millis();
}

void pitar(int veces, int duracionMs) {
  for (int i = 0; i < veces; i++) {
    digitalWrite(PIN_BUZZER, HIGH);
    delay(duracionMs);
    digitalWrite(PIN_BUZZER, LOW);
    if (i < veces - 1) delay(80);
  }
}

// ================= CALLBACK BLUETOOTH Y VALIDACION MAC =================
void btCallback(esp_spp_cb_event_t event, esp_spp_cb_param_t *param) {
  if (event == ESP_SPP_SRV_OPEN_EVT) {
    btMacAutorizada = false;
    snprintf(
      ultimaMacBT, sizeof(ultimaMacBT),
      "%02X:%02X:%02X:%02X:%02X:%02X",
      param->srv_open.rem_bda[0], param->srv_open.rem_bda[1],
      param->srv_open.rem_bda[2], param->srv_open.rem_bda[3],
      param->srv_open.rem_bda[4], param->srv_open.rem_bda[5]
    );
    eventoNuevaConexionBT = true;
  } else if (event == ESP_SPP_CLOSE_EVT) {
    btMacAutorizada = false;
  }
}

bool estaEnLista(const char* mac, const char* lista[], int total) {
  for (int i = 0; i < total; i++) {
    if (strcasecmp(mac, lista[i]) == 0) return true;
  }
  return false;
}

bool validarMacWifiAdmin(String &macDetectada) {
  wifi_sta_list_t staList;
  if (esp_wifi_ap_get_sta_list(&staList) != ESP_OK || staList.num == 0) {
    macDetectada = "DESCONOCIDA";
    return false;
  }
  char macStr[18];
  snprintf(
    macStr, sizeof(macStr),
    "%02X:%02X:%02X:%02X:%02X:%02X",
    staList.sta[0].mac[0], staList.sta[0].mac[1],
    staList.sta[0].mac[2], staList.sta[0].mac[3],
    staList.sta[0].mac[4], staList.sta[0].mac[5]
  );
  macDetectada = String(macStr);
  Serial.println("[WIFI] Estacion conectada MAC: " + macDetectada);
  return (MODO_DESCUBRIR_MAC || estaEnLista(macStr, MACS_WIFI_AUTORIZADAS, NUM_MACS_WIFI));
}

// ================= ENVIO UNIFICADO CIFRADO =================
void despacharEvento(const String &estado, int angulo, const String &tag, const String &msg, bool guardarSiAdminOffline) {
  String tramaCifrada = construirTramaSegura(estado, angulo, tag, msg);
  if (SerialBT.hasClient() && btMacAutorizada) {
    SerialBT.println(tramaCifrada);
  }
  if (adminClient && adminClient.connected()) {
    adminClient.println(tramaCifrada);
  } else if (guardarSiAdminOffline) {
    encolarParaAdmin(tramaCifrada);
  }
  Serial.println("[TX AES-256] " + tramaCifrada);
}

void abrirPuerta(const String &motivo) {
  moverServoConAhorro(90);
  digitalWrite(PIN_LED_VERDE, HIGH);
  digitalWrite(PIN_LED_ROJO, LOW);
  mostrarLCD("PUERTA ABIERTA", "Acceso aprobado");
  pitar(1, 100);

  puertaAbierta = true;
  tiempoAperturaMs = millis();
  solicitudPendiente = false;
  despacharEvento("OPEN", 90, "[APROBADO]", motivo, true);
}

void cerrarPuerta(const String &motivo) {
  moverServoConAhorro(0);
  digitalWrite(PIN_LED_VERDE, LOW);
  digitalWrite(PIN_LED_ROJO, LOW);
  mostrarLCD("PUERTA CERRADA", "Fail-Secure (0)");

  puertaAbierta = false;
  despacharEvento("LOCKED", 0, "[ESTADO]", motivo, false);
}

void rechazarAcceso(const String &motivo) {
  moverServoConAhorro(0);
  digitalWrite(PIN_LED_VERDE, LOW);
  digitalWrite(PIN_LED_ROJO, HIGH);
  mostrarLCD("PUERTA CERRADA", "Acceso rechazado");
  pitar(3, 140);

  puertaAbierta = false;
  solicitudPendiente = false;
  despacharEvento("REJECTED", 0, "[RECHAZADO]", motivo, true);
}

// ================= PROCESAMIENTO DE COMANDOS CIFRADOS =================
void procesarComandoBT(String raw) {
  raw.trim();
  if (raw.length() == 0) return;

  if (!btMacAutorizada) {
    SerialBT.println(construirTramaSegura("DENIED", 0, "[SEC]", "MAC BT no autorizada"));
    return;
  }

  Serial.println("[BT RX AES-256] " + raw);
  String descifrada = "";
  if (!decryptAES256(raw, descifrada)) {
    Serial.println("[INT] Fallo descifrado AES-256 BT");
    SerialBT.println(construirTramaSegura("DENIED", 0, "[INT]", "Trama BT rechazada (AES-256)"));
    return;
  }

  String cmd = "";
  if (!verificarChecksum(descifrada, cmd)) {
    Serial.println("[INT] Checksum invalido BT");
    SerialBT.println(construirTramaSegura("DENIED", 0, "[INT]", "Trama BT corrupta (Checksum)"));
    return;
  }

  Serial.println("[BT RX OK] " + cmd);

  if (cmd.startsWith("REQ_OPEN|")) {
    usuarioSolicitante = cmd.substring(9);
    macSolicitante = String(ultimaMacBT);
    solicitudPendiente = true;

    mostrarLCD("SOLICITUD PEND.", "Esperando Admin");
    pitar(1, 70);
    despacharEvento("PENDING", 0, "[SOLICITUD]", usuarioSolicitante + " (" + macSolicitante + ") solicita abrir", true);
  } else if (cmd.startsWith("SYNC_LOG|")) {
    String detalle = cmd.substring(9);
    Serial.println("[SYNC EXTERNO BT] " + detalle);
    SerialBT.println(construirTramaSegura("SYNC_ACK", 0, "[SYNC]", "Log offline recibido por ESP32"));
    String syncFrame = construirTramaSegura("LOCKED", puertaAbierta ? 90 : 0, "[SYNC_USER]", detalle);
    if (adminClient && adminClient.connected()) {
      adminClient.println(syncFrame);
    } else {
      encolarParaAdmin(syncFrame);
    }
  } else {
    SerialBT.println(construirTramaSegura("DENIED", 0, "[RBAC]", "Rol Usuario solo puede solicitar apertura"));
  }
}

void procesarComandoAdmin(String raw) {
  raw.trim();
  if (raw.length() == 0) return;

  Serial.println("[WIFI RX AES-256] " + raw);
  String descifrada = "";
  if (!decryptAES256(raw, descifrada)) {
    Serial.println("[INT] Fallo descifrado AES-256 Wi-Fi");
    adminClient.println(construirTramaSegura("DENIED", 0, "[INT]", "Trama Wi-Fi rechazada (AES-256)"));
    return;
  }

  String cmd = "";
  if (!verificarChecksum(descifrada, cmd)) {
    Serial.println("[INT] Checksum invalido Wi-Fi");
    adminClient.println(construirTramaSegura("DENIED", 0, "[INT]", "Trama Wi-Fi corrupta (Checksum)"));
    return;
  }

  Serial.println("[WIFI ADMIN RX OK] " + cmd);

  if (cmd == "APPROVE") {
    abrirPuerta(solicitudPendiente ? ("Admin aprobo a " + usuarioSolicitante) : "Admin ejecuto apertura");
  } else if (cmd == "REJECT") {
    rechazarAcceso("Admin rechazo a " + (solicitudPendiente ? usuarioSolicitante : String("operador")));
  } else if (cmd == "LOCK") {
    cerrarPuerta("Admin aseguro puerta (0 grados)");
  } else if (cmd == "STATUS") {
    if (solicitudPendiente) {
      adminClient.println(construirTramaSegura("PENDING", 0, "[SOLICITUD]", usuarioSolicitante + " (" + macSolicitante + ") solicita abrir"));
    } else {
      adminClient.println(construirTramaSegura(puertaAbierta ? "OPEN" : "LOCKED", puertaAbierta ? 90 : 0, "[ESTADO]", puertaAbierta ? "Puerta abierta" : "Puerta cerrada"));
    }
  } else if (cmd.startsWith("SYNC_LOG|")) {
    Serial.println("[SYNC EXTERNO WIFI] " + cmd.substring(9));
    adminClient.println(construirTramaSegura("SYNC_ACK", 0, "[SYNC]", "Cache Admin sincronizada en ESP32"));
  }
}

byte detectarDireccionLCD() {
  Wire.begin(21, 22);
  byte candidatas[] = {0x27, 0x3F};
  for (byte addr : candidatas) {
    Wire.beginTransmission(addr);
    if (Wire.endTransmission() == 0) {
      return addr;
    }
  }
  for (byte addr = 1; addr < 127; addr++) {
    Wire.beginTransmission(addr);
    if (Wire.endTransmission() == 0) {
      return addr;
    }
  }
  return 0;
}

void setup() {
  Serial.begin(115200);
  delay(300);

  bufferBT.reserve(520);
  bufferAdmin.reserve(520);

  pinMode(PIN_LED_VERDE, OUTPUT);
  pinMode(PIN_LED_ROJO, OUTPUT);
  pinMode(PIN_BUZZER, OUTPUT);

  byte addrLCD = detectarDireccionLCD();
  if (addrLCD != 0) {
    Serial.print("[LCD] Detectada automaticamente en 0x");
    Serial.println(addrLCD, HEX);
    lcd = new LiquidCrystal_I2C(addrLCD, 16, 2);
    lcd->init();
    lcd->backlight();
    lcdDisponible = true;
    backlightEncendido = true;
    mostrarLCD("INICIANDO...", "OT-SEC AES-256");
  } else {
    Serial.println("[LCD] No detectada en I2C (D21/D22). Sistema continuara sin LCD.");
  }

  WiFi.mode(WIFI_AP);
  WiFi.softAP(AP_SSID, AP_PASS, 1, 0, 1);
  adminServer.begin();
  Serial.print("[WIFI] AP: ");
  Serial.print(AP_SSID);
  Serial.print(" | IP: ");
  Serial.println(WiFi.softAPIP());

  SerialBT.register_callback(btCallback);
  SerialBT.begin("OTSEC_ESP32_BT");
  Serial.println("[BT] Listo: OTSEC_ESP32_BT (AES-256-CBC)");

  cerrarPuerta("Sistema iniciado (Fail-Secure)");
}

void loop() {
  // 1. Validar MAC Bluetooth al conectarse un telefono
  if (eventoNuevaConexionBT) {
    eventoNuevaConexionBT = false;
    bufferBT = "";
    Serial.print("[BT] Telefono conectado MAC: ");
    Serial.println(ultimaMacBT);

    if (MODO_DESCUBRIR_MAC || estaEnLista(ultimaMacBT, MACS_BT_AUTORIZADAS, NUM_MACS_BT)) {
      btMacAutorizada = true;
      SerialBT.println(construirTramaSegura("LOCKED", 0, "[SYS]", "MAC BT verificada: " + String(ultimaMacBT)));
    } else {
      btMacAutorizada = false;
      String alerta = construirTramaSegura("DENIED", 0, "[SEC]", "MAC BT NO AUTORIZADA (" + String(ultimaMacBT) + ")");
      SerialBT.println(alerta);
      if (adminClient && adminClient.connected()) adminClient.println(alerta);
      else encolarParaAdmin(alerta);
      delay(120);
      SerialBT.disconnect();
    }
  }

  // 2. Aceptar conexion Wi-Fi del Admin y vaciar cola offline del MCU
  WiFiClient nuevo = adminServer.available();
  if (nuevo) {
    String macWifi = "";
    if (validarMacWifiAdmin(macWifi)) {
      if (adminClient && adminClient.connected()) adminClient.stop();
      adminClient = nuevo;
      bufferAdmin = "";
      Serial.println("[WIFI] Admin autorizado MAC: " + macWifi);
      adminClient.println(construirTramaSegura("LOCKED", 0, "[SYS]", "Admin conectado (MAC: " + macWifi + ")"));
      vaciarColaAdmin();
    } else {
      Serial.println("[WIFI] Admin RECHAZADO MAC: " + macWifi);
      nuevo.println(construirTramaSegura("DENIED", 0, "[SEC]", "MAC Wi-Fi no autorizada (" + macWifi + ")"));
      delay(100);
      nuevo.stop();
    }
  }

  // 3. Leer BT (buffer de 512 bytes para tramas Base64 AES-256)
  while (SerialBT.available()) {
    char c = SerialBT.read();
    if (c == '\n' || c == '\r') {
      procesarComandoBT(bufferBT);
      bufferBT = "";
    } else if (bufferBT.length() < 512) {
      bufferBT += c;
    }
  }

  // 4. Leer Wi-Fi Admin (buffer de 512 bytes para tramas Base64 AES-256)
  if (adminClient && adminClient.connected()) {
    while (adminClient.available()) {
      char c = adminClient.read();
      if (c == '\n' || c == '\r') {
        procesarComandoAdmin(bufferAdmin);
        bufferAdmin = "";
      } else if (bufferAdmin.length() < 512) {
        bufferAdmin += c;
      }
    }
  }

  // 5. Auto-Lock a los 3s
  if (puertaAbierta && (millis() - tiempoAperturaMs >= AUTO_LOCK_MS)) {
    cerrarPuerta("Auto-Lock (3s) -> Puerta cerrada");
  }

  // 6. Ahorro de energia: desenergizar servo al completar giro
  if (servoActivo && (millis() - tiempoServoMs >= SERVO_DETACH_MS)) {
    cerrojo.detach();
    servoActivo = false;
  }

  // 7. Ahorro de energia: apagar retroiluminacion LCD tras 15s en reposo
  if (lcdDisponible && backlightEncendido && !puertaAbierta && !solicitudPendiente &&
      (millis() - ultimaActividadMs >= LCD_SLEEP_MS)) {
    lcd->noBacklight();
    backlightEncendido = false;
  }
}
