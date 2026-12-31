/*
LabSync Main ESP32 Client v3.30 -- consolidated reliability update

Hardware/polarity unchanged:
Door relay: GPIO26, active LOW. Fan relay: GPIO27, active HIGH.
Button: GPIO25, INPUT_PULLUP, pressed LOW.

Fan operates on its own timer: 5 minutes ON, 10 minutes OFF, starting
immediately after boot completes. No fingerprint, Wi-Fi, door, camera,
enrollment, or HTTP event changes that timer. Relay stays OFF during boot.
Door button remains inhibited until boot completes, independently of fan.
Fan-task failure leaves only the fan OFF; the terminal continues operating.
Concurrent operation requires adequate supply capacity and noise protection.

All fingerprint logins (user and admin) require backend face verification.
Successful face registration alone never unlocks; lift and rescan fingerprint
for a new verification session. Existing remote unlock and exit button remain.

Preview stays running during face HTTP requests. Each attempt has a two-second
live alignment countdown and uses a newly received JPEG after the countdown.
Fingerprint light is commanded steady ON once, with basic-LED fallback.
No periodic LED refresh after acknowledgement; reassert after workflows/recovery.
Backend heartbeat is independent. Finger scanning pauses during face workflows;
the illumination stays ON. Idle app-command HTTP polling runs in the network worker.
v3.30: single cloud HTTP/TLS owner, explicit transport/user lookup results, bounded
lookup retry, SNTP confirmation with three servers, heartbeat backoff, three fresh
fingerprint searches, diagnostic timestamps, fixed CPU commissioning frequency.
The Wi-Fi modem sleep configuration is unchanged by default; a separate opt-in
test is available. Camera firmware and backend endpoints are unchanged.

UI/power update notes:
- v3.19: removed decorative header/footer fills, dividers, cards and accent bars.
- v3.23: original text sizes retained: 9 pt serif main messages and 6x8 sans labels.
  Branding remains on home/boot only; workflow progress is visible without a title.
  The camera has a fixed four-corner alignment guide and a rounded tracked-face box.
  Wi-Fi disconnect reasons are logged. The Wi-Fi icon and status text have no panel.
- v3.24: modem sleep stays disabled in standby to test the beacon-timeout issue;
  camera status text is cleared only where the JPEG does not cover its area.
  The live camera fills the screen, with transparent glyphs redrawn on each frame.
- v3.25: avoid competing manual Wi-Fi reconnect attempts while the core
  automatically reconnects; poll for a finger more often in the idle loop.
  Send the sensor LED ON command once when acknowledged and retry failures
  promptly, avoiding a repeated command that may restart its light pattern.
- v3.26: restore v3.18 Wi-Fi standby and reconnect behavior for comparison.
  The v3.25 UI, fingerprint, face and heartbeat behavior is retained.
- v3.27: use the core's automatic reconnect without competing manual attempts;
  keep modem sleep disabled in standby and log Wi-Fi disconnect reasons.
- v3.28: use the single Wi-Fi monitor below to report state/RSSI every 5 seconds
  and retry at 15-second intervals; the earlier connection and power controls
  have been removed. Initialize the fingerprint reader without waiting for Wi-Fi;
  draw the splash before enabling the backlight; return to scanning while the door worker
  completes its 5-second pulse; recover after repeated fingerprint UART errors;
  limit idle heartbeat/command HTTP waits.
- v3.29: core auto-reconnect only; HTTP command polling moved off the fingerprint loop.
- Home date/time: IST (UTC +05:30), minute redraws, pending until NTP is valid.
- Hollow 4..1 glyphs modify boundary pixels only; live camera pixels remain inside.
- v3.20: the embedded wallpaper-frame transition is removed. Screen changes now use a smooth
  backlight fade (180 ms out, new screen drawn while dark, 180 ms in). Tune UI_FADE_OUT_MS /
  UI_FADE_IN_MS. Needs the backlight PWM; if it is unavailable the screen just switches.
- Current-board standby: fixed CPU, backlight dim after 10 s.
  No deep/light sleep, unsupported sdkconfig options or extra build files are used.
  Fingerprint light/scanning, fan schedules, door button and server polling remain.
- Actual TFT appearance, power/current and connected hardware need device testing.
*/

#include <Adafruit_Fingerprint.h>
#include <Adafruit_GFX.h>
#include <Adafruit_ILI9341.h>
#include <Fonts/FreeSansBold24pt7b.h>
#include <Fonts/FreeSans9pt7b.h>
#include <Fonts/FreeSerifBold9pt7b.h>
#include <math.h>
#include "esp32-hal-cpu.h"
#include <Arduino.h>
#include <ArduinoJson.h>
#include <ESPmDNS.h>
#include <HTTPClient.h>
#include <NetworkClient.h>
#include <Preferences.h>
#include <SPI.h>
#include <TJpg_Decoder.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <WiFiUdp.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include "mbedtls/md.h"
#include "esp_random.h"
#include "esp_system.h"
#include "driver/gpio.h"
#include "esp_heap_caps.h"
#include <time.h>
#include <sys/time.h>
#include <atomic>
#include <new>
#include <freertos/queue.h>
#include <freertos/semphr.h>
enum BackendState { BACKEND_RESPONSE, BACKEND_OFFLINE, BACKEND_TIME_PENDING,
                    BACKEND_BUSY, BACKEND_NOT_READY, BACKEND_TRANSPORT_ERROR };
struct BackendReply {
  BackendState state = BACKEND_NOT_READY;
  int status = 0;
  unsigned long elapsedMs = 0;
  uint32_t retryAfterMs = 0;
  String body;
};
enum UserLookupState { LOOKUP_FOUND, LOOKUP_NOT_FOUND, LOOKUP_OFFLINE,
                       LOOKUP_TIME_PENDING, LOOKUP_BUSY, LOOKUP_TRANSPORT_ERROR,
                       LOOKUP_AUTH_REJECTED, LOOKUP_SERVER_BUSY, LOOKUP_INVALID_REPLY, LOOKUP_EXPIRED };
struct FaceBox { int x; int y; int w; int h; bool valid; };
struct FaceReply {
  bool completed = false;
  bool sampleAccepted = false;
  bool uploadComplete = false;
  int acceptedSamples = -1;
  int requiredSamples = -1;
  int httpStatus = 0;
  uint32_t retryAfterMs = 0;
  char message[128] = {};
};
enum FaceRequestMode { FACE_REQUEST_NONE, FACE_REQUEST_VERIFY, FACE_REQUEST_ENROLL };
struct FaceResult;
struct FaceJob;
struct LocalFaceFrame;
struct UploadEndpoint { String host; uint16_t port = 0; bool secure = false; };
class MjpegParser;
class MultipartBodyStream;
uint32_t parseRetryAfterMs(String value);
void monitorWiFi();
void updateWiFiIndicator(bool force = false);
void keepFingerprintLightOn(bool force = false);
void uiDelay(uint32_t milliseconds);
void serviceStandbyPower();
void uiSetActivePower();
extern std::atomic<bool> previewActive;
extern std::atomic<bool> faceRequestBusy;
enum UiScreen { UI_SCREEN_NONE, UI_SCREEN_BOOT, UI_SCREEN_HOME, UI_SCREEN_PRINT,
                UI_SCREEN_FACE, UI_SCREEN_RESULT, UI_SCREEN_SYSTEM };
enum UiStage { UI_STAGE_NONE, UI_STAGE_PRINT, UI_STAGE_FACE, UI_STAGE_ACCESS };

// ============================================================
// WiFi / lab configuration
// ============================================================
#include "labsync_secrets.h"

const char *DEFAULT_SERVER_URL = "https://labsync-460952407297.asia-south1.run.app";
String activeServerUrl = DEFAULT_SERVER_URL;
const char *CAMERA_MDNS_NAME = "esp32cam";
const char *CAMERA_IP_FALLBACK = "esp32cam";
const char *ROOM_ID = "ROOM-001";
const char *DEVICE_ID = "test-esp32-01";


unsigned long long epochMs() {
  struct timeval now = {};
  if (gettimeofday(&now, nullptr) != 0 || now.tv_sec <= 1600000000) return 0;
  return static_cast<unsigned long long>(now.tv_sec) * 1000ULL +
         static_cast<unsigned long long>(now.tv_usec) / 1000ULL;
}

constexpr uint32_t NTP_RECONFIGURE_MS = 120000;
std::atomic<uint32_t> lastNtpRequestAt{0};
std::atomic<bool> ntpReadyLogged{false};

void ensureDeviceTimeSync() {
  if (WiFi.status() != WL_CONNECTED) return;
  const uint32_t now = millis();
  if (epochMs() != 0) {
    if (!ntpReadyLogged.exchange(true)) {
      Serial.printf("[AUTH] Time ready at uptime=%lu ms\n", (unsigned long)now);
    }
    return;
  }
  ntpReadyLogged.store(false);
  uint32_t previous = lastNtpRequestAt.load();
  // SNTP handles its own retries. Reconfigure only after an extended invalid-clock window.
  if ((previous == 0 || now - previous >= NTP_RECONFIGURE_MS) &&
      lastNtpRequestAt.compare_exchange_strong(previous, now ? now : 1)) {
    configTime(0, 0, "pool.ntp.org", "time.google.com", "time.cloudflare.com");
    Serial.printf("[AUTH] SNTP %s at uptime=%lu ms; awaiting valid time\n",
                  previous ? "reconfigure" : "start", (unsigned long)now);
  }
}

String lastExecutedCommandId = "";
bool lastExecutedCommandOk = false;

// ============================================================
// CAMERA DISCOVERY
// ============================================================
constexpr uint16_t CAMERA_DISCOVERY_PORT = 4210;
constexpr uint32_t CAMERA_UDP_WAIT_MS = 1300;
constexpr uint16_t CAMERA_CONNECT_TIMEOUT_MS = 2500;
constexpr uint16_t CAMERA_WAKE_TIMEOUT_MS = 15000;
constexpr uint16_t CAMERA_COMMAND_TIMEOUT_MS = 5000;

WiFiUDP cameraDiscoveryUdp;
bool cameraUdpStarted = false;

// ============================================================
// TFT
// ============================================================
constexpr int TFT_CS = 15;
constexpr int TFT_RST = 4;
constexpr int TFT_DC = 2;
constexpr int TFT_MOSI = 23;
constexpr int TFT_SCLK = 18;
constexpr int TFT_MISO = 19;
constexpr int TFT_LED = 21;
constexpr uint8_t TFT_ROTATION = 2;

// ============================================================
// FINGERPRINT
// ============================================================
constexpr int FINGERPRINT_RX = 16;
constexpr int FINGERPRINT_TX = 17;
constexpr uint32_t FP_BAUD = 57600;

// ============================================================
// DOOR RELAY
// ============================================================
constexpr int RELAY_PIN = 26;
constexpr unsigned long RELAY_OPEN_MS = 5000;
constexpr bool DOOR_RELAY_ACTIVE_HIGH = false;
constexpr int DOOR_RELAY_ON_LEVEL  = DOOR_RELAY_ACTIVE_HIGH ? HIGH : LOW;
constexpr int DOOR_RELAY_OFF_LEVEL = DOOR_RELAY_ACTIVE_HIGH ? LOW  : HIGH;

constexpr int DOOR_BUTTON_PIN = 25;
constexpr bool DOOR_BUTTON_ACTIVE_HIGH = false;
constexpr int DOOR_BUTTON_PIN_MODE =
    DOOR_BUTTON_ACTIVE_HIGH ? INPUT_PULLDOWN : INPUT_PULLUP;
constexpr int DOOR_BUTTON_PRESSED_LEVEL =
    DOOR_BUTTON_ACTIVE_HIGH ? HIGH : LOW;

constexpr uint32_t DOOR_BUTTON_DEBOUNCE_MS = 30;
constexpr uint32_t DOOR_BUTTON_UNLOCK_MS = 5000;
constexpr uint32_t DOOR_TASK_POLL_MS = 10;

// ============================================================
// FAN RELAY
// ============================================================
constexpr int FAN_RELAY_PIN = 27;
constexpr bool FAN_RELAY_ACTIVE_HIGH = true;
constexpr int FAN_RELAY_ON_LEVEL  = FAN_RELAY_ACTIVE_HIGH ? HIGH : LOW;
constexpr int FAN_RELAY_OFF_LEVEL = FAN_RELAY_ACTIVE_HIGH ? LOW  : HIGH;

constexpr uint32_t FAN_RUN_MS = 5UL * 60UL * 1000UL;
constexpr uint32_t FAN_INTERVAL_MS = 15UL * 60UL * 1000UL;
constexpr uint32_t FAN_TASK_POLL_MS = 50;
constexpr uint32_t FAN_STATUS_LOG_MS = 60000;

constexpr uint32_t CAMERA_STANDBY_RETRY_MS = 5000;

constexpr uint32_t PIN_REFRESH_MS = 500;
constexpr uint8_t  RELAY_DEBUG    = 1;

static_assert(FAN_RELAY_PIN != RELAY_PIN, "Fan and door require separate GPIOs");
static_assert(DOOR_BUTTON_PIN != RELAY_PIN && DOOR_BUTTON_PIN != FAN_RELAY_PIN, "Button and relays require separate GPIOs");
static_assert(FAN_RUN_MS < FAN_INTERVAL_MS, "Fan run must be shorter than interval");

// ============================================================
// TIMING
// ============================================================
// Preserve the original response window plus alignment time for up to 8 attempts.
constexpr uint32_t FACE_ALIGNMENT_MS = 2000;
constexpr uint32_t FACE_FRAME_FRESH_MS = 1000;
constexpr uint32_t CAPTURE_RESULT_SHOW_MS = 1200;
constexpr uint32_t LIVE_VIEW_TIME_MS = 67000; // preserve original total verification window
constexpr uint32_t FACE_REQUEST_INTERVAL_MS = 700;
constexpr uint32_t ENROLL_MAX_TIME_MS = 90000;
constexpr uint32_t ENROLL_NO_PROGRESS_MS = 45000;
constexpr uint32_t FACE_UPLOAD_TIMEOUT_MS = 30000;
constexpr uint32_t COMMAND_POLL_INTERVAL_MS = 3000;
constexpr uint32_t HEARTBEAT_INTERVAL_MS = 30000;
constexpr uint32_t HEARTBEAT_RETRY_MIN_MS = 5000;
constexpr uint32_t HEARTBEAT_RETRY_MAX_MS = 30000;
constexpr int BACKEND_CONNECT_MS = 4000;
constexpr int BACKEND_READ_MS = 5000;
constexpr uint32_t BACKEND_FOREGROUND_LOCK_MS = 2000;
constexpr uint32_t FACE_BACKEND_LOCK_MS = 3500;
constexpr uint32_t LOOKUP_WINDOW_MS = 12000;
constexpr uint8_t LOOKUP_MAX_REQUESTS = 2;
constexpr uint32_t LOOKUP_RETRY_PAUSE_MS = 400;
constexpr uint32_t FP_SEARCH_WINDOW_MS = 3500;
constexpr uint8_t FP_SEARCH_MAX_ATTEMPTS = 3;
constexpr uint32_t FP_RETRY_INTERVAL_MS = 2000;
constexpr uint32_t FP_RECOVERY_BACKOFF_MS = 15000;
constexpr uint32_t FP_ENROLL_WAIT_MS = 30000;
constexpr uint32_t FP_LIFT_WAIT_MS = 10000;
constexpr uint8_t FP_ENROLL_PLACEMENTS = 6;
const unsigned long STATUS_INTERVAL_MS = 5000;
constexpr uint32_t IDLE_ANIMATION_INTERVAL_MS = 700;
constexpr uint32_t FP_LED_RETRY_INTERVAL_MS = 3000;

// Start small to leave heap for HTTPS; grow only when a larger JPEG arrives.
constexpr size_t JPEG_BUFFER_PRIMARY_BYTES = 8192;
constexpr size_t JPEG_BUFFER_FALLBACK_1_BYTES = 6144;
constexpr size_t JPEG_BUFFER_FALLBACK_2_BYTES = 4096;
constexpr size_t JPEG_FRAME_MAX_BYTES = 24000;

// Text zones (nothing is filled or outlined; the zones only say where small text lives).
constexpr int16_t UI_HEADER_ZONE_H = 22; // original header text area
constexpr int16_t UI_STATUS_ZONE_H = 22; // original two-line status area
constexpr int16_t UI_FOOTER_ZONE_H = 12; // original Wi-Fi text area

#define COLOR_BG 0x0843 // Ink navy; shared by all screen chrome.
#define COLOR_CYAN 0x07FF
#define COLOR_GREEN ILI9341_GREEN
#define COLOR_RED ILI9341_RED
#define COLOR_YELLOW ILI9341_YELLOW
#define COLOR_WHITE ILI9341_WHITE
#define COLOR_GRAY 0x8410
constexpr uint16_t UI_PANEL = 0x0863;
constexpr uint16_t UI_LINE = 0x2988;
constexpr uint16_t UI_MINT = 0x5DFF; // Ice blue used by the hollow capture numerals.
constexpr uint16_t UI_AMBER = 0xED8A;
constexpr uint16_t UI_CORAL = 0xF30B;
constexpr uint16_t UI_TEXT = 0xEF7D;
constexpr uint16_t UI_MUTED = 0x8C71;
constexpr uint16_t UI_SUCCESS = 0x5E91;
// Change only one power-related variable during initial commissioning.
constexpr uint32_t FIXED_CPU_MHZ = 160;
// Opt-in A/B test after confirming adequate power. Default preserves Wi-Fi power-save policy.
constexpr bool DISABLE_WIFI_MODEM_SLEEP_FOR_TEST = false;
constexpr uint32_t UI_IDLE_DIM_AFTER_MS = 10000;
constexpr uint8_t UI_ACTIVE_BRIGHTNESS = 255;
constexpr uint8_t UI_IDLE_BRIGHTNESS = 64;
constexpr uint32_t UI_IDLE_LOOP_YIELD_MS = 5;
// Only existing ESP32 Arduino 3.x APIs are used. No custom sdkconfig/build needed.
// Standby uses fixed CPU frequency + PWM dimming, not deep/light sleep.
bool uiPowerReady = false, uiIdlePowerApplied = false;
bool uiBacklightPwm = false;
uint32_t uiActiveCpuMhz = 240, uiStandbySince = 0;
uint32_t uiBrightnessUpdatedAt = 0;
uint8_t uiBrightness = UI_ACTIVE_BRIGHTNESS;
UiScreen uiScreen = UI_SCREEN_NONE;
UiStage uiStage = UI_STAGE_NONE;
bool uiPrintComplete = false, uiFaceComplete = false, uiAccessComplete = false;
bool uiPrintSkipped = false, uiFaceSkipped = false, uiEnrollment = false, uiWorkflowError = false;
uint64_t uiClockMinute = UINT64_MAX;
uint32_t uiLastScreenSwitchAt = 0;

Adafruit_ILI9341 tft(TFT_CS, TFT_DC, TFT_RST);
HardwareSerial fpSerial(2);
Adafruit_Fingerprint finger(static_cast<Stream *>(&fpSerial));

enum SystemState { STATE_IDLE, STATE_ACTIVE };
std::atomic<SystemState> systemState{STATE_ACTIVE};

uint8_t *jpegBuffer = nullptr;
size_t jpegBufferCapacity = 0;
String cameraBaseUrl = "";
bool fingerprintReady = false;
bool cameraStreaming = false;
std::atomic<bool> cameraStandbyPending{false};
bool tftReady = false;
bool wifiFooterVisible = false;
uint16_t wifiHeaderBackground = COLOR_BG;
GFXcanvas1 countdownMask(64, 80); // 640-byte 1-bit glyph; no full-frame overlay.
uint8_t countdownOverlayValue = 0;
int wifiLastDrawnState = -1;
uint32_t wifiLastIndicatorAt = 0;
bool wifiLastFooter = false;
// Live-video bookkeeping so small text can be redrawn on top of the camera image.
int16_t uiVideoX0 = 0, uiVideoY0 = 0, uiVideoX1 = 0, uiVideoY1 = 0;
uint32_t uiVideoFrameAt = 0;
String uiHeaderLabel = "LABSYNC";
String uiStatusLine1, uiStatusLine2;
uint16_t uiStatusColor = UI_MUTED;
unsigned long lastStatusTime = 0;
bool wasConnected = false;
bool wifiMonitorStarted = false; // Setup calls WiFi.begin before the shared delay helper monitors it.
std::atomic<uint32_t> wifiLastDisconnectAt{0};
std::atomic<uint32_t> wifiOutageStartedAt{0};
std::atomic<uint32_t> wifiOutageCount{0};
std::atomic<bool> wifiOutageActive{false};
uint32_t jpegFetchedAt = 0;
bool fingerprintPausedForFace = false;
bool fingerprintRecoveryBackoff = false;
bool fingerMustLift = false;
uint8_t fingerprintLedMode = 0; // 0 unknown, 1 Aura, 2 basic LED
bool fingerprintLedOnConfirmed = false;
uint32_t lastFingerprintLedAt = 0;
int cameraLastHttpCode = 0;
String cameraLastResponse = "";
bool mdnsStarted = false;

unsigned long lastHeartbeat = 0;
uint32_t heartbeatNextAt = 0;
bool heartbeatScheduled = false;
uint8_t heartbeatFailureCount = 0;
unsigned long lastCommandPoll = 0;
uint32_t commandPollDelayMs = COMMAND_POLL_INTERVAL_MS;
bool commandPollScheduled = false;
uint8_t commandPollFailures = 0;
unsigned long lastFingerprintRetry = 0;
uint8_t fingerprintCommErrors = 0;

unsigned long lastIdleAnimation = 0;
int16_t idleX = 15, idleY = 120;
int8_t idleDX = 5, idleDY = 4;
int16_t previousIdleX = -1, previousIdleY = -1;

// ============================================================
// COOLING FAN CONTROL -- time-based only; no other subsystem owns its relay
// ============================================================
TaskHandle_t coolingFanTaskHandle = nullptr;
std::atomic<bool> bootComplete{false};

void coolingFanWorker(void *parameter) {
  (void)parameter;
  bool coolingFanOn = false;
  bool timerStarted = false;
  uint32_t cycleStartedAt = 0;
  uint32_t lastStatusAt = 0;
  for (;;) {
    vTaskDelay(pdMS_TO_TICKS(FAN_TASK_POLL_MS));
    if (!bootComplete.load()) continue;
    const uint32_t now = millis();
    if (!timerStarted) {
      timerStarted = true;
      cycleStartedAt = now; // first ON as soon as boot completes
    }
    const uint32_t elapsed = now - cycleStartedAt;
    if (elapsed >= FAN_INTERVAL_MS)
      cycleStartedAt += (elapsed / FAN_INTERVAL_MS) * FAN_INTERVAL_MS;
    const uint32_t phase = now - cycleStartedAt;
    const bool shouldRun = phase < FAN_RUN_MS;
    const bool changed = shouldRun != coolingFanOn;
    if (changed) {
      digitalWrite(FAN_RELAY_PIN, shouldRun ? FAN_RELAY_ON_LEVEL : FAN_RELAY_OFF_LEVEL);
      coolingFanOn = shouldRun;
    }
    if (changed || now - lastStatusAt >= FAN_STATUS_LOG_MS) {
      lastStatusAt = now;
      const uint32_t remaining = (shouldRun ? FAN_RUN_MS : FAN_INTERVAL_MS) - phase;
      Serial.printf("[FAN] %s remaining=%lu s uptime=%lu ms\n",
                    shouldRun ? "ON" : "OFF",
                    (unsigned long)((remaining + 999UL) / 1000UL), (unsigned long)now);
    }
  }
}

bool initCoolingFan() {
  if (coolingFanTaskHandle) return true;
  const BaseType_t created = xTaskCreate(
      coolingFanWorker, "coolingFan", 3072, nullptr, 1, &coolingFanTaskHandle);
  if (created != pdPASS) {
    coolingFanTaskHandle = nullptr;
    digitalWrite(FAN_RELAY_PIN, FAN_RELAY_OFF_LEVEL);
    Serial.println("ERROR: Cooling fan task creation failed; fan remains OFF.");
    return false;
  }
  Serial.printf("[FAN] GPIO %d, %s; independent 5 min ON / 10 min OFF\n",
                FAN_RELAY_PIN, FAN_RELAY_ACTIVE_HIGH ? "active-HIGH" : "active-LOW");
  return true;
}


// ============================================================
// DOOR BUTTON / ACCESS OR CONTROLLER
// ============================================================
TaskHandle_t doorControlTaskHandle = nullptr;
portMUX_TYPE doorStateMux = portMUX_INITIALIZER_UNLOCKED;
bool doorRelayUnlocked = false;
bool doorClosedReportPending = false;

void publishDoorRelayState(bool unlocked) {
  portENTER_CRITICAL(&doorStateMux);
  doorRelayUnlocked = unlocked;
  doorClosedReportPending = !unlocked;
  portEXIT_CRITICAL(&doorStateMux);
}

bool takeDoorClosedReport() {
  portENTER_CRITICAL(&doorStateMux);
  const bool pending = doorClosedReportPending && !doorRelayUnlocked;
  if (pending) doorClosedReportPending = false;
  portEXIT_CRITICAL(&doorStateMux);
  return pending;
}

void doorControlWorker(void *parameter) {
  (void)parameter;
  bool buttonArmed = false; // Require release after boot; reject a held startup input.
  bool lastRawPressed = false;
  bool buttonPressed = false;
  uint32_t rawChangedAt = millis();
  bool buttonUnlockActive = false;
  uint32_t buttonUnlockStartedAt = 0;
  bool accessGranted = false;
  uint32_t accessGrantedAt = 0;
  bool unlocked = false;
  uint32_t lastRefreshAt = millis();

  for (;;) {
    const bool newAccessGrant =
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(DOOR_TASK_POLL_MS)) > 0;
    const uint32_t now = millis();
    const bool physicalPressed = digitalRead(DOOR_BUTTON_PIN) == DOOR_BUTTON_PRESSED_LEVEL;
    if (!bootComplete.load()) {
      buttonArmed = false;
      lastRawPressed = buttonPressed = false;
      rawChangedAt = now;
      continue; // No door output activation during setup.
    }
    if (!buttonArmed && !physicalPressed) buttonArmed = true;
    const bool rawPressed = buttonArmed && physicalPressed;

    if (rawPressed != lastRawPressed) {
      lastRawPressed = rawPressed;
      rawChangedAt = now;
    }

    if (buttonPressed != lastRawPressed &&
        static_cast<uint32_t>(now - rawChangedAt) >= DOOR_BUTTON_DEBOUNCE_MS) {
      buttonPressed = lastRawPressed;
      if (buttonPressed) {
        buttonUnlockActive = true;
        buttonUnlockStartedAt = now;
        if (RELAY_DEBUG) Serial.println("[BTN] Pressed -> 5 s unlock");
      } else if (RELAY_DEBUG) {
        Serial.println("[BTN] Released");
      }
    }

    if (newAccessGrant) {
      accessGranted = true;
      accessGrantedAt = now;
      if (RELAY_DEBUG) Serial.println("[DOOR] Access grant");
    }

    if (buttonUnlockActive &&
        static_cast<uint32_t>(now - buttonUnlockStartedAt) >= DOOR_BUTTON_UNLOCK_MS) {
      buttonUnlockActive = false;
    }
    if (accessGranted &&
        static_cast<uint32_t>(now - accessGrantedAt) >= RELAY_OPEN_MS) {
      accessGranted = false;
    }

    const bool buttonUnlockRequest = buttonPressed || buttonUnlockActive;
    const bool shouldUnlock = buttonUnlockRequest || accessGranted;

    if (shouldUnlock != unlocked) {
      digitalWrite(RELAY_PIN, shouldUnlock ? DOOR_RELAY_ON_LEVEL : DOOR_RELAY_OFF_LEVEL);
      unlocked = shouldUnlock;
      publishDoorRelayState(unlocked);
      if (RELAY_DEBUG) {
        Serial.printf("[DOOR] %s (btn=%d grant=%d)\n",
                      unlocked ? "UNLOCK" : "LOCK",
                      buttonUnlockRequest, accessGranted);
      }
    }

    if (static_cast<uint32_t>(now - lastRefreshAt) >= PIN_REFRESH_MS) {
      digitalWrite(RELAY_PIN, unlocked ? DOOR_RELAY_ON_LEVEL : DOOR_RELAY_OFF_LEVEL);
      lastRefreshAt = now;
    }
  }
}

bool initDoorControl() {
  if (doorControlTaskHandle != nullptr) return true;
  if (digitalRead(RELAY_PIN) != DOOR_RELAY_OFF_LEVEL)
    Serial.println("[DOOR] WARNING: pin not at OFF level before task start");

  pinMode(DOOR_BUTTON_PIN, DOOR_BUTTON_PIN_MODE);

  portENTER_CRITICAL(&doorStateMux);
  doorRelayUnlocked = false;
  doorClosedReportPending = false;
  portEXIT_CRITICAL(&doorStateMux);

  const BaseType_t created = xTaskCreate(
      doorControlWorker, "doorControl", 3072, nullptr, 2, &doorControlTaskHandle);
  if (created != pdPASS) {
    doorControlTaskHandle = nullptr;
    digitalWrite(RELAY_PIN, DOOR_RELAY_OFF_LEVEL);
    Serial.println("ERROR: Door control task creation failed; door output remains locked.");
    return false;
  }
  Serial.printf("[DOOR] Ready: button GPIO %d (%s), relay GPIO %d (%s)\n",
                DOOR_BUTTON_PIN,
                DOOR_BUTTON_ACTIVE_HIGH ? "3.3 V" : "GND",
                RELAY_PIN,
                DOOR_RELAY_ACTIVE_HIGH ? "active-HIGH" : "active-LOW");
  return true;
}

bool requestDoorAccess() {
  if (doorControlTaskHandle == nullptr) return false;
  xTaskNotifyGive(doorControlTaskHandle);
  return true;
}

// ============================================================
// JPEG BUFFER
// ============================================================
uint8_t *allocateFrameMemory(size_t bytes) {
  uint8_t *p = static_cast<uint8_t *>(heap_caps_malloc(bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
  return p ? p : static_cast<uint8_t *>(malloc(bytes));
}

bool growFrameMemory(uint8_t *&buffer, size_t &capacity, size_t required) {
  if (required <= capacity && buffer) return true;
  if (required > JPEG_FRAME_MAX_BYTES) return false;
  const size_t target = min(JPEG_FRAME_MAX_BYTES, ((required + 2047) / 2048) * 2048);
  uint8_t *replacement = static_cast<uint8_t *>(
      heap_caps_realloc(buffer, target, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
  if (!replacement) replacement = static_cast<uint8_t *>(realloc(buffer, target));
  if (!replacement) return false;
  buffer = replacement;
  capacity = target;
  return true;
}

bool allocateJpegBuffer() {
  const size_t candidates[] = {JPEG_BUFFER_PRIMARY_BYTES, JPEG_BUFFER_FALLBACK_1_BYTES,
                               JPEG_BUFFER_FALLBACK_2_BYTES};
  Serial.println();
  Serial.println("Allocating JPEG buffer...");
  Serial.printf("Free heap before JPEG buffer: %u bytes\n", (unsigned int)ESP.getFreeHeap());
  Serial.printf("Largest allocatable heap block: %u bytes\n", (unsigned int)ESP.getMaxAllocHeap());

  for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
    const size_t requested = candidates[i];
    Serial.printf("Trying JPEG buffer: %u bytes\n", (unsigned int)requested);
    jpegBuffer = allocateFrameMemory(requested);
    if (jpegBuffer != nullptr) {
      jpegBufferCapacity = requested;
      Serial.printf("JPEG buffer allocated: %u bytes\n", (unsigned int)jpegBufferCapacity);
      Serial.printf("Free heap after JPEG buffer: %u bytes\n", (unsigned int)ESP.getFreeHeap());
      return true;
    }
  }
  jpegBufferCapacity = 0;
  Serial.println("ERROR: Unable to allocate JPEG buffer.");
  return false;
}

// ============================================================
// TFT HELPERS
// ============================================================

uint16_t uiAccent(uint16_t color) {
  if (color == UI_LINE || color == UI_MUTED) return color;
  if (color == COLOR_RED) return UI_CORAL;
  if (color == COLOR_YELLOW) return UI_AMBER;
  if (color == COLOR_GRAY) return UI_MUTED;
  if (color == COLOR_WHITE) return UI_TEXT;
  if (color == COLOR_GREEN) return UI_SUCCESS;
  return UI_MINT;
}

String uiHumanText(const String &text) {
  if (text == "ACTIVE") return "Verify fingerprint";
  if (text == "FINGER MATCHED") return "Fingerprint verified";
  if (text == "IDENTIFIED") return "User identified";
  if (text == "WELCOME") return "Access granted";
  if (text == "VERIFIED") return "Identity verified";
  if (text == "ACCESS GRANTED") return "Access granted";
  if (text == "ACCESS DENIED") return "Access denied";
  if (text == "NO MATCH") return "Fingerprint not matched";
  if (text == "ADMIN UNLOCK") return "Door opening";
  if (text == "ADMIN ENROLLED" || text == "USER ENROLLED") return "Registration complete";
  if (text == "CAMERA ERROR") return "Camera unavailable";
  if (text == "WI-FI DISCONNECTED") return "Wi-Fi disconnected";
  if (text == "SCAN ERROR") return "Fingerprint scan failed";
  if (text == "LOW CONFIDENCE") return "Scan fingerprint again";
  if (text == "FACE INCOMPLETE") return "Face registration pending";
  if (text == "ENROLL FACE" || text == "ENROLL STEP 2/2") return "Face registration";
  if (text == "ENROLL STEP 1/2" || text == "NEW ENROLLMENT") return "Fingerprint registration";
  if (text == "LINK PENDING") return "Registration link pending";
  if (text == "USER NOT FOUND") return "User profile not found";
  if (text == "DOOR ERROR") return "Door controller unavailable";
  if (text == "ENROLL FAILED") return "Registration failed";
  if (text == "Checking account...") return "Checking user profile";
  if (text == "Reading fingerprint...") return "Reading fingerprint";
  if (text == "Hold finger steady") return "Keep finger on the sensor";
  if (text == "Place finger on sensor") return "Place finger on the sensor";
  if (text == "Connecting live preview...") return "Starting camera preview";
  if (text == "Align your face") return "Position face";
  if (text == "Align your face with the guide") return "Position face inside the guide";
  if (text == "Look at the camera; hold still") return "Face camera. Remain still.";
  if (text == "Sending image; live preview active" || text == "Sending image; preview active")
    return "Uploading image to the server";
  if (text == "Waiting for live video...") return "Waiting for camera stream";
  if (text == "Countdown starts when video returns") return "Waiting for a current camera frame";
  if (text == "Face check needs a connection") return "Wi-Fi is required for verification";
  if (text == "Touch sensor to choose") return "Select using fingerprint sensor";
  if (text == "Lift finger...") return "Remove finger from the sensor";
  if (text == "Returning to standby") return "Returning to standby";
  return text;
}

void uiTextFit(const String &text, int16_t x, int16_t baseline,
               const GFXfont *font, uint16_t color, int16_t width) {
  tft.setFont(font);
  tft.setTextSize(1);
  tft.setTextWrap(false);
  tft.setTextColor(color);
  String fitted = text;
  int16_t bx, by;
  uint16_t bw, bh;
  tft.getTextBounds(fitted, 0, 0, &bx, &by, &bw, &bh);
  if (bw > width) {
    while (fitted.length() > 0) {
      fitted.remove(fitted.length() - 1);
      tft.getTextBounds(fitted + "...", 0, 0, &bx, &by, &bw, &bh);
      if (bw <= width) break;
    }
    fitted += "...";
  }
  tft.setCursor(x, baseline);
  tft.print(fitted);
  tft.setFont(nullptr);
  tft.setTextSize(1);
}

void uiInitBacklight() {
  if (TFT_LED < 0) return;
  uiBacklightPwm = ledcAttach(TFT_LED, 5000, 8);
  uiBrightness = UI_ACTIVE_BRIGHTNESS;
  if (uiBacklightPwm) ledcWrite(TFT_LED, uiBrightness);
  else {
    digitalWrite(TFT_LED, HIGH);
    Serial.println("[POWER] PWM attach failed; backlight remains ON");
  }
}

void uiInitStandbyPower() {
  uiActiveCpuMhz = getCpuFrequencyMhz();
  uiPowerReady = true;
  Serial.printf("[POWER] Fixed CPU=%u MHz; standby dims TFT only\n", uiActiveCpuMhz);
}

void uiSetActivePower() {
  if (!uiPowerReady) return;
  if (uiBacklightPwm) ledcWrite(TFT_LED, UI_ACTIVE_BRIGHTNESS);
  uiBrightness = UI_ACTIVE_BRIGHTNESS;
  uiIdlePowerApplied = false;
}

// ---------------------------------------------------------------------------
// Screen change: smooth backlight fade. The old screen fades out, the new screen is
// drawn while the panel is dark, then it fades back in. Nothing is painted for the
// transition itself. If the backlight PWM is unavailable the screen simply switches.
// ---------------------------------------------------------------------------
constexpr uint16_t UI_FADE_OUT_MS = 180;
constexpr uint16_t UI_FADE_IN_MS = 180;
constexpr uint16_t UI_FADE_STEP_MS = 10;
bool uiFadeInPending = false;

// Eased, perceptually even ramp (PWM duty is linear but the eye is not, so the ramp is
// done in the square-root domain and eased with smoothstep). delay() yields to other tasks.
void uiBacklightRamp(uint8_t from, uint8_t to, uint16_t durationMs) {
  if (!uiBacklightPwm || from == to) return;
  uint16_t steps = durationMs / UI_FADE_STEP_MS;
  if (!steps) steps = 1;
  const float s0 = sqrtf(static_cast<float>(from) / 255.0f);
  const float s1 = sqrtf(static_cast<float>(to) / 255.0f);
  for (uint16_t i = 1; i <= steps; ++i) {
    const float t = static_cast<float>(i) / static_cast<float>(steps);
    const float e = t * t * (3.0f - 2.0f * t);
    const float s = s0 + (s1 - s0) * e;
    uiBrightness = static_cast<uint8_t>(lroundf(s * s * 255.0f));
    ledcWrite(TFT_LED, uiBrightness);
    delay(UI_FADE_STEP_MS);
  }
  uiBrightness = to;
  ledcWrite(TFT_LED, to);
}

// Called once the new screen has been drawn (end of each screen builder, uiDelay, main loop).
void uiFadeInIfPending() {
  if (!uiFadeInPending) return;
  uiFadeInPending = false;
  uiBacklightRamp(uiBrightness, UI_ACTIVE_BRIGHTNESS, UI_FADE_IN_MS);
  uiLastScreenSwitchAt = millis();
}

void serviceStandbyPower() {
  uiFadeInIfPending();
  if (!uiPowerReady) return;
  const uint32_t now = millis();
  const bool idleAllowed = systemState == STATE_IDLE && !cameraStreaming &&
      !previewActive.load() && !faceRequestBusy.load() && bootComplete.load();
  if (idleAllowed != uiIdlePowerApplied) {
    if (idleAllowed) {
      uiStandbySince = now;
      uiIdlePowerApplied = true;
      Serial.printf("[POWER] Standby: CPU=%u MHz; fingerprint/fan/button remain active\n", getCpuFrequencyMhz());
    } else uiSetActivePower();
  }
  const uint8_t target = uiIdlePowerApplied && now - uiStandbySince >= UI_IDLE_DIM_AFTER_MS ?
      UI_IDLE_BRIGHTNESS : UI_ACTIVE_BRIGHTNESS;
  if (uiBacklightPwm && uiBrightness != target && now - uiBrightnessUpdatedAt >= 50) {
    uiBrightnessUpdatedAt = now;
    if (uiBrightness > target) uiBrightness = max(static_cast<int>(target), static_cast<int>(uiBrightness) - 16);
    else uiBrightness = min(static_cast<int>(target), static_cast<int>(uiBrightness) + 16);
    ledcWrite(TFT_LED, uiBrightness);
  }
}

// ---------------------------------------------------------------------------
// Plain overlay text. Serif is used for the main message, sans for supporting
// text. Both GFX fonts paint only glyph pixels onto the existing screen/video.
// ---------------------------------------------------------------------------
// Original compact 6x8 sans labels, transparent over the screen or camera.
void uiSmallText(const String &text, int16_t x, int16_t y, uint16_t color, int16_t width) {
  const int16_t maxChars = width / 6;
  String shown = text;
  if (maxChars > 3 && static_cast<int16_t>(shown.length()) > maxChars)
    shown = shown.substring(0, maxChars - 3) + "...";
  tft.setFont(nullptr);
  tft.setTextSize(1);
  tft.setTextWrap(false);
  tft.setTextColor(color);
  tft.setCursor(x, y);
  tft.print(shown);
}

void uiSmallTextCentered(const String &text, int16_t y, uint16_t color) {
  const int16_t maxChars = (tft.width() - 12) / 6;
  String shown = text;
  if (maxChars > 3 && static_cast<int16_t>(shown.length()) > maxChars)
    shown = shown.substring(0, maxChars - 3) + "...";
  uiSmallText(shown, (tft.width() - static_cast<int16_t>(shown.length()) * 6) / 2, y, color, tft.width());
}

// Centred text in a GFX font; baseline is the text baseline.
void uiTextCentered(const String &text, int16_t baseline, const GFXfont *font,
                    uint16_t color, int16_t width) {
  tft.setFont(font);
  tft.setTextSize(1);
  int16_t bx, by;
  uint16_t bw, bh;
  tft.getTextBounds(text, 0, 0, &bx, &by, &bw, &bh);
  const int16_t x = (static_cast<int16_t>(bw) >= width) ? (tft.width() - width) / 2
                                                        : (tft.width() - static_cast<int16_t>(bw)) / 2 - bx;
  uiTextFit(text, x, baseline, font, color, width);
}

// Wi-Fi link state: 2 connected, 0 disconnected.
int uiWiFiState() {
  // UI only: tolerate brief link transitions; network authorization still checks actual Wi-Fi.
  static bool shownConnected = false, waiting = false;
  static uint32_t disconnectedAt = 0;
  if (WiFi.status() == WL_CONNECTED) { shownConnected = true; waiting = false; }
  else if (shownConnected) {
    if (!waiting) { waiting = true; disconnectedAt = millis(); }
    else if (millis() - disconnectedAt >= 1500) { shownConnected = false; waiting = false; }
  }
  return shownConnected ? 2 : 0;
}
uint16_t uiWiFiColor(int state) { return state == 2 ? UI_SUCCESS : UI_CORAL; }

// Open Wi-Fi arcs with a colour-coded dot. No surrounding panel or outline.
void uiPaintWiFiIcon(int state) {
  const uint16_t color = uiWiFiColor(state);
  const int16_t cx = tft.width() - 14, cy = 18;
  const int radii[] = {11, 7};
  for (int radius : radii) {
    for (int angle = 25; angle <= 155; angle += 3) {
      const float radians = angle * 0.0174532925f;
      tft.drawPixel(cx + lroundf(radius * cosf(radians)),
                    cy - lroundf(radius * sinf(radians)), color);
    }
  }
  tft.fillCircle(cx, cy, 2, color);
}

// Clear old glyphs only where the camera frame does not overwrite them. On a
// centred landscape frame, the bottom status row lies outside the JPEG and
// needs clearing before new text is drawn. The clear uses the screen colour,
// not a separate header/footer panel.
bool uiPrepareTextZone(int16_t x, int16_t y, int16_t w, int16_t h) {
  if (uiScreen == UI_SCREEN_FACE && uiVideoFrameAt) {
    const int16_t ix0 = max(x, uiVideoX0), iy0 = max(y, uiVideoY0);
    const int16_t ix1 = min(static_cast<int16_t>(x + w), uiVideoX1);
    const int16_t iy1 = min(static_cast<int16_t>(y + h), uiVideoY1);
    if (ix0 < ix1 && iy0 < iy1) {
      if (y < iy0) tft.fillRect(x, y, w, iy0 - y, COLOR_BG);
      if (iy1 < y + h) tft.fillRect(x, iy1, w, y + h - iy1, COLOR_BG);
      if (x < ix0) tft.fillRect(x, iy0, ix0 - x, iy1 - iy0, COLOR_BG);
      if (ix1 < x + w) tft.fillRect(ix1, iy0, x + w - ix1, iy1 - iy0, COLOR_BG);
      // The next JPEG removes old glyphs inside the image and paints new ones.
      return false;
    }
  }
  tft.fillRect(x, y, w, h, COLOR_BG);
  return true;
}

// Branding appears on home and boot only; workflow progress retains its own row.
void uiPaintHeaderText() {
  if (uiScreen == UI_SCREEN_HOME || uiScreen == UI_SCREEN_BOOT)
    uiSmallText(uiHeaderLabel, 6, 2, UI_TEXT, tft.width() - 36);
  if (uiStage == UI_STAGE_NONE) return;
  const int16_t segment = (tft.width() - 36) / 3;
  const char *labels[3] = {uiPrintSkipped ? "PRINT --" : "PRINT",
                          uiFaceSkipped ? "FACE --" : "FACE", uiEnrollment ? "SAVE" : "ACCESS"};
  const bool completed[3] = {uiPrintComplete, uiFaceComplete, uiAccessComplete};
  for (uint8_t i = 0; i < 3; ++i) {
    const bool current = static_cast<uint8_t>(uiStage) == i + 1;
    const uint16_t color = completed[i] ? UI_SUCCESS :
        (current ? (uiWorkflowError ? UI_CORAL : UI_MINT) : UI_MUTED);
    uiSmallText(labels[i], 6 + i * segment, 12, color, segment - 2);
  }
}

int16_t uiStatusTop() {
  return tft.height() - UI_STATUS_ZONE_H - 2 - (wifiFooterVisible ? UI_FOOTER_ZONE_H : 0);
}

// Status text: line 1 in the task colour, line 2 muted. Nothing is drawn when empty.
void uiPaintStatusText() {
  if (!uiStatusLine1.length() && !uiStatusLine2.length()) return;
  const int16_t y = uiStatusTop();
  uiSmallText(uiStatusLine1, 6, y + 2, uiStatusColor, tft.width() - 12);
  uiSmallText(uiStatusLine2, 6, y + 12, UI_MUTED, tft.width() - 12);
}

void uiPaintFooterText(int state) {
  if (!wifiFooterVisible) return;
  uiSmallText(state == 2 ? "Wi-Fi connected" : "Wi-Fi offline",
              6, tft.height() - UI_FOOTER_ZONE_H + 2, uiWiFiColor(state), tft.width() - 12);
}

// Called after every camera frame: puts the small text back on top of the picture.
void uiPaintVideoOverlay() {
  const int state = uiWiFiState();
  uiPaintHeaderText();
  uiPaintWiFiIcon(state);
  uiPaintStatusText();
}

void uiRefreshHeader() {
  if (!tftReady) return;
  if (!uiPrepareTextZone(0, 0, tft.width(), UI_HEADER_ZONE_H)) return;
  uiPaintHeaderText();
  uiPaintWiFiIcon(uiWiFiState());
}

void uiRefreshStatus() {
  if (!tftReady) return;
  if (!uiPrepareTextZone(0, uiStatusTop(), tft.width(), UI_STATUS_ZONE_H + 2)) return;
  uiPaintStatusText();
}

void uiDrawWorkflowBar() { uiRefreshHeader(); }

void uiBeginWorkflow(bool enrollment) {
  uiEnrollment = enrollment;
  uiStage = UI_STAGE_PRINT;
  uiPrintComplete = uiFaceComplete = uiAccessComplete = false;
  uiPrintSkipped = uiFaceSkipped = uiWorkflowError = false;
}

void uiSwitchScreen(UiScreen next) {
  if (next == uiScreen) return;
  const UiScreen previous = uiScreen;
  uiScreen = next;
  if (!tftReady || !uiBacklightPwm || previous == UI_SCREEN_NONE ||
      (previous == UI_SCREEN_FACE && cameraStreaming)) return;
  const uint32_t now = millis();
  if (uiLastScreenSwitchAt && now - uiLastScreenSwitchAt < 500) return;
  if (uiBrightness == 0) return;
  uiBacklightRamp(uiBrightness, 0, UI_FADE_OUT_MS); // fade the old screen out
  uiFadeInPending = true;                           // new screen fades in once drawn
  uiLastScreenSwitchAt = millis();
}

bool uiLocalDateTime(char *clockText, size_t clockSize, char *dateText, size_t dateSize) {
  const unsigned long long ms = epochMs();
  if (!ms) {
    snprintf(clockText, clockSize, "--:--");
    snprintf(dateText, dateSize, "TIME SYNC PENDING");
    return false;
  }
  const time_t localTime = static_cast<time_t>(ms / 1000ULL + 19800ULL); // IST = UTC + 05:30.
  struct tm local = {};
  if (!gmtime_r(&localTime, &local)) return false;
  strftime(clockText, clockSize, "%H:%M", &local);
  strftime(dateText, dateSize, "%a, %d %b %Y", &local);
  return true;
}

void uiUpdateClock(bool force) {
  if (!tftReady || uiScreen != UI_SCREEN_HOME) return; // Home screen only.
  const uint64_t minute = epochMs() / 60000ULL;
  if (!force && minute == uiClockMinute) return;
  uiClockMinute = minute;
  char clockText[8] = {}, dateText[32] = {};
  const bool valid = uiLocalDateTime(clockText, sizeof(clockText), dateText, sizeof(dateText));
  String line = valid ? String(dateText) + "  " + clockText + " IST" : String("TIME SYNC PENDING");
  line.toUpperCase();
  tft.fillRect(0, 60, tft.width(), 12, COLOR_BG); // home-screen colour; clears old digits
  uiSmallTextCentered(line, 62, UI_TEXT);
}

void uiHeader(const String &label) {
  uiHeaderLabel = label;
  uiRefreshHeader();
}

void uiBackdrop(const String &section, uint16_t accent) {
  (void)accent; // Kept for existing callers; accents are now text colours only.
  tft.fillScreen(COLOR_BG);
  uiVideoFrameAt = 0;
  uiStatusLine1 = ""; uiStatusLine2 = "";
  uiHeader("LABSYNC");
  if (uiScreen == UI_SCREEN_HOME || uiScreen == UI_SCREEN_BOOT)
    uiSmallText(section, 6, 30, UI_MUTED, tft.width() - 12);
}

// uiFingerprint() icon removed in v3.19: the Wi-Fi symbol is the only icon.


void uiIdleScreen() {
  uiSwitchScreen(UI_SCREEN_HOME);
  wifiFooterVisible = true;
  uiStage = UI_STAGE_NONE;
  uiPrintComplete = uiFaceComplete = uiAccessComplete = false;
  uiPrintSkipped = uiFaceSkipped = uiEnrollment = uiWorkflowError = false;
  uiBackdrop(String("ROOM / ") + ROOM_ID, UI_MINT);
  uiUpdateClock(true);
  uiTextCentered(fingerprintReady ? "Scan fingerprint" : "Reader unavailable", 160,
                 &FreeSerifBold9pt7b, fingerprintReady ? UI_TEXT : UI_AMBER, tft.width() - 24);
  uiSmallTextCentered(fingerprintReady ? "Place finger on the sensor" : "Checking sensor connection",
                      170, UI_MUTED);
  uiSmallText("STANDBY", 6, 290, UI_MUTED, 100);
  updateWiFiIndicator(true);
  uiFadeInIfPending();
}

// Wi-Fi icon: green connected, red disconnected.
// This reports the WiFi link, not Internet/backend reachability.
void updateWiFiIndicator(bool force) {
  if (!tftReady) return;
  const uint32_t now = millis();
  if (!force && now - wifiLastIndicatorAt < 250) return;
  wifiLastIndicatorAt = now;
  const int state = uiWiFiState();
  if (!force && state == wifiLastDrawnState && wifiLastFooter == wifiFooterVisible) return;
  wifiLastDrawnState = state;
  wifiLastFooter = wifiFooterVisible;
  // Wi-Fi icon (top right) and, on home/boot, a plain coloured text line at the bottom.
  if (uiPrepareTextZone(tft.width() - 26, 0, 26, UI_HEADER_ZONE_H)) uiPaintWiFiIcon(state);
  if (wifiFooterVisible &&
      uiPrepareTextZone(0, tft.height() - UI_FOOTER_ZONE_H, tft.width(), UI_FOOTER_ZONE_H))
    uiPaintFooterText(state);
}

void monitorWiFi() {
  if (!wifiMonitorStarted) return;
  unsigned long now = millis();
  bool connected = (WiFi.status() == WL_CONNECTED);

  // Report a change immediately.
  if (connected != wasConnected) {
    if (connected) {
      Serial.println("\nWi-Fi connected");
      Serial.print("IP address: ");
      Serial.println(WiFi.localIP());
      Serial.print("ESP32 MAC: ");
      Serial.println(WiFi.macAddress());
      ensureDeviceTimeSync();
    } else {
      Serial.println("\nWi-Fi disconnected");
      if (mdnsStarted) { MDNS.end(); mdnsStarted = false; }
      if (cameraUdpStarted) { cameraDiscoveryUdp.stop(); cameraUdpStarted = false; }
    }
    wasConnected = connected;
    updateWiFiIndicator(true);
  }

  // Print current values every 5 seconds.
  if (now - lastStatusTime >= STATUS_INTERVAL_MS) {
    lastStatusTime = now;

    Serial.print("Uptime: ");
    Serial.print(now / 1000);
    Serial.print(" s | Wi-Fi status: ");
    Serial.print((int)WiFi.status());

    if (connected) {
      Serial.print(" | SSID: ");
      Serial.print(WiFi.SSID());
      Serial.print(" | IP: ");
      Serial.print(WiFi.localIP());
      Serial.print(" | RSSI: ");
      Serial.print(WiFi.RSSI());
      Serial.print(" dBm | Channel: ");
      Serial.print(WiFi.channel());
    } else {
      Serial.print(" | Waiting for Wi-Fi");
    }

    Serial.println();
  }

  if (connected) ensureDeviceTimeSync();
  // Automatic reconnect is owned by the Wi-Fi core; never restart an association here.
  updateWiFiIndicator();
}

void keepFingerprintLightOn(bool force) {
  if (!fingerprintReady || fingerprintPausedForFace) return;
  if (!force && (fingerprintLedOnConfirmed || systemState != STATE_IDLE)) return;
  const uint32_t now = millis();
  if (!force && now - lastFingerprintLedAt < FP_LED_RETRY_INTERVAL_MS) return;
  lastFingerprintLedAt = now;
  fingerprintLedOnConfirmed = false;
  if (fingerprintLedMode != 2) {
    if (finger.LEDcontrol(FINGERPRINT_LED_ON, 0, FINGERPRINT_LED_BLUE, 0) == FINGERPRINT_OK) {
      fingerprintLedMode = 1;
      fingerprintLedOnConfirmed = true;
      return;
    }
    if (fingerprintLedMode == 1) return; // retry the known supported protocol on failure
  }
  if (finger.LEDcontrol(true) == FINGERPRINT_OK) {
    fingerprintLedMode = 2;
    fingerprintLedOnConfirmed = true;
  } else {
    fingerprintLedMode = 0;
    Serial.println("[FP-LED] No LED acknowledgement; retrying after transport recovery");
  }
}

class FaceFingerprintPause {
public:
  FaceFingerprintPause() {
    // Keep the illumination ON, but do not scan or send UART commands during face capture.
    fingerprintPausedForFace = true;
  }
  ~FaceFingerprintPause() {
    fingerprintPausedForFace = false;
    // The LED was never switched off. Idle entry may reassert ON after the workflow.
  }
};
void uiDelay(uint32_t milliseconds) {
  const uint32_t started = millis();
  do {
    uiFadeInIfPending();
    monitorWiFi();
    keepFingerprintLightOn();
    const uint32_t elapsed = millis() - started;
    if (elapsed >= milliseconds) break;
    delay(min(static_cast<uint32_t>(10), milliseconds - elapsed));
  } while (true);
}

void tftShowStatus(const String &line1, const String &line2, uint16_t color = COLOR_WHITE) {
  uiStatusLine1 = uiHumanText(line1);
  uiStatusLine2 = uiHumanText(line2);
  uiStatusColor = uiAccent(color);
  uiRefreshStatus(); // Plain small text; no panel, divider or accent bar.
  uiFadeInIfPending();
}

void tftShowFullScreen(const String &title, const String &subtitle, uint16_t titleColor) {
  wifiFooterVisible = false;
  const bool fingerprintScreen = title == "ACTIVE" || title == "FINGER MATCHED" || title == "IDENTIFIED" || title == "ENROLL STEP 1/2";
  uiSwitchScreen(fingerprintScreen ? UI_SCREEN_PRINT : UI_SCREEN_RESULT);
  uiWorkflowError = titleColor == COLOR_RED;
  const uint16_t accent = uiAccent(titleColor);
  uiBackdrop(uiEnrollment ? "USER REGISTRATION" : "ACCESS CONTROL", accent);
  // Text only: the task colour is carried by the title; no circles, ticks or marks.
  uiTextCentered(uiHumanText(title), 150, &FreeSerifBold9pt7b, accent, tft.width() - 24);
  uiSmallTextCentered(uiHumanText(subtitle), 160, UI_MUTED);
  updateWiFiIndicator(true);
  uiFadeInIfPending();
}

void tftSplashScreen() {
  uiSwitchScreen(UI_SCREEN_BOOT);
  wifiFooterVisible = true;
  uiBackdrop("SYSTEM INITIALISATION", UI_MINT);
  uiTextCentered("LABSYNC", 150, &FreeSerifBold9pt7b, UI_TEXT, tft.width() - 24);
  uiSmallTextCentered("Access control terminal", 160, UI_MUTED);
  uiSmallTextCentered("Starting essential services", 180, UI_MUTED);
  updateWiFiIndicator(true);
  uiFadeInIfPending();
}

void resetIdleAnimation() {
  uiClockMinute = UINT64_MAX;
  lastIdleAnimation = millis();
}

void updateIdleScreen() {
  if (systemState != STATE_IDLE) return;
  monitorWiFi();
  // Static standby: no idle wallpaper, orbit or continuous full-screen redraw.
  uiUpdateClock(false);
}

void enterIdleMode() {
  systemState = STATE_IDLE;
  keepFingerprintLightOn(true);
  wifiFooterVisible = true;
  wifiHeaderBackground = COLOR_BG;
  resetIdleAnimation();
  uiIdleScreen();
  Serial.println();
  Serial.println("==============================");
  Serial.println("MAIN ESP32 IDLE");
  Serial.println(fingerprintReady ? "Fingerprint : ACTIVE" : "Fingerprint : RETRYING");
  Serial.println(WiFi.status() == WL_CONNECTED ? "WiFi        : CONNECTED" : "WiFi        : DISCONNECTED");
  Serial.println(cameraStandbyPending ? "Camera      : REMOTE STANDBY PENDING" : "Camera      : STANDBY");
  Serial.println("==============================");
  serviceStandbyPower();
}

void wakeToActive(const String &reason) {
  systemState = STATE_ACTIVE;
  uiSetActivePower();
  tftShowFullScreen("ACTIVE", reason, COLOR_CYAN);
}

bool startMainMDNS() {
  if (WiFi.status() != WL_CONNECTED) return false;
  if (mdnsStarted) return true;
  if (!MDNS.begin("labsync-client")) { mdnsStarted = false; return false; }
  mdnsStarted = true;
  Serial.println("Main mDNS started");
  return true;
}

// ============================================================
// FINGERPRINT
// ============================================================
bool verifyFingerprintSensor() {
  if (!finger.verifyPassword()) return false;
  finger.getParameters();
  Serial.println("Fingerprint detected");
  Serial.printf("Capacity: %d\n", finger.capacity);
  Serial.printf("Security: %d\n", finger.security_level);
  fingerprintReady = true;
  fingerprintCommErrors = 0;
  fingerprintLedMode = 0;
  fingerprintLedOnConfirmed = false;
  keepFingerprintLightOn(true);
  return true;
}

void initFingerprint() {
  Serial.println("Starting fingerprint UART...");
  fpSerial.begin(FP_BAUD, SERIAL_8N1, FINGERPRINT_RX, FINGERPRINT_TX);
  for (int attempt = 1; attempt <= 2; attempt++) {
    Serial.printf("Fingerprint init %d/2\n", attempt);
    if (verifyFingerprintSensor()) {
      fingerprintReady = true;
      tftShowStatus("Fingerprint READY", String(finger.capacity) + " slots", COLOR_GREEN);
      return;
    }
    if (attempt < 2) delay(100);
  }
  fingerprintReady = false;
  tftShowStatus("Fingerprint unavailable", "Background retry active", COLOR_YELLOW);
  Serial.println("Fingerprint not ready at boot; background retry enabled");
}

void retryFingerprintIfNeeded() {
  if (fingerprintReady) return;
  unsigned long now = millis();
  if (now - lastFingerprintRetry < (fingerprintRecoveryBackoff ? FP_RECOVERY_BACKOFF_MS : FP_RETRY_INTERVAL_MS)) return;
  lastFingerprintRetry = now;
  fpSerial.end();
  fpSerial.begin(FP_BAUD, SERIAL_8N1, FINGERPRINT_RX, FINGERPRINT_TX);
  if (verifyFingerprintSensor()) {
    fingerprintReady = true;
    fingerprintRecoveryBackoff = false;
    Serial.println("Fingerprint recovered");
    if (systemState == STATE_IDLE) uiIdleScreen();
  } else fingerprintRecoveryBackoff = true;
}

// ============================================================
// CAMERA DISCOVERY
// ============================================================
bool ipIsZero(const IPAddress &ip) {
  return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0;
}

String httpGet(const String &path);

void cacheCameraIp(const String &ip) {
  if (ip.length() == 0) return;
  Preferences prefs;
  prefs.begin("labsync", false);
  String existing = prefs.getString("cam_ip", "");
  if (existing != ip) prefs.putString("cam_ip", ip);
  prefs.end();
}

void setCameraIp(const String &ip, const char *source, bool cacheIp = true) {
  if (ip.length() == 0) return;
  String newBaseUrl = "http://" + ip;
  bool changed = (cameraBaseUrl != newBaseUrl);
  cameraBaseUrl = newBaseUrl;
  if (changed) {
    Serial.print("ESP32-CAM resolved via ");
    Serial.print(source);
    Serial.print(": ");
    Serial.println(cameraBaseUrl);
  }
  if (cacheIp) cacheCameraIp(ip);
}

bool startCameraDiscoveryUDP() {
  if (WiFi.status() != WL_CONNECTED) return false;
  if (cameraUdpStarted) { cameraDiscoveryUdp.stop(); cameraUdpStarted = false; }
  if (!cameraDiscoveryUdp.begin(CAMERA_DISCOVERY_PORT)) {
    Serial.println("Camera UDP discovery failed to start");
    return false;
  }
  cameraUdpStarted = true;
  Serial.print("Camera UDP discovery listening on port ");
  Serial.println(CAMERA_DISCOVERY_PORT);
  return true;
}

bool processCameraUdpAnnouncement(uint32_t waitMs = 0) {
  if (WiFi.status() != WL_CONNECTED) return false;
  if (!cameraUdpStarted && !startCameraDiscoveryUDP()) return false;
  unsigned long start = millis();
  do {
    int packetSize = cameraDiscoveryUdp.parsePacket();
    if (packetSize > 0) {
      char packet[160];
      int len = cameraDiscoveryUdp.read(packet, sizeof(packet) - 1);
      if (len > 0) {
        packet[len] = '\0';
        String msg(packet);
        msg.trim();
        const String prefix = "espcam_ip=";
        if (msg.startsWith(prefix)) {
          String ip = msg.substring(prefix.length());
          ip.trim();
          IPAddress parsed;
          if (parsed.fromString(ip)) { setCameraIp(ip, "UDP", true); return true; }
        }
      }
    }
    if (waitMs == 0) break;
    delay(10);
  } while (millis() - start < waitMs);
  return false;
}

bool resolveCamera(const String &excludedBaseUrl = "") {
  if (WiFi.status() != WL_CONNECTED) { cameraBaseUrl = ""; return false; }
  Serial.println("Trying ESP32-CAM UDP discovery...");
  if (processCameraUdpAnnouncement(CAMERA_UDP_WAIT_MS) && cameraBaseUrl != excludedBaseUrl) return true;
  if (!mdnsStarted) startMainMDNS();
  if (mdnsStarted) {
    Serial.println("Trying mDNS discovery: esp32cam.local...");
    IPAddress camIp = MDNS.queryHost(CAMERA_MDNS_NAME, 900);
    if (!ipIsZero(camIp) && "http://" + camIp.toString() != excludedBaseUrl) {
      setCameraIp(camIp.toString(), "mDNS", true);
      return true;
    }
  }
  Preferences prefs;
  prefs.begin("labsync", true);
  String cachedIp = prefs.getString("cam_ip", "");
  prefs.end();
  if (cachedIp.length() > 0) {
    IPAddress parsed;
    if (parsed.fromString(cachedIp) && "http://" + cachedIp != excludedBaseUrl) {
      setCameraIp(cachedIp, "NVS cache", false);
      return true;
    }
  }
  Serial.println("Querying backend registry for camera IP...");
  String response = httpGet("/api/esp32/camera-ip/" + String(ROOM_ID));
  if (response.length() > 0) {
    StaticJsonDocument<256> doc;
    DeserializationError err = deserializeJson(doc, response);
    if (!err && (doc["success"] | false)) {
      const char *dynIp = doc["ip"] | "";
      IPAddress parsed;
      if (strlen(dynIp) > 0 && parsed.fromString(dynIp) &&
          "http://" + String(dynIp) != excludedBaseUrl) {
        setCameraIp(String(dynIp), "backend registry", true);
        return true;
      }
    }
  }
  if (strlen(CAMERA_IP_FALLBACK) > 0) {
    String fallback = CAMERA_IP_FALLBACK;
    IPAddress parsed;
    if (parsed.fromString(fallback) && "http://" + fallback != excludedBaseUrl) {
      setCameraIp(fallback, "manual fallback", false);
      return true;
    }
  }
  cameraBaseUrl = "";
  Serial.println("All camera discovery methods failed");
  return false;
}

// ============================================================
// CAMERA COMMAND + MJPEG
// ============================================================
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>
#include <vector>
#include <ctype.h>

void recordOversizedPreviewFrame(size_t bytes);

struct LocalFaceFrame {
  int count = -1, x = 0, y = 0, w = 0, h = 0;
  unsigned score = 0; uint32_t ageMs = 0; bool metadataSeen = false;
};
class MjpegParser {
public:
  typedef void (*FrameCallback)(const uint8_t *, size_t, const LocalFaceFrame &, void *);
  typedef uint8_t *(*GrowCallback)(size_t, size_t &, void *);
  MjpegParser(uint8_t *buffer, size_t capacity, FrameCallback callback, void *context,
              GrowCallback grow = nullptr)
      : buffer_(buffer), capacity_(capacity), callback_(callback), context_(context), grow_(grow) {}
  bool setBoundary(const char *boundary) {
    const size_t n = boundary ? strlen(boundary) : 0;
    if (n == 0 || n > 70) return false;
    memcpy(boundary_, "--", 2);
    memcpy(boundary_ + 2, boundary, n + 1);
    reset();
    return true;
  }
  void reset() {
    state_ = BOUNDARY; lineLength_ = 0; overflow_ = false;
    expected_ = received_ = 0; contentLengthSeen_ = false; headerCount_ = 0; face_ = LocalFaceFrame{};
  }
  void feed(const uint8_t *data, size_t size) {
    for (size_t i = 0; i < size; ++i) {
      const uint8_t c = data[i];
      if (state_ == PAYLOAD) {
        if (expected_ <= capacity_) buffer_[received_] = c;
        if (++received_ == expected_) {
          if (expected_ > capacity_) recordOversizedPreviewFrame(expected_);
          if (expected_ <= capacity_ && expected_ >= 4 && buffer_[0] == 0xFF &&
              buffer_[1] == 0xD8 && buffer_[expected_ - 2] == 0xFF &&
              buffer_[expected_ - 1] == 0xD9 && callback_)
            callback_(buffer_, expected_, face_, context_);
          reset();
        }
        continue;
      }
      if (c == '\n') {
        if (lineLength_ && line_[lineLength_ - 1] == '\r') --lineLength_;
        line_[lineLength_] = '\0';
        processLine();
        lineLength_ = 0;
        overflow_ = false;
      } else if (lineLength_ + 1 < sizeof(line_)) {
        line_[lineLength_++] = static_cast<char>(c);
      } else {
        overflow_ = true;
      }
    }
  }
private:
  enum State { BOUNDARY, HEADERS, PAYLOAD };
  uint8_t *buffer_; size_t capacity_;
  FrameCallback callback_; void *context_;
  GrowCallback grow_;
  char boundary_[73] = {}; char line_[192] = {};
  size_t lineLength_ = 0, expected_ = 0, received_ = 0;
  bool overflow_ = false, contentLengthSeen_ = false;
  unsigned headerCount_ = 0;
  LocalFaceFrame face_;
  State state_ = BOUNDARY;
  void processLine() {
    if (overflow_) { state_ = BOUNDARY; return; }
    if (strcmp(line_, boundary_) == 0) {
      state_ = HEADERS; expected_ = received_ = 0;
      contentLengthSeen_ = false; headerCount_ = 0; face_ = LocalFaceFrame{};
      return;
    }
    if (state_ != HEADERS) return;
    if (lineLength_ == 0) {
      if (contentLengthSeen_ && expected_ >= 4 && expected_ > capacity_ && grow_) {
        size_t grownCapacity = capacity_;
        uint8_t *grown = grow_(expected_, grownCapacity, context_);
        if (grown && grownCapacity >= expected_) { buffer_ = grown; capacity_ = grownCapacity; }
      }
      state_ = contentLengthSeen_ && expected_ >= 4 ? PAYLOAD : BOUNDARY;
      return;
    }
    if (++headerCount_ > 16) { state_ = BOUNDARY; return; }
    if (strncasecmp(line_, "X-Lab-Face:", 11) == 0) {
      LocalFaceFrame f; unsigned long age = 0; char extra = 0;
      if (sscanf(line_ + 11, "%d,%d,%d,%d,%d,%u,%lu %c",
                 &f.count, &f.x, &f.y, &f.w, &f.h, &f.score, &age, &extra) == 7 &&
          f.count >= -2 && f.count <= 10 && f.score <= 100 && age <= 3000 &&
          (f.count != 1 || (f.x >= 0 && f.x < 320 && f.y >= 0 && f.y < 240 &&
                            f.w > 0 && f.h > 0 && f.w <= 320-f.x && f.h <= 240-f.y))) {
        f.ageMs = static_cast<uint32_t>(age); f.metadataSeen = true; face_ = f;
      }
      return;
    }
    const char *name = "content-length:";
    size_t i = 0;
    while (name[i] && line_[i] && tolower(static_cast<unsigned char>(line_[i])) == name[i]) ++i;
    if (name[i]) return;
    const char *p = line_ + i;
    while (*p == ' ' || *p == '\t') ++p;
    size_t value = 0;
    bool valid = isdigit(static_cast<unsigned char>(*p)) != 0;
    while (isdigit(static_cast<unsigned char>(*p))) {
      const unsigned digit = static_cast<unsigned>(*p++ - '0');
      if (value > (1024U * 1024U - digit) / 10U) { valid = false; break; }
      value = value * 10U + digit;
    }
    while (*p == ' ' || *p == '\t') ++p;
    if (*p || !valid || contentLengthSeen_) { state_ = BOUNDARY; return; }
    contentLengthSeen_ = true;
    expected_ = value;
  }
};

SemaphoreHandle_t previewMutex = nullptr;
TaskHandle_t previewTask = nullptr;
std::atomic<bool> previewRequested{false};
std::atomic<bool> previewActive{false};
std::atomic<uint32_t> previewReceived{0};
std::atomic<uint32_t> previewOversized{0};
uint32_t previewLatestAt = 0;
LocalFaceFrame previewLatestFace, jpegLocalFace;
uint8_t *previewReceiveBuffer = nullptr;
uint8_t *previewLatestBuffer = nullptr;
size_t previewReceiveCapacity = 0, previewLatestCapacity = 0, previewLatestLength = 0;
std::atomic<size_t> previewReceiveAllocated{0}, previewLatestAllocated{0};
uint32_t previewSequence = 0, previewConsumedSequence = 0;
String previewTarget;
String previewLastMainTarget;
uint32_t previewDrawn = 0, previewLastStats = 0;
uint32_t previewLastReceivedStats = 0, previewLastDrawnStats = 0;

void publishPreviewFrame(const uint8_t *data, size_t length, const LocalFaceFrame &face, void *context);
void previewWorker(void *parameter);
bool startMjpegPreview();
bool stopMjpegPreview();

class PreviewClient : public NetworkClient {
public:
  uint8_t connected() override {
    if (!previewRequested.load() || millis() - lastRead_ > 5000) NetworkClient::stop();
    return NetworkClient::connected();
  }
  int read(uint8_t *buffer, size_t size) override {
    if (!connected()) return -1;
    const int count = NetworkClient::read(buffer, size);
    if (count > 0) lastRead_ = millis();
    return count;
  }
  int read() override { uint8_t v; return read(&v, 1) == 1 ? v : -1; }
  size_t readBytes(char *buffer, size_t size) override {
    size_t count = 0;
    while (count < size && connected()) {
      const int got = read(reinterpret_cast<uint8_t *>(buffer) + count, size - count);
      if (got > 0) count += got; else delay(1);
    }
    return count;
  }
  size_t readBytes(uint8_t *buffer, size_t size) override {
    return readBytes(reinterpret_cast<char *>(buffer), size);
  }
private:
  uint32_t lastRead_ = millis();
};

class MjpegSink : public Stream {
public:
  explicit MjpegSink(MjpegParser &parser) : parser_(parser) {}
  int available() override { return 0; }
  int read() override { return -1; }
  int peek() override { return -1; }
  void flush() override {}
  size_t write(uint8_t v) override { return write(&v, 1); }
  size_t write(const uint8_t *data, size_t length) override {
    if (!previewRequested.load()) return 0;
    parser_.feed(data, length);
    return length;
  }
private:
  MjpegParser &parser_;
};

uint8_t *growPreviewReceiveBuffer(size_t required, size_t &capacity, void *context) {
  (void)context;
  if (!growFrameMemory(previewReceiveBuffer, previewReceiveCapacity, required)) return nullptr;
  capacity = previewReceiveCapacity;
  previewReceiveAllocated.store(previewReceiveCapacity);
  return previewReceiveBuffer;
}

void recordOversizedPreviewFrame(size_t bytes) {
  const uint32_t count = previewOversized.fetch_add(1) + 1;
  if (count == 1 || count % 50 == 0)
    Serial.printf("[MJPEG] JPEG skipped: bytes=%u max=%u heap=%u\n",
                  static_cast<unsigned>(bytes), static_cast<unsigned>(JPEG_FRAME_MAX_BYTES), ESP.getFreeHeap());
}

void publishPreviewFrame(const uint8_t *data, size_t length, const LocalFaceFrame &face, void *context) {
  (void)context;
  if (!previewRequested.load() || length > JPEG_FRAME_MAX_BYTES) return;
  if (xSemaphoreTake(previewMutex, pdMS_TO_TICKS(20)) != pdTRUE) return;
  // Preserve a just-detected JPEG until consumed, but never stall preview indefinitely.
  if (face.count < 0 && previewLatestFace.count >= 0 && previewSequence != previewConsumedSequence &&
      millis() - previewLatestAt < 350) { xSemaphoreGive(previewMutex); return; }
  if (!growFrameMemory(previewLatestBuffer, previewLatestCapacity, length)) {
    xSemaphoreGive(previewMutex);
    recordOversizedPreviewFrame(length);
    return;
  }
  previewLatestAllocated.store(previewLatestCapacity);
  memcpy(previewLatestBuffer, data, length);
  previewLatestLength = length;
  previewLatestAt = millis(); previewLatestFace = face;
  ++previewSequence;
  xSemaphoreGive(previewMutex);
  previewReceived.fetch_add(1);
}

void previewWorker(void *parameter) {
  (void)parameter;
  for (;;) {
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    xSemaphoreTake(previewMutex, portMAX_DELAY);
    const bool run = previewRequested.load();
    if (run) previewActive.store(true);
    xSemaphoreGive(previewMutex);
    if (!run) continue;
    unsigned failures = 0;
    while (previewRequested.load()) {
      String target;
      xSemaphoreTake(previewMutex, portMAX_DELAY);
      target = previewTarget;
      xSemaphoreGive(previewMutex);
      if (WiFi.status() == WL_CONNECTED && target.length()) {
        if (failures >= 3) {
          IPAddress ip = MDNS.queryHost(CAMERA_MDNS_NAME, 600);
          if (!ipIsZero(ip)) {
            target = "http://" + ip.toString();
            xSemaphoreTake(previewMutex, portMAX_DELAY);
            previewTarget = target;
            xSemaphoreGive(previewMutex);
          }
        }
        PreviewClient client;
        HTTPClient http;
        http.setConnectTimeout(CAMERA_CONNECT_TIMEOUT_MS);
        http.setTimeout(1800);
        http.setReuse(false);
        const char *headers[] = {"Content-Type"};
        http.collectHeaders(headers, 1);
        const String url = target + ":81/stream";
        const uint32_t before = previewReceived.load();
        if (http.begin(client, url)) {
          const int code = http.GET();
          String type = http.header("Content-Type");
          const int boundaryAt = type.indexOf("boundary=");
          if (code == 200 && type.startsWith("multipart/x-mixed-replace") && boundaryAt >= 0) {
            String boundary = type.substring(boundaryAt + 9);
            const int semicolon = boundary.indexOf(';');
            if (semicolon >= 0) boundary = boundary.substring(0, semicolon);
            boundary.trim();
            if (boundary.startsWith("\"") && boundary.endsWith("\""))
              boundary = boundary.substring(1, boundary.length() - 1);
            MjpegParser parser(previewReceiveBuffer, previewReceiveCapacity, publishPreviewFrame, nullptr, growPreviewReceiveBuffer);
            if (parser.setBoundary(boundary.c_str())) {
              Serial.println("[MJPEG] Connected: " + url);
              MjpegSink sink(parser);
              http.writeToStream(&sink);
            }
          } else if (previewRequested.load()) {
            Serial.printf("[MJPEG] Stream HTTP status %d\n", code);
          }
          http.end();
        }
        client.stop();
        failures = previewReceived.load() != before ? 0 : failures + 1;
      } else {
        ++failures;
      }
      if (previewRequested.load()) {
        const uint32_t waitMs = failures > 2 ? 1800 : 400;
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(waitMs));
      }
    }
    previewActive.store(false);
  }
}

bool startMjpegPreview() {
  if (previewActive.load() && !stopMjpegPreview()) return false;
  if (!previewMutex) previewMutex = xSemaphoreCreateMutex();
  if (!previewMutex) return false;
  if (!previewReceiveBuffer || !previewLatestBuffer) {
    const size_t sizes[] = {8192, 6144, 4096};
    for (size_t size : sizes) {
      if (size > jpegBufferCapacity) continue;
      uint8_t *receive = allocateFrameMemory(size);
      uint8_t *latest = allocateFrameMemory(size);
      if (receive && latest && ESP.getFreeHeap() >= 90000 && ESP.getMaxAllocHeap() >= 40000) {
        previewReceiveBuffer = receive;
        previewLatestBuffer = latest;
        previewReceiveCapacity = previewLatestCapacity = size;
        previewReceiveAllocated.store(size); previewLatestAllocated.store(size);
        break;
      }
      free(receive); free(latest);
    }
    if (!previewReceiveBuffer || !previewLatestBuffer) {
      Serial.println("[MJPEG] Not enough heap for frame buffers.");
      return false;
    }
  }
  if (!previewTask && xTaskCreatePinnedToCore(previewWorker, "mjpeg", 6144, nullptr, 1,
                                             &previewTask, 0) != pdPASS) {
    previewTask = nullptr;
    return false;
  }
  xSemaphoreTake(previewMutex, portMAX_DELAY);
  previewTarget = cameraBaseUrl;
  previewLastMainTarget = cameraBaseUrl;
  previewLatestLength = 0;
  previewLatestFace = LocalFaceFrame{}; jpegLocalFace = LocalFaceFrame{};
  previewConsumedSequence = previewSequence;
  previewRequested.store(true);
  xSemaphoreGive(previewMutex);
  previewReceived.store(0);
  previewOversized.store(0);
  jpegFetchedAt = 0;
  previewDrawn = previewLastReceivedStats = previewLastDrawnStats = 0;
  previewLastStats = millis();
  xTaskNotifyGive(previewTask);
  return true;
}

bool stopMjpegPreview() {
  if (!previewTask || !previewMutex) return true;
  xSemaphoreTake(previewMutex, portMAX_DELAY);
  previewRequested.store(false);
  xSemaphoreGive(previewMutex);
  xTaskNotifyGive(previewTask);
  const uint32_t start = millis();
  while (previewActive.load() && millis() - start < 6500) delay(10);
  if (previewActive.load()) {
    Serial.println("[MJPEG] Receiver still stopping; no sensor deinitialization yet.");
    return false;
  }
  xSemaphoreTake(previewMutex, portMAX_DELAY);
  // cameraBaseUrl remains owned by the foreground discovery/wake path.
  previewLatestLength = 0;
  xSemaphoreGive(previewMutex);
  return true;
}

void releaseMjpegBuffers() {
  if (!previewMutex) return;
  xSemaphoreTake(previewMutex, portMAX_DELAY);
  uint8_t *receive = previewReceiveBuffer;
  uint8_t *latest = previewLatestBuffer;
  previewReceiveBuffer = nullptr;
  previewLatestBuffer = nullptr;
  previewReceiveCapacity = previewLatestCapacity = 0;
  previewReceiveAllocated.store(0); previewLatestAllocated.store(0);
  previewLatestLength = 0;
  xSemaphoreGive(previewMutex);
  free(receive); free(latest);
}

size_t fetchJpegFrame() {
  monitorWiFi();
  keepFingerprintLightOn();
  if (!cameraStreaming || !previewMutex) return 0;
  processCameraUdpAnnouncement(0);
  if (xSemaphoreTake(previewMutex, 0) != pdTRUE) return 0;
  if (cameraBaseUrl != previewLastMainTarget) {
    previewTarget = cameraBaseUrl;
    previewLastMainTarget = cameraBaseUrl;
  }
  size_t length = 0;
  if (previewSequence != previewConsumedSequence && previewLatestLength > 0) {
    if (growFrameMemory(jpegBuffer, jpegBufferCapacity, previewLatestLength)) {
      length = previewLatestLength;
      memcpy(jpegBuffer, previewLatestBuffer, length);
      jpegFetchedAt = previewLatestAt; jpegLocalFace = previewLatestFace;
      previewConsumedSequence = previewSequence;
    }
  }
  xSemaphoreGive(previewMutex);
  const uint32_t now = millis();
  if (now - previewLastStats >= 5000) {
    const uint32_t received = previewReceived.load();
    const float seconds = (now - previewLastStats) / 1000.0f;
    Serial.printf("[MJPEG] receive=%.1f fps display=%.1f fps RSSI=%d heap=%u largest=%u oversize=%u jpeg=%u buffers=%u/%u/%u\n",
                  (received - previewLastReceivedStats) / seconds,
                  (previewDrawn - previewLastDrawnStats) / seconds,
                  WiFi.RSSI(), ESP.getFreeHeap(), ESP.getMaxAllocHeap(), previewOversized.load(),
                  static_cast<unsigned>(length), static_cast<unsigned>(previewReceiveAllocated.load()),
                  static_cast<unsigned>(previewLatestAllocated.load()), static_cast<unsigned>(jpegBufferCapacity));
    previewLastReceivedStats = received;
    previewLastDrawnStats = previewDrawn;
    previewLastStats = now;
  }
  return length;
}

bool sendCameraCmd(const char *path) {
  cameraLastHttpCode = 0;
  cameraLastResponse = "";
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("Camera command skipped: WiFi disconnected");
    return false;
  }
  if (cameraBaseUrl.length() == 0 && !resolveCamera()) {
    Serial.println("Camera command failed: no camera address");
    return false;
  }
  NetworkClient client;
  HTTPClient http;
  const bool waking = strcmp(path, "/start") == 0;
  http.setConnectTimeout(CAMERA_CONNECT_TIMEOUT_MS);
  http.setTimeout((waking || strcmp(path, "/stop") == 0) ? CAMERA_WAKE_TIMEOUT_MS : CAMERA_COMMAND_TIMEOUT_MS);
  http.useHTTP10(true);
  http.setReuse(false);
  String url = cameraBaseUrl + path;
  Serial.println("Camera request: " + url);
  const unsigned long startedAt = millis();
  if (!http.begin(client, url)) {
    cameraLastResponse = "HTTP_BEGIN_FAILED";
    Serial.println(cameraLastResponse);
    return false;
  }
  cameraLastHttpCode = http.GET();
  if (cameraLastHttpCode > 0) {
    cameraLastResponse = http.getString();
    cameraLastResponse.trim();
  } else {
    cameraLastResponse = HTTPClient::errorToString(cameraLastHttpCode);
  }
  http.end();
  Serial.printf("Camera HTTP %d after %lu ms: %s\n", cameraLastHttpCode,
                millis() - startedAt, cameraLastResponse.c_str());
  if (cameraLastHttpCode != HTTP_CODE_OK) return false;
  const char *expected = nullptr;
  if (waking) expected = "CAMERA_ON";
  else if (strcmp(path, "/status") == 0) expected = "ACTIVE";
  else if (strcmp(path, "/stop") == 0) expected = "CAMERA_SLEEP";
  if (expected != nullptr && cameraLastResponse != expected) {
    Serial.println("Unexpected camera reply; command not confirmed");
    return false;
  }
  return true;
}

SemaphoreHandle_t cameraLifecycleMutex = nullptr;
TaskHandle_t cameraShutdownTask = nullptr;
std::atomic<bool> cameraStopRequested{false};

String cameraStopTarget;
class CameraLifecycleGuard {
  bool held_;
public:
  explicit CameraLifecycleGuard(uint32_t timeout) : held_(cameraLifecycleMutex &&
      xSemaphoreTake(cameraLifecycleMutex, pdMS_TO_TICKS(timeout)) == pdTRUE) {}
  ~CameraLifecycleGuard() { if (held_) xSemaphoreGive(cameraLifecycleMutex); }
  bool held() const { return held_; }
};
bool startCamera() {
  if (!cameraShutdownTask) return false;
  CameraLifecycleGuard life(1800);
  if (!life.held()) { Serial.println("[CAMERA] Shutdown still pending; retry"); return false; }
  // The previous receiver must exit before reusing its buffers.
  if (previewActive.load() && !stopMjpegPreview()) return false;
  cameraStopRequested.store(false);

  cameraStandbyPending = true;
  Serial.println("Waking ESP32-CAM camera...");
  cameraStreaming = false;
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("Cannot wake camera: main ESP32 WiFi disconnected");
    return false;
  }
  String rejectedBaseUrl = "";
  for (int candidate = 0; candidate < 2; candidate++) {
    if (cameraBaseUrl.length() == 0 && !resolveCamera(rejectedBaseUrl)) break;
    const String attemptedBaseUrl = cameraBaseUrl;
    cameraStopTarget = attemptedBaseUrl;
    for (int attempt = 0; attempt < 2; attempt++) {
      if (sendCameraCmd("/start") && sendCameraCmd("/status")) {
        cameraStreaming = true;
        Serial.println("Camera ACTIVE confirmed");
        if (!startMjpegPreview()) {
          cameraStreaming = false;
          sendCameraCmd("/stop");
          Serial.println("[MJPEG] Preview startup failed");
          return false;
        }
        return true;
      }
      if (cameraLastHttpCode >= 500 && (cameraLastResponse == "CAMERA_INIT_FAILED" ||
                                        cameraLastResponse == "CAMERA_FRAME_FAILED")) {
        Serial.println("Camera reached, but sensor failed. Check camera Serial log.");
        return false;
      }
      if (cameraLastHttpCode == HTTP_CODE_OK || cameraLastHttpCode == 404) break;
      if (attempt == 0) {
        Serial.println("Retrying wake at the same address...");
        delay(250);
      }
    }
    rejectedBaseUrl = attemptedBaseUrl;
    cameraBaseUrl = "";
  }
  Serial.println("Camera wake failed; see HTTP code and reply above");
  return false;
}

// Asynchronous camera stop keeps fingerprint polling and idle UI responsive.
void stopCamera() {
  if (!cameraStreaming && !cameraStandbyPending.load()) return;
  cameraStreaming = false;
  previewRequested.store(false);
  if (previewTask) xTaskNotifyGive(previewTask);
  CameraLifecycleGuard life(0);
  if (life.held() && cameraBaseUrl.length()) cameraStopTarget = cameraBaseUrl;
  cameraStopRequested.store(true);
  if (cameraShutdownTask) xTaskNotifyGive(cameraShutdownTask);
}
bool sendStopToSnapshot(const String &target) {
  if (WiFi.status() != WL_CONNECTED || !target.length()) return false;
  NetworkClient client; HTTPClient http;
  http.setConnectTimeout(1200); http.setTimeout(1800); http.useHTTP10(true); http.setReuse(false);
  if (!http.begin(client, target + "/stop")) return false;
  const int code = http.GET();
  String response = code == HTTP_CODE_OK ? http.getString() : "";
  http.end(); response.trim();
  return code == HTTP_CODE_OK && response == "CAMERA_SLEEP";
}
void serviceCameraShutdown() {
  static uint32_t lastAttempt = 0;
  if (!cameraStopRequested.load()) { lastAttempt = 0; return; }
  // Main has already asked the receiver to stop. No blocking receiver wait
  // on this worker: continue to service the heartbeat while it exits.
  if (previewActive.load()) return;
  if (lastAttempt && millis() - lastAttempt < CAMERA_STANDBY_RETRY_MS) return;
  CameraLifecycleGuard life(0);
  if (!life.held() || !cameraStopRequested.load() || previewActive.load()) return;
  lastAttempt = millis();
  if (!stopMjpegPreview()) return;
  releaseMjpegBuffers();
  const bool online = WiFi.status() == WL_CONNECTED;
  const bool remoteStopped = online && sendStopToSnapshot(cameraStopTarget);
  cameraStandbyPending.store(!remoteStopped);
  if (remoteStopped) {
    cameraStopRequested.store(false);
    Serial.println("[CAMERA] Standby confirmed");
  } else if (!online) {
    // Preserve existing offline behaviour: local receiver is stopped, remote
    // camera has its own lease-based standby. No claim of measured remote power.
    Serial.println("[CAMERA] Offline: local preview stopped; remote STOP pending");
  } else {
    // Keep retrying remote STOP until the camera confirms standby.
    Serial.println("[CAMERA] Remote STOP not confirmed; retrying");
  }
}


bool tftJpegOutput(int16_t x, int16_t y, uint16_t w, uint16_t h, uint16_t *bitmap) {
  // The camera uses the whole screen (no header/status bars are reserved any more).
  const int16_t left = max(static_cast<int16_t>(0), x);
  const int16_t top = max(static_cast<int16_t>(0), y);
  const int16_t right = min(static_cast<int16_t>(tft.width()), static_cast<int16_t>(x + w));
  const int16_t bottom = min(static_cast<int16_t>(tft.height()), static_cast<int16_t>(y + h));
  if (left >= right || top >= bottom) return true;
  const uint16_t width = right - left;
  if (countdownOverlayValue && countdownMask.getBuffer()) {
    // Centre of the full screen.
    const int16_t overlayX = (tft.width() - countdownMask.width()) / 2;
    const int16_t overlayY = (tft.height() - countdownMask.height()) / 2;
    const int16_t ox0 = max(left, overlayX), oy0 = max(top, overlayY);
    const int16_t ox1 = min(right, static_cast<int16_t>(overlayX + countdownMask.width()));
    const int16_t oy1 = min(bottom, static_cast<int16_t>(overlayY + countdownMask.height()));
    for (int16_t py = oy0; py < oy1; ++py) {
      for (int16_t px = ox0; px < ox1; ++px) {
        const int16_t gx = px - overlayX, gy = py - overlayY;
        uint16_t &pixel = bitmap[(py - y) * w + (px - x)];
        if (countdownMask.getPixel(gx, gy)) {
          // Boundary pixel = glyph pixel with a non-glyph pixel next to it (1 px outline).
          bool edge = false;
          for (int8_t dy = -1; dy <= 1 && !edge; ++dy)
            for (int8_t dx = -1; dx <= 1; ++dx)
              if (!countdownMask.getPixel(gx + dx, gy + dy)) { edge = true; break; }
          if (edge) pixel = UI_MINT;
          // Interior and exterior remain the original camera pixels: outline only.
        }
      }
    }
  }
  tft.startWrite();
  tft.setAddrWindow(left, top, width, bottom - top);
  if (left == x && width == w) {
    tft.writePixels(bitmap + (top - y) * w, static_cast<uint32_t>(width) * (bottom - top));
  } else {
    for (int16_t row = top; row < bottom; ++row)
      tft.writePixels(bitmap + (row - y) * w + (left - x), width);
  }
  tft.endWrite();
  return true;
}

void prepareCameraScreen(const String &mode, const String &name) {
  (void)name;
  uiStage = UI_STAGE_FACE;
  uiEnrollment = mode == "FACE REGISTRATION";
  uiWorkflowError = false;
  uiSwitchScreen(UI_SCREEN_FACE);
  wifiFooterVisible = false;
  countdownOverlayValue = 0;
  uiVideoFrameAt = 0;
  uiStatusLine1 = ""; uiStatusLine2 = "";
  tft.fillScreen(COLOR_BG);
  uiHeader(""); // No generic face/access heading over the live video.
  updateWiFiIndicator(true);
  uiFadeInIfPending();
}



bool postFaceVerify(const LocalFaceFrame &face, const String &userId, const String &roomId, const String &authId, uint8_t *jpegBuf, size_t jpegLen,
                    FaceBox *outBox, FaceReply *reply = nullptr);
bool postFaceEnroll(const LocalFaceFrame &face, const String &userId, uint8_t *jpegBuf, size_t jpegLen, FaceBox *outBox,
                    FaceReply *reply = nullptr);
void drawFaceReticle(uint16_t color);
void drawCameraFaceBox(const FaceBox &box, uint16_t color);

static int16_t lastJpegDrawX = 0, lastJpegDrawY = 0;
static uint8_t lastJpegScale = 1;

// Four L-shaped corners leave the middle of the face unobstructed.
void drawFaceReticle(uint16_t color) {
  const int16_t left = (tft.width() - 110) / 2;
  const int16_t top = (tft.height() - 152) / 2;
  const int16_t right = left + 109, bottom = top + 151;
  const uint16_t stroke = uiAccent(color);
  constexpr int16_t arm = 18;
  tft.drawFastHLine(left, top, arm, stroke);
  tft.drawFastVLine(left, top, arm, stroke);
  tft.drawFastHLine(right - arm + 1, top, arm, stroke);
  tft.drawFastVLine(right, top, arm, stroke);
  tft.drawFastHLine(left, bottom, arm, stroke);
  tft.drawFastVLine(left, bottom - arm + 1, arm, stroke);
  tft.drawFastHLine(right - arm + 1, bottom, arm, stroke);
  tft.drawFastVLine(right, bottom - arm + 1, arm, stroke);
}

// Keep the tracked box inside the display, with a rounded outline and short
// inner corner accents. Only pixels in these strokes are drawn over the video.
void drawCameraFaceBox(const FaceBox &box, uint16_t color) {
  if (!box.valid || box.w <= 0 || box.h <= 0) return;
  const int x0 = lastJpegDrawX + box.x / lastJpegScale;
  const int y0 = lastJpegDrawY + box.y / lastJpegScale;
  const int x1 = x0 + box.w / lastJpegScale - 1;
  const int y1 = y0 + box.h / lastJpegScale - 1;
  const int left = max(0, x0), top = max(0, y0);
  const int right = min(static_cast<int>(tft.width()) - 1, x1);
  const int bottom = min(static_cast<int>(tft.height()) - 1, y1);
  const int w = right - left + 1, h = bottom - top + 1;
  if (w < 20 || h < 20) return;
  const int radius = min(8, min(w, h) / 5);
  const int tick = min(12, min(w, h) / 5);
  const uint16_t stroke = uiAccent(color);
  tft.drawRect(left, top, w, h, uiAccent(color));
  tft.drawFastHLine(left + radius, top + 1, tick, stroke);
  tft.drawFastHLine(right - radius - tick + 1, top + 1, tick, stroke);
  tft.drawFastHLine(left + radius, bottom - 1, tick, stroke);
  tft.drawFastHLine(right - radius - tick + 1, bottom - 1, tick, stroke);
  tft.drawFastVLine(left + 1, top + radius, tick, stroke);
  tft.drawFastVLine(right - 1, top + radius, tick, stroke);
  tft.drawFastVLine(left + 1, bottom - radius - tick + 1, tick, stroke);
  tft.drawFastVLine(right - 1, bottom - radius - tick + 1, tick, stroke);
}

bool displayJpegOnTFT(uint8_t *buf, size_t len) {
  uint16_t jpegWidth = 0, jpegHeight = 0;
  if (TJpgDec.getJpgSize(&jpegWidth, &jpegHeight, buf, len) != JDR_OK) return false;
  const int16_t cameraTop = 0;                 // full screen
  const int16_t cameraBottom = tft.height();   // full screen
  const int16_t availableWidth = tft.width();
  const int16_t availableHeight = cameraBottom - cameraTop;
  uint8_t scale = 1;
  bool usePortraitCenterCrop = (tft.height() > tft.width()) &&
                               (jpegHeight <= (uint16_t)availableHeight) &&
                               (jpegWidth > (uint16_t)availableWidth);
  if (!usePortraitCenterCrop) {
    while (((jpegWidth / scale) > availableWidth || (jpegHeight / scale) > availableHeight) &&
           scale < 8) scale *= 2;
  }
  TJpgDec.setJpgScale(scale);
  int16_t drawWidth = jpegWidth / scale;
  int16_t drawHeight = jpegHeight / scale;
  int16_t x = (availableWidth - drawWidth) / 2;
  int16_t y = cameraTop + ((availableHeight - drawHeight) / 2);
  lastJpegDrawX = x; lastJpegDrawY = y; lastJpegScale = scale;
  const bool decoded = TJpgDec.drawJpg(x, y, buf, len) == JDR_OK;
  if (decoded) {
    ++previewDrawn;
    // Remember where the picture is, then put the small header/status text back on top.
    uiVideoX0 = max(static_cast<int16_t>(0), x);
    uiVideoY0 = max(static_cast<int16_t>(0), y);
    uiVideoX1 = min(static_cast<int16_t>(tft.width()), static_cast<int16_t>(x + drawWidth));
    uiVideoY1 = min(static_cast<int16_t>(tft.height()), static_cast<int16_t>(y + drawHeight));
    uiVideoFrameAt = millis();
    if (uiScreen == UI_SCREEN_FACE) uiPaintVideoOverlay();
  }
  return decoded;
}

// ============================================================
// HMAC + HTTP
// ============================================================
String normalizeServerUrl(String url) {
  url.trim();
  while (url.endsWith("/")) url = url.substring(0, url.length() - 1);
  if (url.endsWith("/api")) url = url.substring(0, url.length() - 4);
  while (url.endsWith("/")) url = url.substring(0, url.length() - 1);
  return url;
}

String deviceBytesSha256(const uint8_t *data, size_t length) {
  uint8_t hash[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  String hex = "";
  if (info && mbedtls_md_setup(&ctx, info, 0) == 0 &&
      mbedtls_md_starts(&ctx) == 0 &&
      mbedtls_md_update(&ctx, data, length) == 0 &&
      mbedtls_md_finish(&ctx, hash) == 0) {
    char buf[3];
    for (int i = 0; i < 32; i++) { sprintf(buf, "%02x", hash[i]); hex += buf; }
  }
  mbedtls_md_free(&ctx);
  return hex;
}

String deviceHmacHex(const String &canonical) {
  uint8_t hash[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  String hex = "";
  if (info && mbedtls_md_setup(&ctx, info, 1) == 0 &&
      mbedtls_md_hmac_starts(&ctx, (const unsigned char *)DEVICE_SECRET,
                             strlen(DEVICE_SECRET)) == 0 &&
      mbedtls_md_hmac_update(&ctx, (const unsigned char *)canonical.c_str(),
                             canonical.length()) == 0 &&
      mbedtls_md_hmac_finish(&ctx, hash) == 0) {
    char buf[3];
    for (int i = 0; i < 32; i++) { sprintf(buf, "%02x", hash[i]); hex += buf; }
  }
  mbedtls_md_free(&ctx);
  return hex;
}

void deviceSignature(const String &method, const String &path, const String &body,
                     String &ts, String &nonce, String &signature) {
  unsigned long long tsMs = epochMs();
  char tsBuf[24];
  snprintf(tsBuf, sizeof(tsBuf), "%llu", tsMs);
  ts = String(tsBuf);
  nonce = String((unsigned long)esp_random(), 16);
  String bodyHash = deviceBytesSha256((const uint8_t *)body.c_str(), body.length());
  String canonical = method + "\n" + path + "\n" + ts + "\n" + nonce + "\n" + bodyHash;
  signature = deviceHmacHex(canonical);
}

void applyDeviceHeaders(HTTPClient &http, const String &method, const String &path,
                        const String &body) {
  String ts, nonce, signature;
  deviceSignature(method, path, body, ts, nonce, signature);
  http.addHeader("X-Device-Id", DEVICE_ID);
  http.addHeader("X-Device-Ts", ts);
  http.addHeader("X-Device-Nonce", nonce);
  http.addHeader("X-Device-Sig", signature);
}

SemaphoreHandle_t backendHttpMutex = nullptr;
std::atomic<bool> backendForegroundPending{false};

class BackendHttpGuard {
  bool held_;
public:
  explicit BackendHttpGuard(uint32_t waitMs) : held_(backendHttpMutex &&
      xSemaphoreTake(backendHttpMutex, pdMS_TO_TICKS(waitMs)) == pdTRUE) {}
  ~BackendHttpGuard() { if (held_) xSemaphoreGive(backendHttpMutex); }
  bool held() const { return held_; }
};

class ForegroundBackendSession {
  bool active_ = true;
public:
  ForegroundBackendSession() { backendForegroundPending.store(true); }
  void release() { if (active_) { backendForegroundPending.store(false); active_ = false; } }
  ~ForegroundBackendSession() { release(); }
};

bool backgroundBackendDeferred() {
  return backendForegroundPending.load() || faceRequestBusy.load();
}

BackendReply backendCall(const String &path, const String &jsonBody, bool isPost,
                         int connectTimeoutMs, int readTimeoutMs,
                         uint32_t lockWaitMs, bool lowPriority) {
  BackendReply reply;
  if (WiFi.status() != WL_CONNECTED) { reply.state = BACKEND_OFFLINE; return reply; }
  ensureDeviceTimeSync();
  if (epochMs() == 0) { reply.state = BACKEND_TIME_PENDING; return reply; }
  if (!backendHttpMutex) return reply;
  if (lowPriority && backgroundBackendDeferred()) { reply.state = BACKEND_BUSY; return reply; }
  BackendHttpGuard lock(lockWaitMs);
  if (!lock.held() || (lowPriority && backgroundBackendDeferred())) {
    reply.state = BACKEND_BUSY;
    return reply;
  }
  if (WiFi.status() != WL_CONNECTED) { reply.state = BACKEND_OFFLINE; return reply; }
  if (epochMs() == 0) { reply.state = BACKEND_TIME_PENDING; return reply; }
  const uint32_t began = millis();
  const String url = normalizeServerUrl(activeServerUrl) + path;
  NetworkClient plain;
  WiFiClientSecure secure;
  const bool https = url.startsWith("https://");
  if (https) {
    // Existing TLS/device signing contract retained; certificate policy is unchanged.
    secure.setInsecure();
    secure.setHandshakeTimeout(max(2, connectTimeoutMs / 1000));
  }
  NetworkClient &transport = https ? static_cast<NetworkClient &>(secure) : plain;
  HTTPClient http;
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
  http.setConnectTimeout(connectTimeoutMs);
  http.setTimeout(readTimeoutMs);
  http.setReuse(false);
  const char *responseHeaders[] = {"Retry-After"};
  http.collectHeaders(responseHeaders, 1);
  if (!http.begin(transport, url)) {
    reply.state = BACKEND_TRANSPORT_ERROR;
    reply.elapsedMs = millis() - began;
    Serial.printf("[NET] %s setup failed elapsed=%lu ms uptime=%lu ms\n",
                  isPost ? "POST" : "GET", reply.elapsedMs, (unsigned long)millis());
    return reply;
  }
  if (isPost) http.addHeader("Content-Type", "application/json");
  applyDeviceHeaders(http, isPost ? "POST" : "GET", path, isPost ? jsonBody : String(""));
  reply.status = isPost ? http.POST(jsonBody) : http.GET();
  reply.state = reply.status > 0 ? BACKEND_RESPONSE : BACKEND_TRANSPORT_ERROR;
  if (reply.status > 0) {
    reply.body = http.getString();
    if (reply.status == 429) reply.retryAfterMs = parseRetryAfterMs(http.header("Retry-After"));
  }
  if (reply.status < 0) {
    char tlsMessage[128] = {};
    const int tlsError = https ? secure.lastError(tlsMessage, sizeof(tlsMessage)) : 0;
    Serial.printf("[NET] %s error=%d (%s) TLS-code=%d uptime=%lu ms heap=%u largest=%u\n",
                  isPost ? "POST" : "GET", reply.status,
                  HTTPClient::errorToString(reply.status).c_str(), tlsError,
                  (unsigned long)millis(), ESP.getFreeHeap(), ESP.getMaxAllocHeap());
  }
  http.end();
  reply.elapsedMs = millis() - began;
  Serial.printf("[NET] %s HTTP=%d elapsed=%lu ms uptime=%lu ms\n",
                isPost ? "POST" : "GET", reply.status, reply.elapsedMs, (unsigned long)millis());
  return reply;
}

// Existing wrappers keep the same signatures and API response contract for enrollment/camera callers.
String httpGet(const String &path, int connectTimeoutMs, int readTimeoutMs) {
  BackendReply reply = backendCall(path, "", false, connectTimeoutMs, readTimeoutMs,
                                   BACKEND_FOREGROUND_LOCK_MS, false);
  return reply.state == BACKEND_RESPONSE && reply.status == HTTP_CODE_OK ? reply.body : String("");
}

String httpGet(const String &path) {
  return httpGet(path, 10000, 15000);
}

String httpPostJson(const String &path, const String &jsonBody, int *outStatus = nullptr,
                    int connectTimeoutMs = 10000, int readTimeoutMs = 15000) {
  BackendReply reply = backendCall(path, jsonBody, true, connectTimeoutMs, readTimeoutMs,
                                   BACKEND_FOREGROUND_LOCK_MS, false);
  if (outStatus) *outStatus = reply.status;
  return reply.state == BACKEND_RESPONSE ? reply.body : String("");
}

class MultipartBodyStream : public Stream {
public:
  MultipartBodyStream(const String &first, const uint8_t *jpeg, size_t size, const String &last)
      : first_(first), jpeg_(jpeg), size_(size), last_(last),
        total_(first.length() + size + last.length()) {}
  int available() override { return static_cast<int>(total_ - position_); }
  int peek() override {
    if (position_ >= total_) return -1;
    if (position_ < first_.length()) return static_cast<uint8_t>(first_[position_]);
    const size_t p = position_ - first_.length();
    return p < size_ ? jpeg_[p] : static_cast<uint8_t>(last_[p - size_]);
  }
  int read() override { const int v = peek(); if (v >= 0) ++position_; return v; }
  size_t readBytes(char *buffer, size_t length) override {
    size_t count = 0;
    while (count < length && position_ < total_) buffer[count++] = static_cast<char>(read());
    return count;
  }
  size_t readBytes(uint8_t *buffer, size_t length) override {
    return readBytes(reinterpret_cast<char *>(buffer), length);
  }
  size_t write(uint8_t) override { return 0; }
  void flush() override {}
  bool complete() const { return position_ == total_; }
private:
  const String &first_;
  const uint8_t *jpeg_;
  size_t size_;
  const String &last_;
  size_t total_, position_ = 0;
};

uint32_t parseRetryAfterMs(String value) {
  value.trim();
  if (!value.length()) return 0;
  bool digits = true;
  for (size_t i = 0; i < value.length(); ++i)
    if (!isdigit(static_cast<unsigned char>(value[i]))) digits = false;
  if (digits) {
    const unsigned long long seconds = strtoull(value.c_str(), nullptr, 10);
    return static_cast<uint32_t>(seconds > 86400ULL ? 86400000ULL : seconds * 1000ULL);
  }
  struct tm retryTime = {};
  const char *end = strptime(value.c_str(), "%a, %d %b %Y %H:%M:%S GMT", &retryTime);
  if (!end || *end) return 0;
  retryTime.tm_isdst = 0;
  const time_t epoch = mktime(&retryTime);
  const unsigned long long now = epochMs();
  if (epoch <= 0 || !now || static_cast<unsigned long long>(epoch) * 1000ULL <= now) return 0;
  const unsigned long long delta = static_cast<unsigned long long>(epoch) * 1000ULL - now;
  return static_cast<uint32_t>(delta > 86400000ULL ? 86400000ULL : delta);
}

bool parseUploadEndpoint(const String &url, UploadEndpoint &endpoint) {
  int start = 0;
  if (url.startsWith("https://")) { endpoint.secure = true; endpoint.port = 443; start = 8; }
  else if (url.startsWith("http://")) { endpoint.secure = false; endpoint.port = 80; start = 7; }
  else return false;
  int end = url.indexOf('/', start);
  if (end < 0) end = url.length();
  const String authority = url.substring(start, end);
  if (!authority.length() || authority.indexOf('@') >= 0 || authority.indexOf('?') >= 0 ||
      authority.indexOf('#') >= 0 || authority.indexOf(' ') >= 0) return false;
  // The project uses IPv4 addresses or DNS names; bracketed IPv6 is rejected clearly.
  if (authority.indexOf('[') >= 0 || authority.indexOf(']') >= 0) return false;
  const int colon = authority.indexOf(':');
  endpoint.host = colon < 0 ? authority : authority.substring(0, colon);
  if (!endpoint.host.length()) return false;
  if (colon >= 0) {
    const String portText = authority.substring(colon + 1);
    if (!portText.length() || portText.length() > 5) return false;
    uint32_t port = 0;
    for (size_t i = 0; i < portText.length(); ++i) {
      if (!isdigit(static_cast<unsigned char>(portText[i]))) return false;
      port = port * 10 + (portText[i] - '0');
    }
    if (!port || port > 65535) return false;
    endpoint.port = static_cast<uint16_t>(port);
  }
  return true;
}

bool postMultipartStreaming(const String &path, const String &signedFields, const String &part1, uint8_t *jpegBuf,
                            size_t jpegLen, const String &part3, String &outResp,
                            FaceReply *reply = nullptr) {
  outResp = "";
  if (!jpegBuf || jpegLen < 4 || WiFi.status() != WL_CONNECTED || epochMs() == 0) {
    if (reply) snprintf(reply->message, sizeof(reply->message), "WiFi/time not ready");
    return false;
  }
  BackendHttpGuard backendLock(FACE_BACKEND_LOCK_MS);
  if (!backendLock.held()) {
    if (reply) snprintf(reply->message, sizeof(reply->message), "Backend busy; retrying");
    Serial.println("[FACE-CONNECT] Backend transport occupied; upload deferred");
    return false;
  }
  if (WiFi.status() != WL_CONNECTED || epochMs() == 0) {
    if (reply) snprintf(reply->message, sizeof(reply->message), "WiFi/time not ready");
    return false;
  }
  const String url = normalizeServerUrl(activeServerUrl) + path;
  UploadEndpoint endpoint;
  if (!parseUploadEndpoint(url, endpoint)) {
    Serial.println("[FACE-CONNECT] Invalid backend URL; set http(s)://host[:port]");
    if (reply) snprintf(reply->message, sizeof(reply->message), "Invalid backend URL");
    return false;
  }
  Serial.printf("[FACE-CONNECT] backend=%s://%s:%u route=%s JPEG=%u heap=%u largest=%u\n",
                endpoint.secure ? "https" : "http", endpoint.host.c_str(), endpoint.port,
                path.c_str(), static_cast<unsigned>(jpegLen), ESP.getFreeHeap(), ESP.getMaxAllocHeap());
  IPAddress resolved;
  if (!WiFi.hostByName(endpoint.host.c_str(), resolved)) {
    Serial.println("[FACE-CONNECT] DNS lookup failed");
    if (reply) { reply->httpStatus = -1; snprintf(reply->message, sizeof(reply->message), "Backend DNS lookup failed"); }
    return false;
  }
  NetworkClient plain;
  WiFiClientSecure secure;
  secure.setInsecure(); // Preserve the existing project's TLS configuration.
  secure.setHandshakeTimeout(15);
  NetworkClient &transport = endpoint.secure ? static_cast<NetworkClient &>(secure) : plain;
  HTTPClient http;
  http.setConnectTimeout(10000);
  http.setTimeout(FACE_UPLOAD_TIMEOUT_MS);
  http.setReuse(false);
  const char *responseHeaders[] = {"Retry-After"};
  http.collectHeaders(responseHeaders, 1);
  if (!http.begin(transport, url)) {
    if (reply) snprintf(reply->message, sizeof(reply->message), "Upload connection setup failed");
    return false;
  }
  // Establish the connection explicitly so TLS diagnostics are not hidden behind
  // HTTPClient's generic -1. Retry only BEFORE any POST headers/body are sent.
  bool connected = false;
  int tlsError = 0;
  char tlsMessage[128] = {};
  for (uint8_t attempt = 1; attempt <= 2 && WiFi.status() == WL_CONNECTED; ++attempt) {
    const uint32_t connectingAt = millis();
    if (transport.connect(endpoint.host.c_str(), endpoint.port, 10000)) {
      connected = true;
      Serial.printf("[FACE-CONNECT] %s connected in %lu ms; heap=%u largest=%u\n",
                    endpoint.secure ? "TLS" : "TCP", millis() - connectingAt,
                    ESP.getFreeHeap(), ESP.getMaxAllocHeap());
      break;
    }
    if (endpoint.secure) {
      tlsError = secure.lastError(tlsMessage, sizeof(tlsMessage));
      Serial.printf("[FACE-TLS] attempt=%u code=%d detail=%s heap=%u largest=%u\n",
                    attempt, tlsError, tlsMessage, ESP.getFreeHeap(), ESP.getMaxAllocHeap());
    } else Serial.printf("[FACE-CONNECT] TCP failed at %s:%u (attempt %u)\n",
                         endpoint.host.c_str(), endpoint.port, attempt);
    transport.stop();
    if (attempt == 1) delay(250); // Worker only; the main-task preview keeps running.
  }
  if (!connected) {
    if (reply) {
      reply->httpStatus = -1;
      const char *message = endpoint.secure &&
          (strstr(tlsMessage, "alloc") || strstr(tlsMessage, "Alloc")) ? "TLS memory unavailable" :
          (endpoint.secure && tlsError != 0 && tlsError != -1 ? "TLS handshake failed" : "Server connection failed");
      snprintf(reply->message, sizeof(reply->message), "%s", message);
    }
    Serial.println("[FACE-HTTP] No image sent: backend connection could not be established");
    http.end();
    return false;
  }
  // HTTPClient reuses the preconnected socket; apply its response timeout now.
  http.setTimeout(FACE_UPLOAD_TIMEOUT_MS);
  // Generate timestamp/nonce AFTER the handshake, immediately before sending.
  http.addHeader("Content-Type", "multipart/form-data; boundary=----LabSyncBoundary7344");
  const String digest = deviceBytesSha256(jpegBuf, jpegLen);
  if (digest.length() != 64) { http.end(); return false; }
  applyDeviceHeaders(http, "POST", path, signedFields + "\n" + digest);
  MultipartBodyStream body(part1, jpegBuf, jpegLen, part3);
  const size_t total = part1.length() + jpegLen + part3.length();
  const uint32_t startedAt = millis();
  const int code = http.sendRequest("POST", &body, total);
  if (reply) {
    reply->httpStatus = code;
    reply->retryAfterMs = parseRetryAfterMs(http.header("Retry-After"));
  }
  if (code > 0) outResp = http.getString();
  const bool sent = body.complete();
  if (reply) reply->uploadComplete = sent && code >= 200 && code < 300;
  Serial.printf("[FACE-HTTP] status=%d sent=%s response=%u bytes time=%lu ms heap=%u largest=%u\n",
                code, sent ? "complete" : "incomplete", static_cast<unsigned>(outResp.length()),
                millis() - startedAt, ESP.getFreeHeap(), ESP.getMaxAllocHeap());
  if (code < 0) {
    Serial.println("[FACE-HTTP] " + HTTPClient::errorToString(code));
    if (endpoint.secure) {
      const int error = secure.lastError(tlsMessage, sizeof(tlsMessage));
      Serial.printf("[FACE-TLS] code=%d detail=%s\n", error, tlsMessage);
    }
  }
  if (reply && (code < 200 || code >= 300)) {
    String message;
    if (code == 429) message = "Rate limited; waiting before retry";
    else if (code == 401 || code == 403) message = "Server rejected authentication";
    else if (code == 404) message = "Face upload route not found";
    else if (code == 413) message = "Server rejected image size";
    else if (code >= 300 && code < 400) message = "Check backend URL: server redirect";
    else if (code >= 500) message = "Server error; retrying";
    else message = "Image upload failed; retrying";
    snprintf(reply->message, sizeof(reply->message), "%s", message.c_str());
  }
  http.end();
  return sent && code >= 200 && code < 300;
}

bool postFaceVerify(const LocalFaceFrame &face, const String &userId, const String &roomId, const String &authId, uint8_t *jpegBuf, size_t jpegLen,
                    FaceBox *outBox, FaceReply *reply) {
  const String boundary = "----LabSyncBoundary7344";
  const String CRLF = "\r\n";
  const String boxData = String(face.x) + "," + String(face.y) + "," + String(face.w) + "," +
                         String(face.h) + "," + String(face.score) + "," + String(face.count);
  String part1 = "--" + boundary + CRLF +
                 "Content-Disposition: form-data; name=\"faceBox\"" + CRLF + CRLF +
                 boxData + CRLF +
                 "--" + boundary + CRLF +
                 "Content-Disposition: form-data; name=\"userId\"" + CRLF + CRLF + userId + CRLF +
                 "--" + boundary + CRLF +
                 "Content-Disposition: form-data; name=\"roomId\"" + CRLF + CRLF + roomId + CRLF +
                 "--" + boundary + CRLF +
                 "Content-Disposition: form-data; name=\"authId\"" + CRLF + CRLF + authId + CRLF +
                 "--" + boundary + CRLF +
                 "Content-Disposition: form-data; name=\"faceImage\"; "
                 "filename=\"face.jpg\"" + CRLF +
                 "Content-Type: image/jpeg" + CRLF + CRLF;
  String part3 = CRLF + "--" + boundary + "--" + CRLF;
  String response;
  bool ok = postMultipartStreaming("/api/face/verify", userId + "\n" + roomId + "\n" + authId + "\n" + boxData,
                                   part1, jpegBuf, jpegLen, part3, response, reply);
  if (!ok) return false;
  DynamicJsonDocument doc(1024);
  int jsonStart = response.indexOf('{');
  int jsonEnd = response.lastIndexOf('}');
  String jsonBody = (jsonStart >= 0 && jsonEnd > jsonStart)
                        ? response.substring(jsonStart, jsonEnd + 1) : response;
  if (deserializeJson(doc, jsonBody) != DeserializationError::Ok) {
    Serial.println("JSON parse note: falling back to string match");
    return false;
  }
  bool success = doc["success"] | false;
  if (reply) {
    reply->completed = success;
    snprintf(reply->message, sizeof(reply->message), "%s",
             doc["message"] | (success ? "Face matched" : "Face not matched"));
  }
  float confidence = doc["confidence"] | 0.0f;
  if (outBox != nullptr) {
    if (doc.containsKey("box") && !doc["box"].isNull()) {
      outBox->x = doc["box"]["x"] | 0;
      outBox->y = doc["box"]["y"] | 0;
      outBox->w = doc["box"]["w"] | 0;
      outBox->h = doc["box"]["h"] | 0;
      outBox->valid = (outBox->w > 0 && outBox->h > 0);
    } else outBox->valid = false;
  }
  Serial.printf("Face: %s Confidence %.1f%%\n",
                success ? "MATCH" : "NO MATCH", confidence * 100.0f);
  return success;
}

bool postFaceEnroll(const LocalFaceFrame &face, const String &userId, uint8_t *jpegBuf, size_t jpegLen, FaceBox *outBox,
                    FaceReply *reply) {
  const String boundary = "----LabSyncBoundary7344";
  const String CRLF = "\r\n";
  const String boxData = String(face.x) + "," + String(face.y) + "," + String(face.w) + "," +
                         String(face.h) + "," + String(face.score) + "," + String(face.count);
  String part1 = "--" + boundary + CRLF +
                 "Content-Disposition: form-data; name=\"faceBox\"" + CRLF + CRLF +
                 boxData + CRLF +
                 "--" + boundary + CRLF +
                 "Content-Disposition: form-data; name=\"userId\"" + CRLF + CRLF + userId + CRLF +
                 "--" + boundary + CRLF +
                 "Content-Disposition: form-data; name=\"faceImage\"; "
                 "filename=\"face.jpg\"" + CRLF +
                 "Content-Type: image/jpeg" + CRLF + CRLF;
  String part3 = CRLF + "--" + boundary + "--" + CRLF;
  String response;
  bool ok = postMultipartStreaming("/api/face/enroll-hardware", userId + "\n\n" + boxData, part1, jpegBuf, jpegLen,
                                   part3, response, reply);
  if (!ok) {
    Serial.printf("[FACE-ENROLL] Network/HTTP error. Response len: %d\n", response.length());
    return false;
  }
  int jsonStart = response.indexOf('{');
  int jsonEnd = response.lastIndexOf('}');
  String jsonBody = (jsonStart >= 0 && jsonEnd > jsonStart)
                        ? response.substring(jsonStart, jsonEnd + 1) : response;
  DynamicJsonDocument doc(1024);
  if (deserializeJson(doc, jsonBody) != DeserializationError::Ok) {
    Serial.printf("[FACE-ENROLL] JSON parse error: %s\n", jsonBody.substring(0, 100).c_str());
    return false;
  }
  bool success = doc.containsKey("finalized")
      ? (doc["finalized"].is<bool>() && doc["finalized"].as<bool>())
      : (doc["success"].is<bool>() && doc["success"].as<bool>());
  const char *serverMsg = doc["message"] | "";
  if (reply) {
    reply->completed = success;
    snprintf(reply->message, sizeof(reply->message), "%s", serverMsg);
    int accepted = 0, required = 0;
    if (strstr(serverMsg, "accepted") &&
        sscanf(serverMsg, "Sample %d/%d", &accepted, &required) == 2 &&
        accepted > 0 && required >= accepted) {
      reply->sampleAccepted = true;
      reply->acceptedSamples = accepted;
      reply->requiredSamples = required;
    }
  }
  Serial.printf("[FACE-ENROLL] Server Result: success=%s, finalized=%s, msg=\"%s\"\n",
                (doc["success"] | false) ? "true" : "false",
                (doc["finalized"] | false) ? "true" : "false", serverMsg);
  if (outBox != nullptr) {
    if (doc.containsKey("box") && !doc["box"].isNull()) {
      outBox->x = doc["box"]["x"] | 0;
      outBox->y = doc["box"]["y"] | 0;
      outBox->w = doc["box"]["w"] | 0;
      outBox->h = doc["box"]["h"] | 0;
      outBox->valid = (outBox->w > 0 && outBox->h > 0);
    } else outBox->valid = false;
  }
  return success;
}

// ============================================================
// ASYNC FACE REQUEST
// ============================================================
struct FaceResult {
  uint32_t session;
  FaceRequestMode mode;
  bool success;
  FaceBox box;
  FaceReply reply;
};
struct FaceJob {
  LocalFaceFrame face;
  uint32_t session;
  FaceRequestMode mode;
  String userId, roomId, authId;
  uint8_t *jpeg;
  size_t length;
};

uint32_t beginFaceSession();
void faceRequestWorker(void *parameter);
bool startFaceRequestAsync(FaceRequestMode mode, uint32_t session, const String &userId,
                           const String &roomId, const String &authId, const uint8_t *jpeg, size_t jpegLen);
bool takeFaceResult(uint32_t session, FaceRequestMode expectedMode, bool &success, FaceBox &box);
bool finishPendingFaceRequest(uint32_t session, FaceRequestMode mode, bool &success, FaceBox &box,
                              uint16_t reticleColor);
void showFaceResultWithLivePreview(const FaceBox &box, uint16_t color);

std::atomic<bool> faceRequestBusy{false};
std::atomic<uint32_t> activeFaceSession{0};
QueueHandle_t faceResults = nullptr;
uint32_t faceSessionCounter = 0;
FaceReply lastFaceReply = {};
uint32_t faceNextAllowedAt = 0;
unsigned faceRateFailures = 0;

bool faceResultsPending() { return faceResults && uxQueueMessagesWaiting(faceResults) > 0; }

uint32_t beginFaceSession() {
  if (!faceResults) faceResults = xQueueCreate(1, sizeof(FaceResult));
  if (++faceSessionCounter == 0) ++faceSessionCounter;
  activeFaceSession.store(faceSessionCounter);
  if (faceResults) xQueueReset(faceResults);
  lastFaceReply = FaceReply{};
  return faceSessionCounter;
}

void faceRequestWorker(void *parameter) {
  FaceJob *job = static_cast<FaceJob *>(parameter);
  FaceResult result = {};
  result.session = job->session;
  result.mode = job->mode;
  result.reply.acceptedSamples = -1;
  result.reply.requiredSamples = -1;
  Serial.printf("[FACE] Upload starting; MJPEG remains live; heap=%u largest=%u\n",
                ESP.getFreeHeap(), ESP.getMaxAllocHeap());
  if (activeFaceSession.load() == job->session) {
    if (job->mode == FACE_REQUEST_VERIFY)
      result.success = postFaceVerify(job->face, job->userId, job->roomId, job->authId, job->jpeg, job->length,
                                     &result.box, &result.reply);
    else if (job->mode == FACE_REQUEST_ENROLL)
      result.success = postFaceEnroll(job->face, job->userId, job->jpeg, job->length, &result.box, &result.reply);
  }
  free(job->jpeg);
  delete job;
  if (activeFaceSession.load() == result.session && faceResults)
    xQueueOverwrite(faceResults, &result);
  faceRequestBusy.store(false);
  vTaskDelete(nullptr);
}

bool hasJpegMarkers(const uint8_t *jpeg, size_t jpegLen) {
  return jpeg && jpegLen >= 4 && jpeg[0] == 0xFF && jpeg[1] == 0xD8 &&
         jpeg[jpegLen - 2] == 0xFF && jpeg[jpegLen - 1] == 0xD9;
}

bool startFaceRequestAsync(FaceRequestMode mode, uint32_t session, const String &userId,
                           const String &roomId, const String &authId, const uint8_t *jpeg, size_t jpegLen) {
  if (!faceResults || faceResultsPending() || !hasJpegMarkers(jpeg, jpegLen) ||
      (faceNextAllowedAt && static_cast<int32_t>(millis() - faceNextAllowedAt) < 0)) return false;
  bool expected = false;
  if (!faceRequestBusy.compare_exchange_strong(expected, true)) return false;
  FaceJob *job = new (std::nothrow) FaceJob;
  uint8_t *copy = allocateFrameMemory(jpegLen);
  if (!job || !copy) {
    delete job;
    free(copy);
    faceRequestBusy.store(false);
    faceNextAllowedAt = millis() + 3000;
    snprintf(lastFaceReply.message, sizeof(lastFaceReply.message), "Low memory; upload will retry");
    Serial.println("[FACE] Not enough heap for upload copy");
    return false;
  }
  memcpy(copy, jpeg, jpegLen);
  job->session = session;
  job->mode = mode;
  job->userId = userId;
  job->roomId = roomId;
  job->authId = authId;
  job->jpeg = copy;
  job->length = jpegLen;
  job->face = jpegLocalFace; // Snapshot before preview advances.
  // Leave room for TLS/network allocations; do not sacrifice the live preview.
  if (ESP.getFreeHeap() < 64000 || ESP.getMaxAllocHeap() < 32000) {
    free(copy); delete job;
    faceRequestBusy.store(false);
    faceNextAllowedAt = millis() + 3000;
    snprintf(lastFaceReply.message, sizeof(lastFaceReply.message), "Low memory; upload will retry");
    Serial.printf("[FACE] Upload deferred: heap=%u largest=%u; preview remains live\n",
                  ESP.getFreeHeap(), ESP.getMaxAllocHeap());
    return false;
  }
  if (xTaskCreate(faceRequestWorker, "faceHttp", 16384, job, 1, nullptr) != pdPASS) {
    free(copy);
    delete job;
    faceRequestBusy.store(false);
    faceNextAllowedAt = millis() + 3000;
    snprintf(lastFaceReply.message, sizeof(lastFaceReply.message), "Upload task unavailable; retrying");
    return false;
  }
  return true;
}

bool takeFaceResult(uint32_t session, FaceRequestMode expectedMode, bool &success, FaceBox &box) {
  if (!faceResults) return false;
  FaceResult result;
  if (xQueueReceive(faceResults, &result, 0) != pdTRUE) return false;
  if (result.session != session || result.mode != expectedMode) return false;
  success = result.success;
  if (success) { uiFaceComplete = true; uiWorkflowError = false; uiDrawWorkflowBar(); }
  box = result.box;
  lastFaceReply = result.reply;
  const uint32_t now = millis();
  if (result.reply.httpStatus == 429) {
    faceRateFailures = min(faceRateFailures + 1, 4U);
    uint32_t wait = result.reply.retryAfterMs;
    if (!wait) wait = min(5000U << (faceRateFailures - 1), 30000U);
    faceNextAllowedAt = now + wait;
    Serial.printf("[FACE] Rate-limit cooldown: %lu ms\n", wait);
  } else if (result.reply.httpStatus <= 0 || result.reply.httpStatus >= 500) {
    faceNextAllowedAt = now + 3000;
  } else {
    faceRateFailures = 0;
    faceNextAllowedAt = success ? 0 : now + FACE_REQUEST_INTERVAL_MS;
  }
  return true;
}

bool finishPendingFaceRequest(uint32_t session, FaceRequestMode mode, bool &success, FaceBox &box,
                              uint16_t reticleColor) {
  const uint32_t start = millis();
  uint32_t lastStatus = 0;
  while (millis() - start < FACE_UPLOAD_TIMEOUT_MS + 15000UL) {
    if (takeFaceResult(session, mode, success, box)) {
      showFaceResultWithLivePreview(box, reticleColor);
      return true;
    }
    if (!faceRequestBusy.load()) break;
    const size_t length = fetchJpegFrame();
    if (length) {
      if (displayJpegOnTFT(jpegBuffer, length)) {
        drawFaceReticle(reticleColor);
        if (box.valid) drawCameraFaceBox(box, reticleColor);
      }
    }
    if (millis() - lastStatus >= 250) {
      tftShowStatus("Image capturing...", "Sending image; preview active", COLOR_CYAN);
      lastStatus = millis();
    }
    delay(20);
  }
  if (takeFaceResult(session, mode, success, box)) {
    showFaceResultWithLivePreview(box, reticleColor);
    return true;
  }
  if (faceRequestBusy.load()) Serial.println("[FACE] Last request still pending; next upload waits.");
  return false;
}

// ============================================================
// ENROLLMENT RECORDS
// ============================================================
void drawCaptureCountdown(uint8_t seconds) {
  if (seconds == countdownOverlayValue) return;
  countdownOverlayValue = seconds;
  if (!seconds || !countdownMask.getBuffer()) return;
  countdownMask.fillScreen(0);
  countdownMask.setFont(&FreeSansBold24pt7b);
  countdownMask.setTextSize(2);
  countdownMask.setTextColor(1); // Transparent glyph mask, no background color.
  char digit[2] = {static_cast<char>('0' + seconds), 0};
  int16_t bx = 0, by = 0;
  uint16_t bw = 0, bh = 0;
  countdownMask.getTextBounds(digit, 0, 0, &bx, &by, &bw, &bh);
  countdownMask.setCursor((countdownMask.width() - bw) / 2 - bx,
                          (countdownMask.height() - bh) / 2 - by);
  countdownMask.print(digit);
}

void showFaceResultWithLivePreview(const FaceBox &box, uint16_t color) {
  drawCaptureCountdown(0);
  const uint32_t started = millis();
  const bool uploaded = lastFaceReply.uploadComplete;
  tftShowStatus(uploaded ? "Image captured" : "Image upload failed",
      String(lastFaceReply.message).substring(0, 37), uploaded ? COLOR_GREEN : COLOR_YELLOW);
  while (millis() - started < CAPTURE_RESULT_SHOW_MS) {
    const size_t length = fetchJpegFrame();
    if (length && displayJpegOnTFT(jpegBuffer, length)) {
      drawFaceReticle(color);
      if (box.valid) drawCameraFaceBox(box, color);
    }
    uiDelay(5);
  }
}

// Returns 4..1 during alignment and 0 at/after the deadline.
uint8_t alignmentSecondsRemaining(uint32_t now, uint32_t startedAt) {
  const uint32_t elapsed = now - startedAt;
  return elapsed >= FACE_ALIGNMENT_MS ? 0 :
      static_cast<uint8_t>((FACE_ALIGNMENT_MS - elapsed + 999) / 1000);
}

bool runLiveFaceSession(FaceRequestMode mode, const String &userId, const String &roomId, const String &authId) {
  const uint32_t session = beginFaceSession();
  const bool enrolling = mode == FACE_REQUEST_ENROLL;
  const uint32_t started = millis();
  const uint32_t duration = enrolling ? ENROLL_MAX_TIME_MS : LIVE_VIEW_TIME_MS;
  uint32_t lastProgress = started, lastStatus = 0, alignmentStarted = 0;
  uint32_t lastLiveAt = 0, lastLocalAt = 0;
  bool detectorUnavailable = false;
  bool localSuitable = false;
  bool aligning = false, haveLive = false, completed = false;
  int attempts = 0, accepted = 0, required = 0;
  FaceBox box = {0, 0, 0, 0, false};
  FaceBox localBox = {0, 0, 0, 0, false};
  uint16_t reticle = enrolling ? COLOR_YELLOW : COLOR_CYAN;
  String previousTop, previousBottom;
  tftShowStatus("Connecting live preview...", "Align your face with the guide", COLOR_CYAN);
  while (millis() - started < duration && !completed) {
    bool success = false;
    FaceBox resultBox = {0, 0, 0, 0, false};
    if (takeFaceResult(session, mode, success, resultBox)) {
      completed = success;
      box = resultBox;
      reticle = completed ? COLOR_GREEN : (enrolling ? COLOR_YELLOW : COLOR_RED);
      if (lastFaceReply.sampleAccepted && lastFaceReply.acceptedSamples > accepted) {
        accepted = lastFaceReply.acceptedSamples;
        required = lastFaceReply.requiredSamples;
        lastProgress = millis();
      }
      showFaceResultWithLivePreview(box, reticle);
      aligning = false;
      previousTop = previousBottom = "";
      if (completed) break;
    }
    const size_t length = fetchJpegFrame();
    bool validFrame = length && hasJpegMarkers(jpegBuffer, length);
    if (validFrame) validFrame = displayJpegOnTFT(jpegBuffer, length);
    const uint32_t now = millis();
    bool suitableFrame = false;
    uint32_t frameCapturedAt = jpegFetchedAt;
    if (validFrame) {
      lastLiveAt = jpegFetchedAt;
      haveLive = true;
      const LocalFaceFrame &f = jpegLocalFace;
      if (f.count == -2 || !f.metadataSeen) detectorUnavailable = true;
      if (f.count >= 0) {
        detectorUnavailable = false;
        frameCapturedAt = jpegFetchedAt - f.ageMs;
        const bool current = now - frameCapturedAt <= 3000;
        const int cx = f.x + f.w / 2, cy = f.y + f.h / 2;
        suitableFrame = current && f.count == 1 && f.score >= 30 &&
            f.w >= 50 && f.h >= 55 && cx >= 95 && cx <= 225 && cy >= 55 && cy <= 185;
        localSuitable = suitableFrame;
        lastLocalAt = now;
        localBox = {f.x, f.y, f.w, f.h, f.count == 1};
        if (!suitableFrame) aligning = false;
      }
      // Local box is immediate; server recognition result still decides access.
      drawFaceReticle(localSuitable ? COLOR_GREEN : reticle);
      if (localBox.valid && now - lastLocalAt <= 3000)
        drawCameraFaceBox(localBox, localSuitable ? COLOR_GREEN : COLOR_YELLOW);
    }
    if (lastLocalAt && now - lastLocalAt > 5500) { localSuitable = false; aligning = false; }
    if (WiFi.status() != WL_CONNECTED) {
      aligning = false;
      tftShowStatus("Wi-Fi disconnected", "Face check needs a connection", COLOR_YELLOW);
      break; // Local fan/button/scanner continue; access rules are unchanged.
    }
    if (enrolling && now - lastProgress >= ENROLL_NO_PROGRESS_MS && !faceRequestBusy.load()) break;
    const bool fresh = haveLive && now - lastLiveAt <= FACE_FRAME_FRESH_MS;
    const bool coolingDown = faceNextAllowedAt && static_cast<int32_t>(now - faceNextAllowedAt) < 0;
    const bool busy = faceRequestBusy.load() || faceResultsPending();
    const bool attemptsLeft = enrolling || attempts < 8;
    String top, bottom;
    uint8_t countdown = 0;
    if (busy) {
      aligning = false;
      top = "Image capturing...";
      bottom = "Sending image; live preview active";
    } else if (!fresh) {
      aligning = false;
      top = "Waiting for live video...";
      bottom = "Countdown starts when video returns";
    } else if (coolingDown) {
      aligning = false;
      top = lastFaceReply.message[0] ? String(lastFaceReply.message) : "Preparing next capture";
      bottom = "Next countdown in " + String((faceNextAllowedAt - now + 999) / 1000) + " s";
    } else if (!attemptsLeft) {
      top = "No face match";
      bottom = "Maximum attempts reached";
      break;
    } else {
      // Timer starts with a locally detected suitable face, not just any JPEG.
      if (!localSuitable) {
        aligning = false;
        top = "Align your face";
        bottom = detectorUnavailable ? "Camera detector not ready" : "Waiting for local face detection";
      }
      if (!aligning && suitableFrame) { aligning = true; alignmentStarted = now; }
      if (aligning) {
        countdown = enrolling ? alignmentSecondsRemaining(now, alignmentStarted) : 0;
        top = countdown ? "Align your face" : "Image capturing...";
        bottom = enrolling && required > 0 ? "Accepted " + String(accepted) + "/" + String(required)
                                           : "Look at the camera; hold still";
        // Never upload the cached frame from before the countdown ended.
        const bool afterDeadline = !enrolling || static_cast<int32_t>(frameCapturedAt - (alignmentStarted + FACE_ALIGNMENT_MS)) >= 0;
        if (countdown == 0 && suitableFrame && afterDeadline &&
            startFaceRequestAsync(mode, session, userId, roomId, authId, jpegBuffer, length)) {
          ++attempts;
          aligning = false;
          reticle = enrolling ? COLOR_YELLOW : COLOR_CYAN;
          top = "Image capturing...";
          bottom = "Sending image; live preview active";
          Serial.printf("[CAPTURE] Attempt %d: fresh locally detected JPEG queued\n", attempts);
        }
      } else {
        if (!top.length()) top = "Align your face";
        if (!bottom.length()) bottom = detectorUnavailable ? "Camera detector not ready" : "Waiting for local face detection";
      }
    }
    drawCaptureCountdown(aligning ? countdown : 0);
    if ((top != previousTop || bottom != previousBottom) && now - lastStatus >= 100) {
      tftShowStatus(top.substring(0, 37), bottom.substring(0, 37), COLOR_CYAN);
      previousTop = top; previousBottom = bottom; lastStatus = now;
    }
    uiDelay(5);
  }
  drawCaptureCountdown(0);
  if (!completed && (faceRequestBusy.load() || faceResultsPending()))
    finishPendingFaceRequest(session, mode, completed, box, reticle);
  activeFaceSession.store(0);
  if (completed) { uiFaceComplete = true; uiStage = UI_STAGE_ACCESS; }
  return completed;
}

String completedEnrollmentIdentity(const String &userId) {
  return normalizeServerUrl(activeServerUrl) + "\n" + String(ROOM_ID) + "\n" + userId;
}

bool hasCompletedEnrollment(const String &userId, int fingerId = 0) {
  if (!fingerprintReady || userId.length() == 0 || fingerId < 0 ||
      fingerId > finger.capacity) return false;
  Preferences prefs;
  if (!prefs.begin("ls_enroll", true)) return false;
  const String identity = completedEnrollmentIdentity(userId);
  const int firstId = fingerId > 0 ? fingerId : 1;
  const int lastId = fingerId > 0 ? fingerId : finger.capacity;
  bool completed = false;
  for (int id = firstId; id <= lastId; id++) {
    const String key = "f" + String(id);
    if (prefs.getString(key.c_str(), "") == identity &&
        finger.loadModel(id) == FINGERPRINT_OK) { completed = true; break; }
  }
  prefs.end();
  return completed;
}

void clearCompletedEnrollment(int fingerId) {
  Preferences prefs;
  if (!prefs.begin("ls_enroll", false)) {
    Serial.println("ERROR: Cannot clear previous enrollment record.");
    return;
  }
  const String key = "f" + String(fingerId);
  prefs.putString(key.c_str(), "");
  const String pending = "p" + String(fingerId);
  const String linked = "l" + String(fingerId);
  prefs.remove(pending.c_str());
  prefs.remove(linked.c_str());
  const String replacing = "r" + String(fingerId);
  prefs.remove(replacing.c_str());
  prefs.end();
}

void rememberCompletedEnrollment(const String &userId, int fingerId) {
  if (fingerId < 1 || fingerId > finger.capacity || userId.length() == 0) return;
  Preferences prefs;
  if (!prefs.begin("ls_enroll", false)) {
    Serial.println("ERROR: Cannot save completed enrollment record.");
    return;
  }
  const String key = "f" + String(fingerId);
  const String identity = completedEnrollmentIdentity(userId);
  const size_t written = prefs.putString(key.c_str(), identity);
  if (written == identity.length()) {
    const String pending = "p" + String(fingerId);
    const String linked = "l" + String(fingerId);
    prefs.remove(pending.c_str());
    prefs.remove(linked.c_str());
    const String replacing = "r" + String(fingerId);
    prefs.remove(replacing.c_str());
  }
  prefs.end();
  if (written != identity.length())
    Serial.println("ERROR: Enrollment completed, but completion record was not saved.");
}

bool cleanupPending = true;
uint32_t lastCleanupAttempt = 0;
// RAM backup only if NVS write fails; retry persistence each cleanup.
std::vector<int> volatileCleanupSlots;
constexpr uint8_t CLEANUP_STAGED = 1, CLEANUP_DELETE = 2;
bool markSlotForCleanup(int id, bool staged = false);
bool slotCleanupMarked(int id) {
  Preferences prefs;
  for (int pending : volatileCleanupSlots) if (pending == id) return true;
  if (!prefs.begin("ls_cleanup", false)) return true; // fail closed if flash cannot be read
  const String key = "d" + String(id);
  const bool marked = prefs.isKey(key.c_str());
  prefs.end(); return marked;
}
bool markSlotForCleanup(int id, bool staged) {
  if (id < 1 || id > finger.capacity) return false;
  Preferences prefs;
  bool ok = false;
  if (prefs.begin("ls_cleanup", false)) {
    const String key = "d" + String(id);
    ok = prefs.putUChar(key.c_str(), staged ? CLEANUP_STAGED : CLEANUP_DELETE) > 0;
    prefs.end();
  }
  cleanupPending = true;
  if (!ok && !staged) {
    bool found = false;
    for (int pending : volatileCleanupSlots) if (pending == id) found = true;
    if (!found) volatileCleanupSlots.push_back(id);
  }
  return ok;
}
void clearCleanupMark(int id) {
  for (auto it = volatileCleanupSlots.begin(); it != volatileCleanupSlots.end();) {
    if (*it == id) it = volatileCleanupSlots.erase(it); else ++it;
  }
  Preferences prefs;
  if (!prefs.begin("ls_cleanup", false)) { cleanupPending = true; return; }
  const String key = "d" + String(id);
  if (prefs.isKey(key.c_str()) && !prefs.remove(key.c_str())) cleanupPending = true;
  prefs.end();
}
bool slotReadAbsent(int status) {
  return status == FINGERPRINT_BADLOCATION || status == FINGERPRINT_DBRANGEFAIL ||
         status == FINGERPRINT_NOTFOUND;
}
bool discardFingerprintSlot(int id, int maxAttempts = 2) {
  if (!fingerprintReady || id < 1 || id > finger.capacity) return false;
  const bool journaled = markSlotForCleanup(id);
  if (!journaled) Serial.println("[FP-CLEANUP] NVS journal unavailable; will attempt sensor cleanup");
  for (int attempt = 1; attempt <= maxAttempts; ++attempt) {
    const int deleted = finger.deleteModel(id);
    const int first = finger.loadModel(id);
    const int second = finger.loadModel(id);
    if ((deleted == FINGERPRINT_OK && slotReadAbsent(first) && slotReadAbsent(second)) ||
        (first == FINGERPRINT_NOTFOUND && second == FINGERPRINT_NOTFOUND)) {
      clearCompletedEnrollment(id);
      clearCleanupMark(id);
      Serial.printf("[FP-CLEANUP] slot %d deletion/readback verified\n", id);
      return true;
    }
    Serial.printf("[FP-CLEANUP] slot %d pending delete=0x%02X reads=0x%02X/0x%02X\n",
                  id, deleted, first, second);
    if (first == FINGERPRINT_PACKETRECIEVEERR || second == FINGERPRINT_PACKETRECIEVEERR) break;
  }
  cleanupPending = true;
  return false;
}
void retryPendingFingerprintCleanup() {
  if (!cleanupPending || !fingerprintReady || systemState != STATE_IDLE ||
      millis() - lastCleanupAttempt < 10000) return;
  lastCleanupAttempt = millis();
  cleanupPending = false;
  Preferences prefs;
  if (!prefs.begin("ls_cleanup", false)) { cleanupPending = true; return; }
  int pendingId = -1;
  uint8_t cleanupType = CLEANUP_DELETE;
  if (!volatileCleanupSlots.empty()) pendingId = volatileCleanupSlots.front();
  else for (int id = 1; id <= finger.capacity; ++id) {
    const String key = "d" + String(id);
    if (prefs.isKey(key.c_str())) {
      pendingId = id; cleanupType = prefs.getUChar(key.c_str(), CLEANUP_DELETE); break;
    }
  }
  prefs.end();
  if (pendingId > 0) {
    // If power was lost just AFTER completion was persisted, keep the successful template.
    if (cleanupType == CLEANUP_STAGED) {
      Preferences completed;
      if (completed.begin("ls_enroll", false)) {
        const String key = "f" + String(pendingId);
        const bool finalized = completed.getString(key.c_str(), "").length() > 0;
        completed.end();
        if (finalized) { clearCleanupMark(pendingId); cleanupPending = true; return; }
      }
    }
    // Only one cleanup per pass. Never run concurrently with another UART command.
    const bool cleaned = discardFingerprintSlot(pendingId, 1);
    cleanupPending = true;
    if (!cleaned) Serial.println("[FP-CLEANUP] Retry remains pending");
  }
}
int findPendingFingerprint(const String &userId) {
  if (!fingerprintReady || !userId.length()) return -1;
  Preferences prefs;
  if (!prefs.begin("ls_enroll", true)) return -1;
  const String identity = completedEnrollmentIdentity(userId);
  int found = -1;
  for (int id = 1; id <= finger.capacity; ++id) {
    const String key = "p" + String(id);
    if (prefs.getString(key.c_str(), "") == identity && !slotCleanupMarked(id) &&
        finger.loadModel(id) == FINGERPRINT_OK) { found = id; break; }
  }
  prefs.end();
  return found;
}

void rememberPendingFingerprint(const String &userId, int slot) {
  Preferences prefs;
  if (!prefs.begin("ls_enroll", false)) {
    Serial.println("[ENROLL] Cannot save pending fingerprint record");
    return;
  }
  const String key = "p" + String(slot);
  const String identity = completedEnrollmentIdentity(userId);
  if (prefs.putString(key.c_str(), identity) != identity.length())
    Serial.println("[ENROLL] Pending fingerprint record could not be persisted");
  prefs.end();
}

void rememberReplacedFingerprint(int newSlot, const String &oldSlots) {
  Preferences prefs;
  if (!prefs.begin("ls_enroll", false)) {
    Serial.println("[ENROLL] Cannot save replaced fingerprint ID");
    return;
  }
  const String key = "r" + String(newSlot);
  if (prefs.putString(key.c_str(), oldSlots) != oldSlots.length())
    Serial.println("[ENROLL] Replaced fingerprint ID could not be persisted");
  prefs.end();
}

String replacedFingerprintSlots(int newSlot) {
  Preferences prefs;
  if (!prefs.begin("ls_enroll", true)) return "";
  const String key = "r" + String(newSlot);
  const String oldSlots = prefs.getString(key.c_str(), "");
  prefs.end();
  return oldSlots;
}

bool linkFingerprintToBackend(const String &userId, const String &userName,
                              const String &role, int slot) {
  const String identity = completedEnrollmentIdentity(userId);
  const String linkedKey = "l" + String(slot);
  Preferences saved;
  if (saved.begin("ls_enroll", true)) {
    const bool alreadyLinked = saved.getString(linkedKey.c_str(), "") == identity;
    saved.end();
    if (alreadyLinked) return true;
  }
  StaticJsonDocument<384> doc;
  doc["fingerId"] = slot;
  doc["userId"] = userId;
  doc["userName"] = userName;
  doc["role"] = role;
  doc["roomId"] = ROOM_ID;
  String body;
  serializeJson(doc, body);
  int status = 0;
  const String response = httpPostJson("/api/esp32/enrollment-complete", body, &status);
  if (status < 200 || status >= 300) {
    Serial.printf("[ENROLL] Fingerprint link pending; HTTP %d\n", status);
    return false;
  }
  JsonDocument result;
  if (response.length() && deserializeJson(result, response) == DeserializationError::Ok &&
      result["success"].is<bool>() && !result["success"].as<bool>()) return false;
  if (saved.begin("ls_enroll", false)) {
    if (saved.putString(linkedKey.c_str(), identity) != identity.length())
      Serial.println("[ENROLL] Backend link succeeded; local link record could not be saved");
    saved.end();
  }
  return true;
}

UserLookupState classifyLookupTransport(const BackendReply &reply) {
  switch (reply.state) {
    case BACKEND_OFFLINE: return LOOKUP_OFFLINE;
    case BACKEND_TIME_PENDING: return LOOKUP_TIME_PENDING;
    case BACKEND_BUSY: return LOOKUP_BUSY;
    case BACKEND_NOT_READY:
    case BACKEND_TRANSPORT_ERROR: return LOOKUP_TRANSPORT_ERROR;
    default: break;
  }
  if (reply.status == 401 || reply.status == 403) return LOOKUP_AUTH_REJECTED;
  if (reply.status == 429 || reply.status >= 500) return LOOKUP_SERVER_BUSY;
  // A generic 404 is NOT sufficient evidence of an unregistered fingerprint.
  if (reply.status != HTTP_CODE_OK && reply.status != 404) return LOOKUP_INVALID_REPLY;
  return LOOKUP_FOUND; // Candidate JSON response, not yet an identified user.
}

UserLookupState lookupUserByFingerIdDetailed(int fingerId, String &outUserId, String &outUserName,
                                            String &outRole, bool &outFaceEnrolled,
                                            int connectMs, int readMs, uint32_t waitMs,
                                            int &outHttpStatus) {
  outUserId = ""; outUserName = ""; outRole = "user"; outFaceEnrolled = false;
  const BackendReply reply = backendCall("/api/esp32/user-by-finger/" + String(fingerId),
                                        "", false, connectMs, readMs, waitMs, false);
  outHttpStatus = reply.status;
  const UserLookupState transportResult = classifyLookupTransport(reply);
  if (transportResult != LOOKUP_FOUND) return transportResult;
  DynamicJsonDocument doc(512);
  if (deserializeJson(doc, reply.body) != DeserializationError::Ok || !doc["found"].is<bool>())
    return LOOKUP_INVALID_REPLY;
  if (!doc["found"].as<bool>()) return LOOKUP_NOT_FOUND;
  if (reply.status != HTTP_CODE_OK) return LOOKUP_INVALID_REPLY;
  outUserId = doc["userId"] | "";
  if (!outUserId.length()) return LOOKUP_INVALID_REPLY;
  outUserName = doc["userName"] | "";
  outRole = doc["role"] | "user";
  outFaceEnrolled = doc["faceEnrolled"] | false;
  if (!outFaceEnrolled && hasCompletedEnrollment(outUserId, fingerId)) outFaceEnrolled = true;
  return LOOKUP_FOUND;
}

bool getUserByFingerId(int fingerId, String &outUserId, String &outUserName, String &outRole,
                       bool &outFaceEnrolled) {
  int status = 0;
  return lookupUserByFingerIdDetailed(fingerId, outUserId, outUserName, outRole, outFaceEnrolled,
                                      10000, 15000, BACKEND_FOREGROUND_LOCK_MS, status) == LOOKUP_FOUND;
}

bool getUserByFingerId(int fingerId, String &outUserId, String &outUserName, String &outRole) {
  bool dummyFace = false;
  return getUserByFingerId(fingerId, outUserId, outUserName, outRole, dummyFace);
}

bool getUserByFingerId(int fingerId, String &outUserId, String &outUserName) {
  String dummyRole = "user";
  bool dummyFace = false;
  return getUserByFingerId(fingerId, outUserId, outUserName, dummyRole, dummyFace);
}

String notifyFingerprintVerified(const String &userId, int fingerId, BackendReply &reply) {
  StaticJsonDocument<256> doc;
  doc["roomId"] = ROOM_ID;
  doc["userId"] = userId;
  doc["fingerId"] = fingerId;
  String body;
  serializeJson(doc, body);
  reply = backendCall("/api/esp32/fingerprint-verified", body, true,
                      BACKEND_CONNECT_MS, BACKEND_READ_MS, BACKEND_FOREGROUND_LOCK_MS, false);
  if (reply.state != BACKEND_RESPONSE || reply.status < 200 || reply.status >= 300 ||
      reply.body.length() == 0) return "";
  StaticJsonDocument<384> result;
  if (deserializeJson(result, reply.body) != DeserializationError::Ok ||
      !result["success"].is<bool>() || !result["success"].as<bool>()) return "";
  return result["authId"] | "";
}

void clearPendingFaceAuth(const String &authId) {
  if (!authId.length()) return;
  StaticJsonDocument<128> doc;
  doc["authId"] = authId;
  String body;
  serializeJson(doc, body);
  int status = 0;
  httpPostJson(String("/api/esp32/clear-pending/") + ROOM_ID, body, &status, 2500, 4000);
  if (status < 200 || status >= 300)
    Serial.printf("[AUTH] Pending session clear not confirmed HTTP=%d\n", status);
}

void openDoor() {
  if (!requestDoorAccess()) {
    tftShowFullScreen("DOOR ERROR", "Controller unavailable", COLOR_RED);
    return;
  }
  uiStage = UI_STAGE_ACCESS;
  uiAccessComplete = true;
  uiPrintSkipped = !uiPrintComplete;
  uiFaceSkipped = !uiFaceComplete;
  tftShowFullScreen("ACCESS GRANTED", "Door opening", COLOR_GREEN);
  tftShowStatus("Door unlocked", "Access grant: 5 seconds", COLOR_GREEN);
  // The door worker owns the full RELAY_OPEN_MS pulse. Keep the feedback visible
  // briefly, then let the reader return to standby while the door remains open.
  uiDelay(700);
}

void reportDoorClosedIfPending() {
  if (WiFi.status() != WL_CONNECTED || backgroundBackendDeferred() || !takeDoorClosedReport()) return;
  StaticJsonDocument<128> doc;
  doc["roomId"] = ROOM_ID;
  String body;
  serializeJson(doc, body);
  const BackendReply reply = backendCall("/api/esp32/door-closed", body, true,
                                         BACKEND_CONNECT_MS, BACKEND_READ_MS, 0, true);
  if (reply.state != BACKEND_RESPONSE || reply.status < 200 || reply.status >= 300) {
    portENTER_CRITICAL(&doorStateMux);
    if (!doorRelayUnlocked) doorClosedReportPending = true;
    portEXIT_CRITICAL(&doorStateMux);
  }
}

void resetHeartbeatSchedule() {
  lastHeartbeat = 0;
  heartbeatScheduled = false;
  heartbeatFailureCount = 0;
}

void sendHeartbeat() {
  if (WiFi.status() != WL_CONNECTED || !bootComplete.load() || backgroundBackendDeferred()) return;
  ensureDeviceTimeSync();
  if (epochMs() == 0) return; // no fake HTTP 0 failure while clock is not ready
  const uint32_t now = millis();
  if (heartbeatScheduled && static_cast<int32_t>(now - heartbeatNextAt) < 0) return;
  StaticJsonDocument<320> doc;
  doc["roomId"] = ROOM_ID;
  doc["deviceId"] = "ESP32-" + String(ROOM_ID);
  doc["rssi"] = WiFi.RSSI();
  doc["freeHeap"] = ESP.getFreeHeap();
  doc["uptime"] = millis() / 1000;
  String body;
  serializeJson(doc, body);
  const BackendReply reply = backendCall("/api/esp32/heartbeat", body, true,
                                         BACKEND_CONNECT_MS, BACKEND_READ_MS, 0, true);
  if (reply.state == BACKEND_BUSY || reply.state == BACKEND_TIME_PENDING ||
      reply.state == BACKEND_OFFLINE) return; // not an attempted HTTP transmission
  const uint32_t completedAt = millis();
  heartbeatScheduled = true;
  if (reply.state == BACKEND_RESPONSE && reply.status >= 200 && reply.status < 300) {
    lastHeartbeat = completedAt;
    heartbeatFailureCount = 0;
    heartbeatNextAt = completedAt + HEARTBEAT_INTERVAL_MS;
    Serial.printf("[HEARTBEAT] OK HTTP=%d elapsed=%lu ms uptime=%lu ms\n",
                  reply.status, reply.elapsedMs, (unsigned long)completedAt);
  } else {
    heartbeatFailureCount = min(static_cast<uint8_t>(4), static_cast<uint8_t>(heartbeatFailureCount + 1));
    uint32_t backoff = HEARTBEAT_RETRY_MIN_MS << (heartbeatFailureCount - 1);
    if (backoff > HEARTBEAT_RETRY_MAX_MS) backoff = HEARTBEAT_RETRY_MAX_MS;
    if (reply.retryAfterMs > backoff) backoff = reply.retryAfterMs;
    heartbeatNextAt = completedAt + backoff;
    Serial.printf("[HEARTBEAT] Failed HTTP=%d state=%d; retry in %lu s uptime=%lu ms\n",
                  reply.status, (int)reply.state, (unsigned long)(backoff / 1000UL),
                  (unsigned long)completedAt);
  }
}

String getFingerprintErrorString(int p) {
  switch (p) {
  case FINGERPRINT_OK: return "OK";
  case FINGERPRINT_PACKETRECIEVEERR: return "Communication error";
  case FINGERPRINT_NOFINGER: return "No finger detected";
  case FINGERPRINT_IMAGEFAIL: return "Fingerprint imaging failed";
  case FINGERPRINT_IMAGEMESS: return "Image too messy";
  case FINGERPRINT_FEATUREFAIL: return "Fingerprint features not found";
  case FINGERPRINT_NOMATCH: return "Fingerprint does not match";
  case FINGERPRINT_NOTFOUND: return "Fingerprint not found";
  case FINGERPRINT_ENROLLMISMATCH: return "Fingerprints mismatch";
  case FINGERPRINT_BADLOCATION: return "Invalid storage location";
  case FINGERPRINT_INVALIDIMAGE: return "Invalid fingerprint image";
  case FINGERPRINT_FLASHERR: return "Fingerprint flash error";
  default: return "Fingerprint error 0x" + String(p, HEX);
  }
}

void reportEnrollmentFailure(const String &userId, const String &userName, int errorCode,
                             const String &stage) {
  StaticJsonDocument<512> doc;
  doc["userId"] = userId;
  doc["userName"] = userName;
  doc["error"] = getFingerprintErrorString(errorCode);
  doc["details"] = "Code " + String(errorCode) + " at " + stage;
  String body;
  serializeJson(doc, body);
  httpPostJson("/api/esp32/enrollment-failed", body);
}

void reportFaceEnrollmentFailure(const String &userId, int fingerId, const String &message) {
  StaticJsonDocument<256> doc;
  doc["userId"] = userId;
  doc["fingerId"] = fingerId;
  doc["message"] = message;
  String body;
  serializeJson(doc, body);
  httpPostJson("/api/esp32/face-enrollment-failed", body, nullptr, 1200, 1800);
}

void reportFaceEnrollmentStarted(const String &userId, int fingerId) {
  StaticJsonDocument<192> doc;
  doc["userId"] = userId;
  doc["fingerId"] = fingerId;
  String body;
  serializeJson(doc, body);
  httpPostJson("/api/esp32/face-enrollment-started", body, nullptr, 1200, 1800);
}

bool runFaceRegistrationOnly(const String &userId, const String &userName,
                             const String &role = "user", int fingerId = 0) {
  uiEnrollment = true;
  uiStage = UI_STAGE_FACE;
  bool completed = false;
  if (!markSlotForCleanup(fingerId, true)) {
    discardFingerprintSlot(fingerId);
    tftShowFullScreen("ENROLL FAILED", "Cleanup journal unavailable", COLOR_RED);
    return false;
  }
  reportFaceEnrollmentStarted(userId, fingerId);
  {
    FaceFingerprintPause pause;
    tftShowFullScreen("ENROLL STEP 2/2", "Waking camera...", COLOR_CYAN);
    if (!startCamera()) {
      stopCamera();
      tftShowFullScreen("CAMERA ERROR", "Unable to wake camera", COLOR_RED);
    } else {
      prepareCameraScreen("FACE REGISTRATION", userName);
      completed = runLiveFaceSession(FACE_REQUEST_ENROLL, userId, "", "");
      stopCamera();
    }
  }
  if (completed) {
    rememberCompletedEnrollment(userId, fingerId);
    clearCleanupMark(fingerId);
    uiStage = UI_STAGE_ACCESS; uiAccessComplete = true;
    tftShowFullScreen(role.equalsIgnoreCase("admin") ? "ADMIN ENROLLED" : "USER ENROLLED",
                      userName, COLOR_GREEN);
    tftShowStatus("Enrollment completed", "All samples finalized", COLOR_GREEN);
  } else {
    // Keep the fingerprint linked so the user can retry face enrollment by
    // scanning it again. Access remains blocked until backend face approval.
    reportFaceEnrollmentFailure(userId, fingerId, "Face capture did not complete; scan the saved fingerprint to retry.");
    clearCleanupMark(fingerId);
    tftShowFullScreen("FACE ENROLL FAILED", "Fingerprint saved", COLOR_YELLOW);
    tftShowStatus("Face enrollment unsuccessful", "Scan finger to retry", COLOR_YELLOW);
  }
  uiDelay(700);
  return completed;
}

bool waitForEnrollmentFingerLift() {
  const uint32_t started = millis();
  while (millis() - started < FP_LIFT_WAIT_MS) {
    if (finger.getImage() == FINGERPRINT_NOFINGER) return true;
    uiDelay(70);
  }
  Serial.println("[ENROLL] Timed out waiting for finger removal");
  return false;
}

bool captureEnrollmentImage(uint8_t buffer, const String &prompt,
                            const String &progress, int &error) {
  for (int attempt = 1; attempt <= 4; ++attempt) {
    tftShowStatus(prompt, progress, COLOR_YELLOW);
    keepFingerprintLightOn(true);
    const uint32_t started = millis();
    int image = FINGERPRINT_NOFINGER;
    while (millis() - started < FP_ENROLL_WAIT_MS) {
      image = finger.getImage();
      if (image == FINGERPRINT_OK) break;
      uiDelay(70);
    }
    if (image != FINGERPRINT_OK) {
      error = image == FINGERPRINT_NOFINGER ? FINGERPRINT_TIMEOUT : image;
      Serial.printf("[ENROLL] Image wait failed: %s\n", getFingerprintErrorString(error).c_str());
      return false;
    }
    uiDelay(100);
    error = finger.image2Tz(buffer);
    tftShowStatus("Lift finger...", progress, COLOR_CYAN);
    if (!waitForEnrollmentFingerLift()) {
      error = FINGERPRINT_TIMEOUT;
      return false;
    }
    keepFingerprintLightOn(true);
    if (error == FINGERPRINT_OK) return true;
    Serial.printf("[ENROLL] Capture attempt %d failed: %s (0x%02X)\n",
                  attempt, getFingerprintErrorString(error).c_str(), error);
    tftShowStatus("Scan unclear - retry", progress, COLOR_YELLOW);
    uiDelay(250);
  }
  return false;
}

// A search uses the freshly captured feature buffer, before creating a new model.
// A weak or failed sensor response is not permission to delete an old template.
bool findExistingEnrollment(uint8_t buffer, int &existingSlot, int &error) {
  error = finger.fingerSearch(buffer);
  if (error == FINGERPRINT_NOTFOUND) { existingSlot = -1; return true; }
  if (error != FINGERPRINT_OK) return false;
  if (finger.confidence < 40 || finger.fingerID < 1 || finger.fingerID > finger.capacity) {
    error = FINGERPRINT_NOMATCH;
    return false;
  }
  existingSlot = finger.fingerID;
  Serial.printf("[ENROLL] Existing sensor slot %d, confidence %d\n",
                existingSlot, finger.confidence);
  return true;
}

// Stop before deleting an ID assigned to another user, or if the server cannot
// tell us whether it is assigned. An explicitly unlinked slot may be replaced.
bool mayReplaceEnrollmentSlot(int oldSlot, const String &userId) {
  const String response = httpGet("/api/esp32/user-by-finger/" + String(oldSlot));
  if (response.length() == 0) return false;
  DynamicJsonDocument doc(512);
  if (deserializeJson(doc, response) != DeserializationError::Ok ||
      !doc["found"].is<bool>()) return false;
  if (!doc["found"].as<bool>()) return true;
  const String owner = doc["userId"] | "";
  return owner.length() > 0 && owner == userId;
}

// Adafruit's loadModel() loads the saved model into buffer 1. Capture a fresh
// sample into buffer 2 and use the sensor's Match (0x03) command to compare
// these two buffers without searching all saved IDs (which may find the old ID).
bool matchEnrollmentBuffers(int &error, uint16_t &score) {
  uint8_t command[] = {0x03};
  Adafruit_Fingerprint_Packet request(FINGERPRINT_COMMANDPACKET, 1, command);
  finger.writeStructuredPacket(request);
  uint8_t replyData[] = {0, 0, 0};
  Adafruit_Fingerprint_Packet reply(FINGERPRINT_ACKPACKET, 3, replyData);
  if (finger.getStructuredPacket(&reply) != FINGERPRINT_OK ||
      reply.type != FINGERPRINT_ACKPACKET) {
    error = FINGERPRINT_PACKETRECIEVEERR;
    return false;
  }
  error = reply.data[0];
  if (error != FINGERPRINT_OK || reply.length < 5) return false;
  score = (static_cast<uint16_t>(reply.data[1]) << 8) | reply.data[2];
  if (score < 40) { error = FINGERPRINT_NOMATCH; return false; }
  return true;
}

// Compare the new model (buffer 2) with each occupied old slot (loaded into
// buffer 1). A whole-database search only returns one ID and misses duplicates.
bool findAllExistingEnrollmentSlots(int newSlot, int firstMatch,
                                    const String &userId, String &matches, int &error) {
  bool firstMatchConfirmed = false;
  for (int id = 1; id <= finger.capacity; ++id) {
    if (id == newSlot) continue;
    error = finger.loadModel(id);
    if (error == FINGERPRINT_BADLOCATION || error == FINGERPRINT_DBRANGEFAIL ||
        error == FINGERPRINT_NOTFOUND) continue;
    if (error != FINGERPRINT_OK) return false;
    uint16_t score = 0;
    if (!matchEnrollmentBuffers(error, score)) {
      if (error == FINGERPRINT_NOMATCH) continue;
      return false;
    }
    if (!mayReplaceEnrollmentSlot(id, userId)) {
      Serial.printf("[ENROLL] Matched slot %d has another/unknown owner\n", id);
      error = FINGERPRINT_ENROLLMISMATCH;
      return false;
    }
    if (id == firstMatch) firstMatchConfirmed = true;
    if (matches.length()) matches += ",";
    matches += String(id);
    Serial.printf("[ENROLL] Duplicate sensor slot %d, score %u\n", id, score);
  }
  if (firstMatch > 0 && !firstMatchConfirmed) {
    error = FINGERPRINT_ENROLLMISMATCH;
    return false;
  }
  return true;
}

bool verifyReplacementSlot(int slot, const String &prompt,
                           const String &progress, int &error) {
  for (int attempt = 1; attempt <= 3; ++attempt) {
    error = finger.loadModel(slot);
    if (error != FINGERPRINT_OK) return false;
    if (!captureEnrollmentImage(2, prompt, progress, error)) return false;
    uint16_t score = 0;
    if (matchEnrollmentBuffers(error, score)) {
      Serial.printf("[ENROLL] Verified new slot %d against sensor, score %u\n", slot, score);
      return true;
    }
    Serial.printf("[ENROLL] New-slot check %d failed: 0x%02X\n", attempt, error);
    if (error == FINGERPRINT_PACKETRECIEVEERR) return false;
    tftShowStatus("Wrong or unclear finger", "Try SAME finger again", COLOR_YELLOW);
    uiDelay(450);
  }
  return false;
}

bool verifyEnrollmentSlot(int slot, const String &prompt,
                          const String &progress, int &error) {
  for (int attempt = 1; attempt <= 3; ++attempt) {
    if (!captureEnrollmentImage(1, prompt, progress, error)) return false;
    error = finger.fingerSearch();
    if (error == FINGERPRINT_OK && finger.fingerID == slot && finger.confidence >= 40) {
      Serial.printf("[ENROLL] Verified slot %d, confidence %d\n", slot, finger.confidence);
      return true;
    }
    Serial.printf("[ENROLL] Slot check %d: result 0x%02X, ID %d, confidence %d; expected %d\n",
                  attempt, error, finger.fingerID, finger.confidence, slot);
    if (error == FINGERPRINT_OK) error = FINGERPRINT_NOMATCH;
    tftShowStatus("Wrong or unclear finger", "Try SAME finger again", COLOR_YELLOW);
    uiDelay(450);
  }
  return false;
}

bool runEnrollmentSequence(const String &userId, const String &userName,
                           const String &role = "user") {
  if (!fingerprintReady) return false;
  uiBeginWorkflow(true);
  const int pendingSlot = findPendingFingerprint(userId);
  if (pendingSlot > 0) {
    if (!markSlotForCleanup(pendingSlot, true)) {
      tftShowFullScreen("ENROLL FAILED", "Cleanup journal unavailable", COLOR_RED); return false;
    }
    Serial.printf("[ENROLL] Rechecking saved fingerprint slot %d before linking\n", pendingSlot);
    int verifyError = FINGERPRINT_NOFINGER;
    const String oldSlots = replacedFingerprintSlots(pendingSlot);
    const bool verified = oldSlots.length() ?
        verifyReplacementSlot(pendingSlot, "Verify saved finger", "Final ID check", verifyError) :
        verifyEnrollmentSlot(pendingSlot, "Verify saved finger", "Final ID check", verifyError);
    if (!verified) {
      discardFingerprintSlot(pendingSlot);
      tftShowFullScreen("VERIFY FAILED", "Saved finger not matched", COLOR_RED);
      uiDelay(1500);
      return false;
    }
    for (int start = 0; start < oldSlots.length();) {
      int end = oldSlots.indexOf(',', start);
      if (end < 0) end = oldSlots.length();
      const int oldId = oldSlots.substring(start, end).toInt();
      start = end + 1;
      if (oldId < 1 || oldId == pendingSlot) return false;
      const int loaded = finger.loadModel(oldId);
      if (loaded == FINGERPRINT_BADLOCATION || loaded == FINGERPRINT_DBRANGEFAIL ||
          loaded == FINGERPRINT_NOTFOUND) continue;
      if (loaded != FINGERPRINT_OK || !mayReplaceEnrollmentSlot(oldId, userId) ||
          !discardFingerprintSlot(oldId)) {
        discardFingerprintSlot(pendingSlot);
        tftShowFullScreen("ENROLL FAILED", "Old ID cleanup pending", COLOR_RED);
        return false;
      }
    }
    uiPrintComplete = true;
    if (!linkFingerprintToBackend(userId, userName, role, pendingSlot)) {
      discardFingerprintSlot(pendingSlot);
      tftShowFullScreen("ENROLL FAILED", "Backend link failed; retry enrollment", COLOR_YELLOW);
      uiDelay(2000);
      return false;
    }
    return runFaceRegistrationOnly(userId, userName, role, pendingSlot);
  }
  int nextId = -1;
  for (int id = 1; id <= finger.capacity; id++) {
    int result = finger.loadModel(id);
    if (result == FINGERPRINT_PACKETRECIEVEERR) {
      tftShowFullScreen("ENROLL FAILED", "Sensor connection lost", COLOR_RED);
      uiDelay(1500);
      return false; // A communication error must not be treated as an empty slot.
    }
    if (slotCleanupMarked(id)) continue;
    if (slotReadAbsent(result)) { nextId = id; break; }
    if (result != FINGERPRINT_OK) {
      tftShowFullScreen("ENROLL FAILED", "Unclear sensor slot status", COLOR_RED); return false;
    }
  }
  if (nextId < 1) {
    tftShowFullScreen("ENROLL FAILED", "No free sensor slots", COLOR_RED);
    uiDelay(2000);
    return false;
  }
  tftShowFullScreen("ENROLL STEP 1/2", userName, COLOR_YELLOW);
  tftShowStatus("Place finger on sensor", "Progress 0% (0/6)", COLOR_YELLOW);
  int p = FINGERPRINT_NOFINGER;
  if (!captureEnrollmentImage(1, "Place SAME finger", "Progress 0% (1/6)", p)) {
    reportEnrollmentFailure(userId, userName, p, "First image");
    tftShowFullScreen("SCAN ERROR", getFingerprintErrorString(p), COLOR_RED);
    uiDelay(1500);
    return false;
  }
  int oldSlot = -1;
  if (!findExistingEnrollment(1, oldSlot, p)) {
    tftShowFullScreen("ENROLL FAILED", "Existing ID check unclear", COLOR_RED);
    reportEnrollmentFailure(userId, userName, p, "Existing ID search");
    return false;
  }
  tftShowStatus("Scan 1 of 6 complete", "Progress 16%", COLOR_GREEN);
  uiDelay(250);
  bool modelCreated = false;
  for (int attempt = 1; attempt <= 4; attempt++) {
    if (!captureEnrollmentImage(2, "Place SAME finger", "Progress 16% (2/6)", p)) break;
    int secondSlot = -1;
    if (!findExistingEnrollment(2, secondSlot, p) || secondSlot != oldSlot) {
      if (secondSlot != oldSlot && p == FINGERPRINT_OK) p = FINGERPRINT_ENROLLMISMATCH;
      tftShowFullScreen("ENROLL FAILED", "Existing ID check differs", COLOR_RED);
      reportEnrollmentFailure(userId, userName, p, "Existing ID inconsistent");
      return false;
    }
    p = finger.createModel();
    if (p == FINGERPRINT_OK) { modelCreated = true; break; }
    Serial.printf("[ENROLL] Template creation attempt %d failed: %s\n",
                  attempt, getFingerprintErrorString(p).c_str());
    tftShowStatus("Fingerprints differ", "Try SAME finger again", COLOR_YELLOW);
    uiDelay(450);
  }
  if (!modelCreated) {
    reportEnrollmentFailure(userId, userName, p, "Model creation");
    return false;
  }
  if (oldSlot > 0 && !mayReplaceEnrollmentSlot(oldSlot, userId)) {
    Serial.printf("[ENROLL] Slot %d belongs to another user or backend check failed\n", oldSlot);
    tftShowFullScreen("ENROLL FAILED", "Old ID owner unconfirmed", COLOR_RED);
    return false;
  }
  clearCompletedEnrollment(nextId);
  if (!markSlotForCleanup(nextId, true)) {
    tftShowFullScreen("ENROLL FAILED", "Cannot persist cleanup journal", COLOR_RED); return false;
  }
  p = finger.storeModel(nextId);
  if (p != FINGERPRINT_OK) {
    discardFingerprintSlot(nextId);
    reportEnrollmentFailure(userId, userName, p, "Storage");
    return false;
  }
  String duplicateSlots = "";
  if (oldSlot > 0 &&
    !findAllExistingEnrollmentSlots(nextId, oldSlot, userId, duplicateSlots, p)) {
    const bool cleanup = discardFingerprintSlot(nextId);
    Serial.printf("[ENROLL] Duplicate check failed; new slot %d cleanup: %s\n",
                  nextId, cleanup ? "verified" : "pending");
    tftShowFullScreen("ENROLL FAILED", "Duplicate IDs unconfirmed", COLOR_RED);
    return false;
  }
  tftShowStatus("Scan 2 of 6 complete", "Progress 33%", COLOR_GREEN);
  // This reader builds a model from two buffers. The next four independent
  // placements test recognition of that saved model; they do not merge into it.
  for (uint8_t scan = 3; scan <= FP_ENROLL_PLACEMENTS; ++scan) {
    const uint8_t progress = static_cast<uint8_t>((scan - 1) * 100 / FP_ENROLL_PLACEMENTS);
    const String prompt = "Place SAME finger (" + String(scan) + "/6)";
    const String status = "Progress " + String(progress) + "% (" + String(scan) + "/6)";
    const bool verified = duplicateSlots.length() ? verifyReplacementSlot(nextId, prompt, status, p)
                                      : verifyEnrollmentSlot(nextId, prompt, status, p);
    if (!verified) {
      const bool deleted = discardFingerprintSlot(nextId);
      Serial.printf("[ENROLL] Discard unverified slot %d: %s\n", nextId, deleted ? "verified" : "pending");
      reportEnrollmentFailure(userId, userName, p, "Enrollment consistency");
      tftShowFullScreen("ENROLL FAILED", deleted ?
                        "Finger did not match" : "Sensor cleanup needed", COLOR_RED);
      uiDelay(1500);
      return false;
    }
    tftShowStatus("Scan " + String(scan) + " of 6 complete",
                  "Progress " + String(scan * 100 / FP_ENROLL_PLACEMENTS) + "%", COLOR_GREEN);
    uiDelay(250);
  }
  const bool finalVerified = duplicateSlots.length() ?
      verifyReplacementSlot(nextId, "Verify saved finger", "Final ID check", p) :
      verifyEnrollmentSlot(nextId, "Verify saved finger", "Final ID check", p);
  if (!finalVerified) {
    const bool deleted = discardFingerprintSlot(nextId);
    Serial.printf("[ENROLL] Discard unverified slot %d: %s\n", nextId, deleted ? "verified" : "pending");
    reportEnrollmentFailure(userId, userName, p, "Final fingerprint verification");
    tftShowFullScreen("VERIFY FAILED", deleted ?
                      "Finger did not match" : "Sensor cleanup needed", COLOR_RED);
    uiDelay(1500);
    return false;
  }
  if (duplicateSlots.length()) {
    // Every detected duplicate was checked for ownership before reaching this point.
    for (int start = 0; start < duplicateSlots.length();) {
      int end = duplicateSlots.indexOf(',', start);
      if (end < 0) end = duplicateSlots.length();
      const int duplicateId = duplicateSlots.substring(start, end).toInt();
      start = end + 1;
      if (!mayReplaceEnrollmentSlot(duplicateId, userId) || !discardFingerprintSlot(duplicateId)) {
        discardFingerprintSlot(nextId);
        tftShowFullScreen("ENROLL FAILED", "Old ID cleanup pending", COLOR_RED);
        return false;
      }
    }
    rememberReplacedFingerprint(nextId, duplicateSlots);
  }
  uiPrintComplete = true;
  uiDrawWorkflowBar();
  rememberPendingFingerprint(userId, nextId);
  if (!linkFingerprintToBackend(userId, userName, role, nextId)) {
    discardFingerprintSlot(nextId);
    tftShowFullScreen("ENROLL FAILED", "Backend link failed; retry enrollment", COLOR_YELLOW);
    uiDelay(2000);
    return false;
  }
  tftShowStatus("Fingerprint Saved!", "Slot #" + String(nextId), COLOR_GREEN);
  uiDelay(1200);
  return runFaceRegistrationOnly(userId, userName, role, nextId);
}

void acknowledgeCommand(const String &commandId, bool ok, const String &detail) {
  if (commandId.length() == 0) {
    Serial.println("[COMMAND-ACK] No commandId supplied; cannot acknowledge.");
    return;
  }
  StaticJsonDocument<256> doc;
  doc["roomId"] = ROOM_ID;
  doc["commandId"] = commandId;
  doc["ok"] = ok;
  doc["detail"] = detail;
  String body;
  serializeJson(doc, body);
  int status = 0;
  httpPostJson("/api/esp32/command-ack", body, &status);
  if (status >= 200 && status < 300)
    Serial.println("[COMMAND-ACK] Backend acknowledged command execution");
  else
    Serial.printf("[COMMAND-ACK] Not confirmed; HTTP status: %d\n", status);
}

TaskHandle_t networkTask = nullptr;
std::atomic<bool> commandPollOutstanding{false};
std::atomic<bool> commandResponseReady{false};
String pendingCommandResponse;

void pollAdminCommandsInBackground() {
  if (!bootComplete.load() || systemState != STATE_IDLE || backgroundBackendDeferred() ||
      WiFi.status() != WL_CONNECTED || epochMs() == 0 || commandPollOutstanding.load()) return;
  const uint32_t now = millis();
  if (commandPollScheduled && now - lastCommandPoll < commandPollDelayMs) return;
  lastCommandPoll = now; // owned only by the network worker
  commandPollScheduled = true;
  commandPollOutstanding.store(true);
  const BackendReply reply = backendCall("/api/esp32/get-commands/" + String(ROOM_ID), "", false,
                                         2500, 4000, 0, true);
  if (reply.state != BACKEND_RESPONSE || reply.status != HTTP_CODE_OK || reply.body.length() == 0) {
    if (reply.state != BACKEND_BUSY && reply.state != BACKEND_TIME_PENDING &&
        reply.state != BACKEND_OFFLINE) {
      commandPollFailures = min(static_cast<uint8_t>(4), static_cast<uint8_t>(commandPollFailures + 1));
      commandPollDelayMs = HEARTBEAT_RETRY_MIN_MS << (commandPollFailures - 1);
      if (commandPollDelayMs > HEARTBEAT_RETRY_MAX_MS) commandPollDelayMs = HEARTBEAT_RETRY_MAX_MS;
      if (reply.retryAfterMs > commandPollDelayMs) commandPollDelayMs = reply.retryAfterMs;
      Serial.printf("[COMMAND] Poll failed HTTP=%d; retry in %lu ms\n",
                    reply.status, (unsigned long)commandPollDelayMs);
    }
    lastCommandPoll = millis();
    commandPollOutstanding.store(false);
    return;
  }
  lastCommandPoll = millis();
  commandPollFailures = 0;
  commandPollDelayMs = COMMAND_POLL_INTERVAL_MS;
  pendingCommandResponse = reply.body;
  commandResponseReady.store(true);
}

// Released only after the main loop finishes processing/acknowledging the response.
class CommandResponseGuard {
public:
  ~CommandResponseGuard() { commandPollOutstanding.store(false); }
};

void backgroundNetworkWorker(void *) {
  uint32_t lastDoorReport = 0;
  for (;;) {
    serviceCameraShutdown();
    if (WiFi.status() == WL_CONNECTED) {
      sendHeartbeat();
      if (millis() - lastDoorReport >= 3000) { lastDoorReport = millis(); reportDoorClosedIfPending(); }
      pollAdminCommandsInBackground();
    } else {
      resetHeartbeatSchedule(); // send when reconnected and clock is ready
      commandPollScheduled = false;
      commandPollFailures = 0;
      commandPollDelayMs = COMMAND_POLL_INTERVAL_MS;
    }
    ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(100));
  }
}
void checkForAdminCommands() {
  if (systemState != STATE_IDLE || WiFi.status() != WL_CONNECTED ||
      !commandResponseReady.exchange(false)) return;
  CommandResponseGuard commandGuard;
  // Only the main loop reads/clears the String while outstanding is true.
  String response = pendingCommandResponse;
  pendingCommandResponse = "";
  DynamicJsonDocument doc(512);
  if (deserializeJson(doc, response) != DeserializationError::Ok) return;
  if (!(doc["hasCommand"] | false)) return;
  String command = doc["command"] | "";
  String commandId = doc["commandId"] | "";
  if (commandId.length() > 0 && commandId == lastExecutedCommandId) {
    Serial.println("[COMMAND] Duplicate commandId received - ACKing without re-executing");
    acknowledgeCommand(commandId, lastExecutedCommandOk, "duplicate - already executed");
    return;
  }
  String commandUserName = doc["userName"] | "";
  if (command == "unlock") {
    wakeToActive("Remote unlock");
    tftShowFullScreen("ADMIN UNLOCK", commandUserName, COLOR_CYAN);
    openDoor();
    uiDelay(1000);
    lastExecutedCommandId = commandId;
    lastExecutedCommandOk = true;
    acknowledgeCommand(commandId, true, "Door unlocked");
    enterIdleMode();
    return;
  }
  if (command.startsWith("DELETE_FP:")) {
    int slot = command.substring(10).toInt();
    wakeToActive("Sensor cleanup");
    bool ok = false;
    if (fingerprintReady && slot >= 1 && slot <= (int)finger.capacity) {
      ok = discardFingerprintSlot(slot);
      Serial.printf("[FP-DELETE] Slot %d: %s\n", slot, ok ? "freed/verified" : "pending");
    } else {
      Serial.printf("[FP-DELETE] Invalid slot %d requested\n", slot);
    }
    tftShowFullScreen(ok ? "SENSOR CLEANED" : "CLEANUP FAILED",
                      "Slot #" + String(slot), ok ? COLOR_GREEN : COLOR_RED);
    uiDelay(1200);
    lastExecutedCommandId = commandId;
    lastExecutedCommandOk = ok;
    acknowledgeCommand(commandId, ok, ok ? "Fingerprint slot freed" : "Slot delete failed");
    enterIdleMode();
    return;
  }
  if (command.startsWith("ENROLL:")) {
    int separator = command.indexOf(':', 7);
    if (separator <= 0) return;
    String userId = command.substring(7, separator);
    String rem = command.substring(separator + 1);
    String userName = rem;
    String role = "user";
    int sep2 = rem.indexOf(':');
    if (sep2 > 0) {
      userName = rem.substring(0, sep2);
      role = rem.substring(sep2 + 1);
      role.trim();
    }
    wakeToActive("Enrollment");
    bool enrollOk = runEnrollmentSequence(userId, userName, role);
    lastExecutedCommandId = commandId;
    lastExecutedCommandOk = enrollOk;
    acknowledgeCommand(commandId, enrollOk,
                       enrollOk ? "Enrollment completed" : "Enrollment failed on device");
    enterIdleMode();
    return;
  }
}

void showLookupFailure(UserLookupState result, int status) {
  switch (result) {
    case LOOKUP_NOT_FOUND:
      tftShowFullScreen("USER NOT FOUND", "Fingerprint ID not linked", COLOR_RED); break;
    case LOOKUP_OFFLINE:
      tftShowFullScreen("WI-FI DISCONNECTED", "Scan again when online", COLOR_YELLOW); break;
    case LOOKUP_TIME_PENDING:
      tftShowFullScreen("TIME NOT READY", "Waiting for network time", COLOR_YELLOW); break;
    case LOOKUP_AUTH_REJECTED:
      tftShowFullScreen("SERVER AUTH ERROR", "Device request rejected", COLOR_RED); break;
    case LOOKUP_SERVER_BUSY:
    case LOOKUP_BUSY:
      tftShowFullScreen("SERVER BUSY", "Please scan again", COLOR_YELLOW); break;
    case LOOKUP_INVALID_REPLY:
      tftShowFullScreen("SERVER RESPONSE ERROR", "Unable to identify account", COLOR_RED); break;
    case LOOKUP_EXPIRED:
      tftShowFullScreen("LOOKUP TIMEOUT", "Please scan again", COLOR_YELLOW); break;
    default:
      tftShowFullScreen("SERVER CONNECTION FAILED", "Please scan again", COLOR_YELLOW); break;
  }
  Serial.printf("[LOOKUP] Stopped state=%d HTTP=%d uptime=%lu ms; no access\n",
                (int)result, status, (unsigned long)millis());
  uiDelay(1200);
}

bool lookupMatchedFinger(int fingerId, String &uid, String &name, String &role,
                         bool &enrolled) {
  const uint32_t began = millis();
  uint8_t attempts = 0;
  int status = 0;
  UserLookupState result = LOOKUP_TRANSPORT_ERROR;
  UserLookupState displayState = LOOKUP_FOUND;
  for (;;) {
    const uint32_t elapsed = millis() - began;
    if (elapsed >= LOOKUP_WINDOW_MS) break;
    if (WiFi.status() != WL_CONNECTED) result = LOOKUP_OFFLINE;
    else {
      ensureDeviceTimeSync();
      if (epochMs() == 0) result = LOOKUP_TIME_PENDING;
      else {
        const uint32_t remaining = LOOKUP_WINDOW_MS - elapsed;
        if (attempts >= LOOKUP_MAX_REQUESTS || remaining < 1000) break;
        if (displayState != LOOKUP_TRANSPORT_ERROR) {
          tftShowFullScreen("FINGER MATCHED", "Checking account...", COLOR_CYAN);
          displayState = LOOKUP_TRANSPORT_ERROR;
        }
        // Timeouts shrink with the remaining budget. HTTP/DNS library operations
        // are not a hard real-time deadline; discard results arriving after the window.
        const int connectMs = min(3000, (int)(remaining / 3));
        const int readMs = min(4000, (int)(remaining / 2));
        const uint32_t lockMs = min(BACKEND_FOREGROUND_LOCK_MS, remaining / 6);
        ++attempts;
        result = lookupUserByFingerIdDetailed(fingerId, uid, name, role, enrolled,
                                              connectMs, readMs, lockMs, status);
        Serial.printf("[LOOKUP] Request %u state=%d HTTP=%d elapsed=%lu ms uptime=%lu ms\n",
                      (unsigned)attempts, (int)result, status,
                      (unsigned long)(millis() - began), (unsigned long)millis());
        if (millis() - began >= LOOKUP_WINDOW_MS) {
          // Never accept a late identification from an expired local fingerprint session.
          if (result == LOOKUP_FOUND) result = LOOKUP_EXPIRED;
          break;
        }
        if (result == LOOKUP_FOUND) return true;
        if (result == LOOKUP_NOT_FOUND || result == LOOKUP_AUTH_REJECTED ||
            result == LOOKUP_INVALID_REPLY || (result == LOOKUP_SERVER_BUSY && status == 429)) break;
        if (attempts >= LOOKUP_MAX_REQUESTS) break;
        uiDelay(LOOKUP_RETRY_PAUSE_MS);
        continue;
      }
    }
    // A short, bounded wait keeps the matched finger session while Wi-Fi/time recover.
    if (displayState != result) {
      if (result == LOOKUP_OFFLINE)
        tftShowFullScreen("FINGER MATCHED", "Waiting for Wi-Fi", COLOR_YELLOW);
      else tftShowFullScreen("FINGER MATCHED", "Synchronising time", COLOR_YELLOW);
      displayState = result;
    }
    uiDelay(200);
  }
  showLookupFailure(result, status);
  return false;
}

void runAccessFlow(int fingerId) {
  ForegroundBackendSession foreground;
  String userId = "";
  String userName = "";
  String userRole = "user";
  bool faceEnrolled = false;
  tftShowFullScreen("FINGER MATCHED", "Checking account...", COLOR_CYAN);
  if (!lookupMatchedFinger(fingerId, userId, userName, userRole, faceEnrolled)) return;
  tftShowFullScreen("IDENTIFIED", userName, COLOR_GREEN);
  if (!faceEnrolled) {
    foreground.release();
    tftShowFullScreen("ENROLL FACE", "Step 2: Register Face", COLOR_CYAN);
    uiDelay(1200);
    if (runFaceRegistrationOnly(userId, userName, userRole, fingerId)) {
      tftShowFullScreen("FACE REGISTERED", "Lift and scan finger again", COLOR_GREEN);
      tftShowStatus("Face verification required", "No access granted yet", COLOR_CYAN);
      uiDelay(1200);
    }
    return; // registration is not an access grant
  }
  BackendReply sessionReply;
  const String authId = notifyFingerprintVerified(userId, fingerId, sessionReply);
  if (!authId.length()) {
    if (sessionReply.state == BACKEND_OFFLINE)
      tftShowFullScreen("WI-FI DISCONNECTED", "Scan again when online", COLOR_YELLOW);
    else if (sessionReply.state == BACKEND_TIME_PENDING)
      tftShowFullScreen("TIME NOT READY", "Scan again when time ready", COLOR_YELLOW);
    else if (sessionReply.state == BACKEND_BUSY)
      tftShowFullScreen("SERVER BUSY", "Scan again", COLOR_YELLOW);
    else if (sessionReply.state != BACKEND_RESPONSE)
      tftShowFullScreen("SERVER CONNECTION FAILED", "Session not confirmed", COLOR_YELLOW);
    else
      tftShowFullScreen("SERVER ERROR", "Fingerprint session not confirmed", COLOR_RED);
    Serial.printf("[AUTH] Fingerprint session not confirmed state=%d HTTP=%d uptime=%lu ms\n",
                  (int)sessionReply.state, sessionReply.status, (unsigned long)millis());
    uiDelay(1200);
    return;
  }
  bool faceVerified = false;
  {
    FaceFingerprintPause pause;
    tftShowStatus("Waking camera...", "", COLOR_CYAN);
    if (!startCamera()) {
      stopCamera();
      clearPendingFaceAuth(authId);
      tftShowFullScreen("CAMERA ERROR", "Camera unavailable", COLOR_RED);
      uiDelay(700);
      return;
    }
    prepareCameraScreen("FACE VERIFICATION", userName);
    // Camera is ready; background traffic may use gaps between face HTTP uploads.
    foreground.release();
    faceVerified = runLiveFaceSession(FACE_REQUEST_VERIFY, userId, String(ROOM_ID), authId);
    stopCamera();
  }
  if (faceVerified) {
    tftShowFullScreen("VERIFIED", userName, COLOR_GREEN);
    openDoor();
    tftShowFullScreen("WELCOME", userName, COLOR_GREEN);
    uiDelay(700);
    return;
  }
  clearPendingFaceAuth(authId);
  tftShowFullScreen("ACCESS DENIED", "Face not matched", COLOR_RED);
  uiDelay(700);
}

bool processFingerprintIfPresent() {
  if (systemState != STATE_IDLE || !fingerprintReady || fingerprintPausedForFace) return false;
  uint8_t result = finger.getImage();
  if (result == FINGERPRINT_PACKETRECIEVEERR) {
    fingerprintLedOnConfirmed = false;
    if (++fingerprintCommErrors >= 3) {
      fingerprintReady = false;
      fingerprintCommErrors = 0;
      lastFingerprintRetry = millis(); fingerprintRecoveryBackoff = false;
      Serial.println("[FP] Three UART errors; restarting reader in background");
      uiIdleScreen();
    }
  } else {
    fingerprintCommErrors = 0;
  }
  if (result == FINGERPRINT_NOFINGER) { fingerMustLift = false; return false; }
  if (result != FINGERPRINT_OK || fingerMustLift) return false;
  const uint32_t detectedAt = millis();
  Serial.printf("[FP] Finger detected uptime=%lu ms\n", (unsigned long)detectedAt);
  systemState = STATE_ACTIVE;
  int fingerId = 0;
  int confidence = 0;
  int lastSensorCode = FINGERPRINT_OK;
  uint8_t uartErrors = 0;
  enum ScanOutcome { SCAN_CAPTURE_FAILED, SCAN_NO_MATCH, SCAN_LOW_SCORE, SCAN_SLOT_BLOCKED, SCAN_TIMED_OUT, SCAN_MATCHED };
  ScanOutcome outcome = SCAN_CAPTURE_FAILED;
  for (uint8_t attempt = 1; attempt <= FP_SEARCH_MAX_ATTEMPTS; ++attempt) {
    if (attempt > 1) {
      if (millis() - detectedAt >= FP_SEARCH_WINDOW_MS) break;
      uiDelay(75);
      const int imageStatus = finger.getImage();
      if (imageStatus == FINGERPRINT_NOFINGER) break; // do not treat a lifted finger as a mismatch
      if (imageStatus != FINGERPRINT_OK) {
        lastSensorCode = imageStatus;
        if (imageStatus == FINGERPRINT_PACKETRECIEVEERR) ++uartErrors;
        Serial.printf("[FP] Fresh image attempt=%u code=0x%02X elapsed=%lu ms\n",
                      (unsigned)attempt, imageStatus, (unsigned long)(millis() - detectedAt));
        continue;
      }
    }
    // First image is already acquired; convert/search before expensive TFT changes.
    const int conversion = finger.image2Tz(1);
    int search = FINGERPRINT_OK;
    if (conversion == FINGERPRINT_OK) search = finger.fingerSearch();
    lastSensorCode = conversion != FINGERPRINT_OK ? conversion : search;
    if (attempt == 1) {
      uiBeginWorkflow(false);
      wakeToActive("Finger detected");
    }
    Serial.printf("[FP] Attempt=%u convert=0x%02X search=0x%02X elapsed=%lu ms uptime=%lu ms\n",
                  (unsigned)attempt, conversion, search, (unsigned long)(millis() - detectedAt),
                  (unsigned long)millis());
    if (lastSensorCode == FINGERPRINT_PACKETRECIEVEERR) ++uartErrors;
    if (millis() - detectedAt >= FP_SEARCH_WINDOW_MS) { outcome = SCAN_TIMED_OUT; break; }
    if (conversion != FINGERPRINT_OK) outcome = SCAN_CAPTURE_FAILED;
    else if (search != FINGERPRINT_OK) {
      outcome = (search == FINGERPRINT_NOTFOUND || search == FINGERPRINT_NOMATCH) ?
                SCAN_NO_MATCH : SCAN_CAPTURE_FAILED;
    } else {
      // Only read ID/score after an acknowledged successful search.
      const int id = finger.fingerID;
      const int score = finger.confidence;
      Serial.printf("Fingerprint ID=%d Confidence=%d attempt=%u\n", id, score, (unsigned)attempt);
      if (id < 1 || id > finger.capacity || slotCleanupMarked(id)) {
        outcome = SCAN_SLOT_BLOCKED;
        break;
      }
      if (score >= 40) {
        fingerId = id; confidence = score;
        outcome = SCAN_MATCHED;
        break;
      }
      outcome = SCAN_LOW_SCORE;
    }
    if (attempt < FP_SEARCH_MAX_ATTEMPTS && millis() - detectedAt < FP_SEARCH_WINDOW_MS)
      tftShowStatus("Retrying fingerprint", "Keep finger on sensor", COLOR_YELLOW);
  }

  if (uartErrors) {
    fingerprintLedOnConfirmed = false;
    if (uartErrors >= 3) {
      fingerprintReady = false;
      fingerprintCommErrors = 0;
      lastFingerprintRetry = millis();
      fingerprintRecoveryBackoff = false;
      Serial.println("[FP] Repeated capture transport errors; reader recovery scheduled");
    }
  }
  if (outcome != SCAN_MATCHED) {
    if (outcome == SCAN_SLOT_BLOCKED)
      tftShowFullScreen("ENROLL FAILED", "Sensor slot unavailable", COLOR_RED);
    else if (outcome == SCAN_NO_MATCH)
      tftShowFullScreen("NO MATCH", "Fingerprint not matched", COLOR_RED);
    else if (outcome == SCAN_LOW_SCORE)
      tftShowFullScreen("LOW CONFIDENCE", "Press firmly", COLOR_YELLOW);
    else if (outcome == SCAN_TIMED_OUT)
      tftShowFullScreen("SCAN TIMEOUT", "Lift and retry", COLOR_YELLOW);
    else
      tftShowFullScreen("SCAN ERROR", getFingerprintErrorString(lastSensorCode), COLOR_YELLOW);
    fingerMustLift = true;
    uiDelay(350);
    enterIdleMode();
    return true;
  }
  Serial.printf("[FP] Accepted local match ID=%d confidence=%d elapsed=%lu ms\n",
                fingerId, confidence, (unsigned long)(millis() - detectedAt));
  uiPrintComplete = true;
  uiDrawWorkflowBar();
  runAccessFlow(fingerId);
  fingerMustLift = true;
  enterIdleMode();
  return true;
}

// ============================================================
// SETUP — staged boot, priority ordered, backlight held off during TFT init
// ============================================================
void setup() {
  // ---------------------------------------------------------
  // STAGE 0 — Safety: relays OFF before anything else
  // ---------------------------------------------------------
  // Preload output latches with ESP-IDF before enabling either output.
  // Arduino-ESP32 3.x digitalWrite before pinMode may not preload the latch.
  gpio_set_level(static_cast<gpio_num_t>(RELAY_PIN), DOOR_RELAY_OFF_LEVEL);
  gpio_set_level(static_cast<gpio_num_t>(FAN_RELAY_PIN), FAN_RELAY_OFF_LEVEL);
  pinMode(RELAY_PIN, OUTPUT);
  digitalWrite(RELAY_PIN, DOOR_RELAY_OFF_LEVEL);
  pinMode(FAN_RELAY_PIN, OUTPUT);
  digitalWrite(FAN_RELAY_PIN, FAN_RELAY_OFF_LEVEL);

  // ---------------------------------------------------------
  // STAGE 1 — TFT backlight OFF (prevents white flash during init)
  // ---------------------------------------------------------
  if (TFT_LED >= 0) {
    pinMode(TFT_LED, OUTPUT);
    digitalWrite(TFT_LED, LOW);
  }

  // ---------------------------------------------------------
  // STAGE 2 — Serial (used to log all subsequent stages)
  // ---------------------------------------------------------
  Serial.begin(115200);
  uiDelay(600);
  Serial.println("\n\n=== LabSync boot sequence starting ===");
  Serial.printf("[BOOT] Reset reason=%d\n", (int)esp_reset_reason());
  if (getCpuFrequencyMhz() != FIXED_CPU_MHZ && !setCpuFrequencyMhz(FIXED_CPU_MHZ))
    Serial.println("[POWER] Fixed CPU request failed; retaining actual boot frequency");
  Serial.printf("[POWER] Actual CPU=%u MHz before Wi-Fi start\n", getCpuFrequencyMhz());

  // ---------------------------------------------------------
  // STAGE 3 — NVS server URL
  // ---------------------------------------------------------
  {
    Preferences prefs;
    prefs.begin("labsync", true);
    String savedServer = prefs.getString("server_url", "");
    prefs.end();
    if (savedServer.length() > 0) {
      activeServerUrl = savedServer;
      Serial.println("[BOOT 3/14] Server URL from NVS: " + activeServerUrl);
    } else {
      Serial.println("[BOOT 3/14] Default server URL: " + activeServerUrl);
    }
    activeServerUrl = normalizeServerUrl(activeServerUrl);
  }
  uiDelay(200);

  // ---------------------------------------------------------
  // STAGE 4 — Independent fan worker
  // ---------------------------------------------------------
  Serial.println("[BOOT 4/14] Independent fan worker");
  if (!initCoolingFan())
    Serial.println("[FAULT] Cooling fan unavailable; access terminal continues");
  uiDelay(300);

  // ---------------------------------------------------------
  // STAGE 5 — Door worker
  // ---------------------------------------------------------
  Serial.println("[BOOT 5/14] Door worker");
  if (!initDoorControl()) {
    Serial.println("FATAL: door control init failed");
    while (true) uiDelay(1000);
  }
  uiDelay(300);

  // ---------------------------------------------------------
  // STAGE 6 — Button sanity check
  // ---------------------------------------------------------
  if (digitalRead(DOOR_BUTTON_PIN) != DOOR_BUTTON_PRESSED_LEVEL) {
    Serial.printf("[BOOT 6/14] Button idle OK (GPIO %d)\n", DOOR_BUTTON_PIN);
  } else {
    Serial.printf("[BOOT 6/14] WARNING: button reads PRESSED at boot\n");
  }
  uiDelay(200);

  // ---------------------------------------------------------
  // STAGE 7 — WiFi non-blocking start (biggest current draw, started early)
  // ---------------------------------------------------------
  Serial.println("\nESP32 Wi-Fi monitor starting");
  Serial.print("Connecting to: ");
  Serial.println(WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.onEvent([](WiFiEvent_t, WiFiEventInfo_t info) {
    const uint32_t now = millis();
    const unsigned reason = (unsigned)info.wifi_sta_disconnected.reason;
    const uint32_t previous = wifiLastDisconnectAt.exchange(now);
    if (!wifiOutageActive.exchange(true)) {
      wifiOutageStartedAt.store(now);
      wifiOutageCount.fetch_add(1);
    }
    Serial.printf("[WIFI] Disconnected reason=%u uptime=%lu ms since-event=%lu ms outage=%lu\n",
                  reason, (unsigned long)now, (unsigned long)(previous ? now - previous : 0),
                  (unsigned long)wifiOutageCount.load());
  }, ARDUINO_EVENT_WIFI_STA_DISCONNECTED);
  WiFi.onEvent([](WiFiEvent_t, WiFiEventInfo_t) {
    const uint32_t now = millis();
    if (wifiOutageActive.exchange(false))
      Serial.printf("[WIFI] Recovered uptime=%lu ms outage-duration=%lu ms\n",
                    (unsigned long)now, (unsigned long)(now - wifiOutageStartedAt.load()));
    else Serial.printf("[WIFI] Got IP uptime=%lu ms\n", (unsigned long)now);
  }, ARDUINO_EVENT_WIFI_STA_GOT_IP);
  WiFi.setAutoReconnect(true);
  if (DISABLE_WIFI_MODEM_SLEEP_FOR_TEST) {
    WiFi.setSleep(false);
    Serial.println("[WIFI] Modem sleep disable requested for A/B test");
  } else Serial.println("[WIFI] Modem sleep policy unchanged");
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  wifiMonitorStarted = true;
  uiDelay(600);  // let radio peak settle before next stage

  // ---------------------------------------------------------
  // STAGE 8 — SPI bus
  // ---------------------------------------------------------
  Serial.println("[BOOT 8/14] SPI.begin");
  SPI.begin(TFT_SCLK, TFT_MISO, TFT_MOSI, TFT_CS);
  uiDelay(150);

  // ---------------------------------------------------------
  // STAGE 9 — TFT controller init (backlight still OFF)
  // ---------------------------------------------------------
  Serial.println("[BOOT 9/14] TFT init (backlight OFF)");
  tft.begin(20000000);    // 20 MHz — cleaner init than 40 MHz
  uiDelay(200);
  tft.setRotation(TFT_ROTATION);
  tftReady = true;
  uiDelay(150);
  tft.fillScreen(COLOR_BG);   // panel is black while invisible
  uiDelay(200);

  // ---------------------------------------------------------
  // STAGE 10 — Keep backlight OFF until the splash is fully drawn.
  // ---------------------------------------------------------
  Serial.println("[BOOT 10/14] Preparing splash with backlight OFF");

  // ---------------------------------------------------------
  // STAGE 11 — JPEG decoder + buffer
  // ---------------------------------------------------------
  Serial.println("[BOOT 11/14] JPEG decoder + buffer");
  TJpgDec.setSwapBytes(false);
  TJpgDec.setJpgScale(1);
  TJpgDec.setCallback(tftJpegOutput);
  uiDelay(100);
  if (!allocateJpegBuffer()) {
    Serial.println("FATAL: JPEG buffer alloc failed");
    while (true) uiDelay(1000);
  }
  uiDelay(200);

  // ---------------------------------------------------------
  // STAGE 12 — Splash screen
  // ---------------------------------------------------------
  Serial.println("[BOOT 12/14] Splash");
  tftSplashScreen();
  uiInitBacklight();

  // ---------------------------------------------------------
  // Fingerprint starts immediately; Wi-Fi continues connecting in background.
  // ---------------------------------------------------------
  Serial.println("[BOOT 13/14] Fingerprint init");
  initFingerprint();
  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("[BOOT 14/14] WiFi connected: " + WiFi.localIP().toString());
    ensureDeviceTimeSync();
  } else {
    Serial.println("[BOOT 14/14] WiFi connecting in background");
  }

  // ---------------------------------------------------------
  // mDNS (only if WiFi is up)
  // ---------------------------------------------------------
  if (WiFi.status() == WL_CONNECTED) {
    startMainMDNS();
  }
  uiDelay(200);

  backendHttpMutex = xSemaphoreCreateMutex();
  if (!backendHttpMutex) Serial.println("[FAULT] Backend mutex allocation failed; cloud access disabled");
  cameraLifecycleMutex = xSemaphoreCreateMutex();
  if (cameraLifecycleMutex &&
      xTaskCreate(backgroundNetworkWorker, "backendPoll", 12288, nullptr, 1, &networkTask) == pdPASS)
    cameraShutdownTask = networkTask;
  else Serial.println("[FAULT] Network/standby worker unavailable; local controls remain active; face access disabled");
  uiInitStandbyPower();
  Serial.println("=== Boot complete ===");
  bootComplete.store(true);
  enterIdleMode();
}

// ============================================================
// LOOP
// ============================================================
void loop() {
  if (systemState == STATE_IDLE) {
    updateIdleScreen();
  }

  monitorWiFi();
  keepFingerprintLightOn();
  serviceStandbyPower();

  // Start mDNS as soon as WiFi becomes available
  if (!mdnsStarted && WiFi.status() == WL_CONNECTED) {
    startMainMDNS();
  }

  retryFingerprintIfNeeded();
  processCameraUdpAnnouncement(0);

  if (systemState == STATE_IDLE) {
    if (processFingerprintIfPresent()) { uiDelay(1); return; }
    retryPendingFingerprintCleanup();
    checkForAdminCommands();
    processFingerprintIfPresent();
  }

  uiDelay(systemState == STATE_IDLE ? UI_IDLE_LOOP_YIELD_MS : 1);
}