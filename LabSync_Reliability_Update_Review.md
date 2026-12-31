# LabSync firmware v3.30 — consolidated change log and review

**Main controller:** ESP32 (Arduino framework)  
**Updated sketch:** `LabSync_Reliability_Update.ino`  
**Baseline:** `LabSync_Independent_Fan_Fingerprint.ino`  
**Review date:** 31 December 2026

## 1. Scope and requirements

This release combines the previously agreed hardware-menu removal, compile correction, biometric access rules, independent fan control, steady fingerprint illumination, and the reliability changes requested after reviewing the serial log. The original sketch was retained untouched. The camera firmware, cloud backend, mobile application, API paths, signing format, existing pin assignment, and enrollment process are not replaced.

- Remove the local administrator Hardware menu, including any route to it without face verification.
- Require successful face verification on every administrator and ordinary user fingerprint login, even after enrolling a face. Completing enrollment is not a login.
- Keep the fingerprint sensor scanning in normal idle operation, with steady illumination rather than a heartbeat-linked LED. Pause fingerprint scanning during face verification/registration and restore normal scanning afterward.
- Run the fan independently of scanning, camera operation, Wi-Fi, heartbeat and door operations.
- Run the fan for five minutes ON and ten minutes OFF, repeatedly. **Implementation choice:** the first five-minute ON period starts at boot when the independent worker is initialized rather than waiting fifteen minutes.
- Do not misreport network, time-sync, HTTP, or malformed-response errors as unregistered fingerprints.
- Improve failure diagnostics, retry timing and fingerprint capture reliability without deleting existing templates or lowering the matching threshold.
- Retain the forward declaration of `LocalFaceFrame` before its use to address the previous type-declaration compile error.

## 2. Evidence, severity and timing correlation

Source: the supplied serial capture, `Pasted text(1).txt`, plus the preceding compile-error report and user-reported fan behavior. Times below are elapsed controller uptime, not wall-clock time. Observations are distinguished from diagnoses.

| Priority | Issue | Evidence and interpretation | Resolution in this release |
|---|---|---|---|
| Critical | Admin sometimes skips face verification | Previously reported inconsistent behavior. Registration and access must be separate. | Every fingerprint login requires a confirmed backend authentication session and successful face verification. No role-based bypass or local hardware menu. |
| Critical | Correct fingerprint incorrectly shown as unregistered | ID 1 and confidence 77 passed the local search; backend request was prevented by invalid time. Local recognition is not the same as account lookup. | Typed response states; preserve the match while Wi-Fi/time recover briefly; only explicit backend `found:false` with an accepted response status means user not found. |
| High | Weak/intermittent fingerprint recognition | 14 local searches: 10 search failures (0x09) and 4 successful ID 1 matches with scores 46, 77, 82, 89. Confidence 77 is a raw sensor score, not 77%. | Fresh capture/conversion/search retries, up to three total attempts, distinct scan-failure UI, threshold remains 40. |
| High | Invalid NTP time and misleading heartbeat messages | Seven NTP configuration attempts at roughly 15-second intervals; 19 heartbeat HTTP 0 messages. HTTP 0 was a local failure/sentinel, not a response from the server. | One SNTP service, three time sources, no request signing until clock valid, no repeated immediate reconfiguration, no false heartbeat HTTP 0. |
| High | HTTP transport failures | HTTP -1 occurs 24 times in the supplied capture (4 before reboot and 20 afterward). This is a client-side connection failure code, not a server HTTP response. | Explicit transport states, bounded timeouts, mutual exclusion across cloud requests, background deferral and retry backoff. |
| High | Repeated Wi-Fi loss | Beacon-timeout reason 200 at 183113, 225616 and 270375 ms. Later disconnects recur without a new fingerprint result nearby. | Single automatic reconnect owner, fixed CPU frequency test configuration, Wi-Fi event timing and outage logging. Physical RF or power causes remain unconfirmed. |
| High | Fan not observed ON; interaction with scanning | The previous implementation waited 900 s for first ON. The supplied capture ends around 286 s. It cannot demonstrate a scheduled fan transition or prove fan switching caused Wi-Fi failure. | Independent worker starts ON at boot, runs 300 s, OFF for 600 s; transition and remaining-time logs. Hardware checks still required. |
| High (build) | `LocalFaceFrame` not declared | Previous Arduino compile report. | Forward declaration retained before prototypes. Full board build still required. |
| Medium | LED flicker and waiting for sensor | Reported illumination previously coupled to heartbeat. | Steady ON in idle, retain acknowledgement and recovery logic; no heartbeat-based LED-off command. |
| Medium | Sluggish camera preview / HTTPS timing | Captured stream about 3.8 FPS received, 3.6 FPS displayed; camera starts and face succeeds in one recorded session. | Reduce cloud-request concurrency; leave camera protocol and existing preview/recognition windows unchanged. No promised FPS improvement. |

### 2.1 Matching the event sequence

| Approximate uptime | Event |
|---:|---|
| 21–27 s | ID 1, score 46 recorded. |
| 27–32 s | ID 1, score 77 recorded; account lookup is blocked while time is invalid. This is not evidence of an absent account or bad fingerprint. |
| Through roughly 94–99 s | Repeated NTP setup attempts. |
| After roughly 104 s | Client connection failures continue after the initial time-sync period. These are a separate class of failure. |
| 135–147 s | ID 1, score 82. |
| 152–157 s | Successful face verification (63.9%, HTTP 200), door opens/locks, camera returns to standby. |
| 173–183 s | ID 1, score 89. |
| 183.113 s | Wi-Fi beacon timeout (reason 200). |
| 225.616 s | Next beacon timeout; 42.503 s after previous. |
| 270.375 s | Next beacon timeout; 44.759 s after previous. |
| ~286 s | Capture ends; previous fan's 900-s first-start deadline was not reached. |

The three beacon timeouts have a similar reconnect sequence: reason 201 about 2.4 s later, reason 36 near that event, then reason 4 about another 3.4 s later, followed by reconnection. Only the first beacon timeout closely follows a successful fingerprint scan. This supports investigating an ongoing Wi-Fi connection problem, not declaring fingerprint scanning itself to be the proven cause.

A successful recorded heartbeat included roughly 1.2 s connection and 1.5 s response; a face TLS connection took 1483 ms and the face POST took 2056 ms (separate stages). Camera start and status calls took approximately 1217 ms and 413 ms respectively. Cloud TLS operations take meaningful time; serializing them and avoiding repeated background failures reduces contention. No cause-and-effect link between the fan, CPU changes, camera current draw and the Wi-Fi events has been physically established.

## 3. Implemented changes by subsystem

### 3.1 Fingerprint detection and LED

- `processFingerprintIfPresent()` converts/searches the already acquired image before expensive TFT screen updates.
- On eligible failure, waits 75 ms and obtains a fresh sensor image before the next conversion/search, up to three total attempts within a 3500-ms search acceptance window.
- Reads the ID and confidence only after a successful sensor acknowledgement. Rejects invalid slot numbers and slots marked for cleanup.
- Does not reuse a previous search result after a failed search. Distinguishes no match, low score, blocked slot, capture/communication error and timeout.
- Retains confidence >= 40; does not weaken biometric matching. A successful search alone never opens the door.
- Requires the finger to be lifted before another login. Reader transport recovery is retained and repeated UART errors schedule recovery.
- `keepFingerprintLightOn()` retains steady illumination with confirmation and recovery. No heartbeat-driven flashing or LED-off command. A face workflow pauses scanning, not the fan.
- Existing six-placement enrollment, duplicate-slot handling, backend association and verification steps remain; no mass erasure of fingerprints.

### 3.2 Backend identification and fail-closed access

- Added `BackendReply`, `BackendState` and `UserLookupState`.
- `lookupUserByFingerIdDetailed()` separates a legitimate missing user, an invalid response, rejected credentials, server busy, disconnected Wi-Fi, time pending and transport failure.
- Only HTTP 200 or 404 with a valid JSON boolean `found:false` is treated as unregistered; a bare 404, HTML error, empty response or missing JSON field is not.
- `lookupMatchedFinger()` keeps a confirmed local match for a 12-second lookup acceptance window. If Wi-Fi or time is unavailable, it waits inside that window. It allows no more than two lookup GET requests with shrinking connect/read/mutex limits. Explicit not-found, authentication denial, invalid response and HTTP 429 stop retrying.
- A response arriving beyond the window cannot authorize login. The window is a logical acceptance deadline, not a guaranteed wall-clock limit on DNS or lower-level blocking library calls.
- `runAccessFlow()` requires a valid identity and successful authentication-session response containing a nonempty auth ID, then successful face verification. Session creation is not blindly retried because it is a state-changing POST.
- A missing enrolled face invokes registration and asks for a new fingerprint scan afterward. It never unlocks on registration success.
- Existing independently authorized mobile-app remote unlock and physical exit-button control remain separate from biometric login. The backend must continue enforcing their authorization.

### 3.3 NTP, signed requests and Wi-Fi

- `ensureDeviceTimeSync()` configures SNTP with pool.ntp.org, time.google.com and time.cloudflare.com, uses a concurrency guard, and allows reconfiguration only after 120 seconds of continued invalid time.
- The existing clock-validity requirement and signing canonical format are retained; requests are deferred rather than sent with invalid timestamps.
- `monitorWiFi()` maintains time synchronization while connected. Arduino Wi-Fi automatic reconnect remains the only reconnect owner.
- Wi-Fi event logs add exact uptime, disconnect reason, time since prior event, outage duration and reconnection indication.
- A fixed 160 MHz CPU frequency is requested once at startup (actual frequency is logged). Runtime 80/240 MHz transitions are removed for an A/B diagnostic baseline; idle display dimming remains.
- `DISABLE_WIFI_MODEM_SLEEP_FOR_TEST = false` preserves the prior modem-sleep policy. Set it true only for a separate controlled test with an adequate supply. Neither fixed CPU frequency nor modem-sleep changes are a guaranteed fix for beacon timeouts.

### 3.4 Cloud transaction timing and heartbeat

- `backendCall()` centralizes signed GET and JSON POST operations. `BackendHttpGuard` serializes these and the multipart face upload under the same mutex. Local camera operations are not cloud HTTPS transactions.
- Background command polling and heartbeat defer when a foreground lookup/camera start or face upload needs the backend. No artificial HTTP failure is recorded for deliberate deferral.
- Heartbeat waits 30 s after success. Failed attempts use 5, 10, 20 and 30 s backoff (or a longer valid server Retry-After). Reconnection can restore scheduling.
- Command polling runs every 3 s following success, with the same progressive failure backoff. Existing command mailbox and dispatcher protect pending responses.
- No protocol migration, new backend endpoint or credential change. Signing still includes the original HTTP method, request path, timestamp, nonce and body hash.

### 3.5 Independent fan

- `coolingFanWorker()` runs as its own FreeRTOS task, with 50-ms polling and a 15-minute cycle.
- GPIO 27 HIGH energizes the configured active-high relay. OFF is LOW. The startup relay is first initialized to OFF safely; the worker begins the first ON period after initialization.
- The fan has no dependency on Wi-Fi, heartbeat, CPU/UI idle state, scan activity, camera or door state.
- Logs each transition and remaining time every 60 seconds. Uses unsigned elapsed-time arithmetic across millis() rollover.
- If task creation fails, a fault is logged; the terminal continues operating. A reset restarts the cycle; no continuity through loss of power is claimed.

| Worker elapsed | Fan |
|---|---|
| 0–5 min | ON |
| 5–15 min | OFF |
| 15–20 min | ON |
| 20–30 min | OFF |
| 30–35 min | ON, then repeated |

## 4. Timing parameters

| Parameter | Value |
|---|---:|
| Fan ON / OFF / total cycle | 300000 / 600000 / 900000 ms |
| Fan worker poll / status log | 50 / 60000 ms |
| Fingerprint capture/search | 3 attempts, 3500 ms acceptance window |
| Fresh capture retry delay | 75 ms |
| Minimum local match confidence | 40 (raw score) |
| Account lookup | 12000 ms acceptance window, maximum 2 GETs |
| Lookup connection / read caps | 3000 / 4000 ms, reduced with remaining time |
| Lookup retry pause | 400 ms |
| Ordinary backend connect / read | 4000 / 5000 ms |
| Foreground cloud mutex wait maximum | 2000 ms |
| Face upload mutex wait maximum | 3500 ms |
| Heartbeat after success | 30000 ms |
| Heartbeat / command poll failure backoff | 5000 / 10000 / 20000 / 30000 ms, honor longer valid Retry-After |
| Command poll after success | 3000 ms |
| NTP reconfiguration minimum | 120000 ms while invalid |
| Face verification live-view window | 67000 ms, preserved |
| Face upload timeout | 30000 ms, preserved |
| Face alignment / fresh frame maximum age | 2000 / 1000 ms, preserved |
| Requested CPU frequency | 160 MHz |

Timing limits are not claims of deterministic network or sensor-driver execution times.

## 5. Normal login flow

1. Idle: reader scanning, sensor LED steadily illuminated; independent fan cycles.
2. Capture, convert and search. Retry eligible scan failures with a fresh acquisition.
3. Confirm valid local match and look up the matching ID in the cloud.
4. If cloud lookup is unavailable, show accurate error or wait briefly within the lookup window; do not unlock.
5. If the face is not enrolled, register it; finish without unlocking and require a new scan.
6. If enrolled, create the authorized fingerprint session. Wake camera and verify face for the identified user. Fingerprint scanning is paused in the face workflow.
7. Only a successful face-verification result opens the door. Failed face/session/camera results deny access.
8. Return to normal scanning after the user lifts the finger. Fan continues independently throughout.

## 6. Wiring and installation

Use the same ESP32 main-controller board and original circuit. GPIO numbers below are software GPIO numbers, not header pin positions.

| Connection | Existing assignment |
|---|---|
| Fingerprint UART RX (ESP32, connected to sensor TX) | GPIO16 |
| Fingerprint UART TX (ESP32, connected to sensor RX) | GPIO17 |
| Fingerprint UART rate | 57600 baud |
| Fan relay | GPIO27, active HIGH |
| Door relay | GPIO26, active LOW |
| Exit button | GPIO25, active LOW |

1. Save the new INO in a folder named `LabSync_Reliability_Update` and place your existing `labsync_secrets.h` alongside it. Do not publish credentials.
2. Use the same ESP32 Arduino board/core and library versions as the baseline. Required external libraries include Adafruit Fingerprint Sensor Library, Adafruit GFX, Adafruit ILI9341, ArduinoJson and TJpg_Decoder. Other listed headers are from the ESP32 Arduino core/toolchain. Preserve the existing board, partition and upload settings.
3. Verify the sketch in Arduino IDE, then upload to the **main ESP32**, not the ESP32-CAM. Open the serial monitor at 115200 baud, as specified by `Serial.begin()` in the sketch.
4. Do not clear sensor templates or server mappings solely because ID 1 scored 77. Check the backend association first if an explicit, valid not-found result is returned.

## 7. Review and tests actually performed

The baseline remains untouched (SHA-256: `9dc32f0653b9f491ec19e8bd41af8a662d8501f1498874b3f888f77d04c559e7`). The full sketch was compared with the baseline using a source diff and extracted-function regression checks. The source diff whitespace check passed. Extracted actual firmware functions were compiled and exercised in a host C++17 test harness with mocked Arduino, network, sensor, JSON, task and clock dependencies. A missing signing-path argument was detected during these checks and corrected before the final test pass.

| Check | Result |
|---|---|
| Pin map, door logic, camera streaming/session functions, signing, LED and command dispatcher retained; no hardware-menu bypass; shared cloud mutex | PASS — source comparison |
| Fan immediate 5/10-minute cycle, three cycles, millis rollover, boot gate | PASS — simulated clock/task |
| SNTP once, three sources, long fallback, valid-clock and reconnect handling | PASS — mock |
| Cloud mutex, priority, release after errors, no offline/invalid-time transmission, status and Retry-After | PASS — mock |
| 18 typed lookup/response scenarios | PASS — mock response fields |
| 30 administrator/user access scenarios including retries, expiry, face/session failures and enrollment | PASS — mock |
| 14 scan scenarios including retries, lift, low score, blocked slot, UART error and timeout | PASS — mock |
| Heartbeat backoff, successful scheduling, Retry-After and deliberate deferral | PASS — mock |
| Command mailbox, deferral, backoff and success recovery | PASS — mock |

**Not verified:** complete Arduino-ESP32 board compilation/linking, real sensor response, actual GPIO/relay polarity and switching, supply voltage/current, Wi-Fi and cloud availability, live camera FPS, or end-to-end physical testing. Arduino CLI/PlatformIO and the target board setup were not available in the validation environment. The original `LocalFaceFrame` declaration fix is retained but must still be confirmed by the board build.

The inherited TLS certificate-validation policy is unchanged; the code uses insecure TLS configuration in existing paths. A production deployment should configure the appropriate trust anchor after coordinating with the backend owner. This release does not claim to harden TLS or change trusted app command policy.

## 8. Physical acceptance test and remaining diagnosis

1. On boot, look for `[FAN]` status indicating ON. Measure the actual GPIO27 state and relay input/output against the configured active-high logic. Confirm fan OFF at 5 min, ON at 15 min and OFF at 20 min. Repeat through a Wi-Fi interruption.
2. Perform normal and admin fingerprint scans during both fan states. Verify that sensor ID and confidence appear before cloud lookup; a successful local score always progresses to the correct cloud stage, never directly to an unlock.
3. Verify both enrolled administrator and ordinary user must pass face verification; failed face and successful registration must not unlock.
4. Disconnect the network or temporarily prevent valid time synchronization. Expect a Wi-Fi/time/transport error instead of USER NOT FOUND and no access grant. Recover and verify a new scan works.
5. Compare Wi-Fi event uptime against `[FP]`, `[FAN]` and cloud timings and router logs. Run at least two complete fan cycles. Watch for reason 200 even when scanning is not occurring.
6. Check actual relay module input compatibility with 3.3-V GPIO and its active level, fan voltage/current rating, rated supply capacity, wiring and common reference where required. Do not drive the fan motor or relay coil directly from the ESP32 GPIO. Use an appropriate driver and inductive transient suppression for the actual load. Measure supply rails around fan switching, fingerprint acquisition, camera startup and Wi-Fi bursts; use appropriate low-voltage measurement practices. Fan type, relay-board part number and power-supply specifications were not supplied, so specific electrical changes cannot be verified.
7. If Wi-Fi still drops, perform controlled A/B tests: same supply, scanner, router and traffic; compare fixed-frequency result first, then modem sleep separately. Compare RSSI, AP logs, outage timing and supply measurements. Avoid changing multiple variables at once.

### Expected log distinctions

- `[FP]` local sensor detection, conversion/search status, accepted ID and score.
- `[LOOKUP]` account-request state, HTTP code, elapsed time and uptime.
- `[AUTH]` session failure or subsequent face verification.
- `[WIFI]` disconnect reason and recovery timing.
- `[FAN]` ON/OFF, remaining seconds and uptime.

The aim is to distinguish failures instead of presenting every problem as a fingerprint mismatch. No serial-log inference is a substitute for electrical measurements or successful on-device verification.

### Technical references

- ESP-IDF Wi-Fi driver, disconnect reason codes: https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-guides/wifi.html
- ESP-IDF system time and SNTP: https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/system_time.html
- Arduino ESP32 HTTPClient error definitions: https://github.com/espressif/arduino-esp32/blob/master/libraries/HTTPClient/src/HTTPClient.h
