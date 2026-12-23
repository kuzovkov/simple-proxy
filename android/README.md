# SimpleProxyVPN Android App

## Build Instructions

### Prerequisites

- **Go 1.27+** (to build the `libsimpleproxy_bridge.so` data plane — Gradle does NOT build Go code; on this machine `GOROOT=/home/user1/go-sdk`)
- Android Studio with NDK and CMake support
- **JDK 11** (AGP 7.4.2 / Gradle 7.5 refuse to run under JDK 8; the app itself targets Java 8)
- Android SDK with API 24+ and NDK 23.1.7779620
- Gradle 7.5 (see `gradle/wrapper/gradle-wrapper.properties`; there is no `gradlew` script in the repo — invoke Gradle directly). On this machine it is installed at `~/tools/gradle-7.5`; if it is missing, download `gradle-7.5-bin.zip` from `https://services.gradle.org/distributions/` and unpack it there.

### Building from Command Line

1. Set up environment variables:
   ```bash
   export JAVA_HOME=/path/to/java11
   export PATH=$JAVA_HOME/bin:$PATH
   export ANDROID_HOME=/path/to/android/sdk
   ```

2. Navigate to the android directory:
   ```bash
   cd android
   ```

3. **Build the Go bridge first** (mandatory after any change in `android/bridge/`;
   Gradle packages the prebuilt `app/src/main/jniLibs/<abi>/libsimpleproxy_bridge.so`
   verbatim — a stale `.so` silently ships old code). UI/Kotlin-only changes do
   **not** need this step:
   ```bash
   ./build_bridge.sh
   ```

4. Build the debug APK (JDK 11 required to run Gradle):
   ```bash
   JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64 ~/tools/gradle-7.5/bin/gradle assembleDebug
   ```

   Or if you have Gradle installed globally:
   ```bash
   gradle assembleDebug
   ```

5. Build the release APK (signed with `app/release.keystore`):
   ```bash
   JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64 ~/tools/gradle-7.5/bin/gradle assembleRelease
   ```

6. The APKs will be generated at:
   - Debug: `app/build/outputs/apk/debug/app-debug.apk`
   - Release: `app/build/outputs/apk/release/app-release.apk`

### Building with Android Studio

1. Open the `android` directory in Android Studio
2. Sync the project with Gradle files
3. Build > Make Project or Build > Build Bundle(s) / APK(s) > Build APK(s)

## Release Signing

The release APK is signed with a generated keystore for testing purposes. For production deployment, you should:

1. Generate your own keystore:
   ```bash
   keytool -genkeypair -v -keystore app/release.keystore -alias simpleproxy -keyalg RSA -keysize 2048 -validity 10000
   ```

2. Update the signing configuration in `app/build.gradle` with your keystore details

3. Never commit your keystore to version control

## Installation via USB (ADB)

### 1. Connect Your Smartphone

1. Connect your phone via USB cable
2. Enable **USB Debugging** on the phone:
   - Settings → About phone → tap "Build number" 7 times to enable Developer Options
   - Settings → Developer options → enable "USB debugging"
3. Accept the RSA fingerprint prompt on the phone screen
4. Verify connection:
   ```bash
   ~/Android/Sdk/platform-tools/adb devices
   ```
   You should see your device listed (e.g., `xxxxxxxx device`)

### 2. Install the APK

**Debug version** (recommended for testing — has debug symbols, easier troubleshooting via logcat):
```bash
~/Android/Sdk/platform-tools/adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

**Release version** (signed, optimized, but harder to debug):
```bash
~/Android/Sdk/platform-tools/adb install -r android/app/build/outputs/apk/release/app-release.apk
```

The `-r` flag reinstalls while keeping app data.

### 3. Which Version to Choose?

- **Install the debug version** for testing — it's specifically designed for development devices, and you'll be able to see detailed logs:
  ```bash
  ~/Android/Sdk/platform-tools/adb logcat -s SimpleProxyBridge:V SimpleProxyVPN:V SimpleProxyVpnService:V
  ```
- The release version is also installable (it's signed with the generated keystore), but provides no debugging benefits for personal testing.
- **Debug and release APKs are signed with different keys**: installing one over the other
  fails with `INSTALL_FAILED_UPDATE_INCOMPATIBLE`. Uninstall first — that wipes the app's
  saved profile list (server IP, port, password, XOR key, profile names).

### 4. After Installation

1. Open **SimpleProxyVPN** app on the phone — the entry screen is the **profile list**
   (no keyboard, no auto-saving). Tap **+** to create a profile.
2. Fill in the profile form (name defaults to the server IP if left empty) and tap
   **Save**; then tap **Start** — grant the VPN permission when prompted.
   Alternatively tap the play icon on a complete profile in the list.
3. Check the status shows "Running" and test connectivity.

### One-Time Install via Gradle (Alternative)

You can also let Gradle build and install in one step:
```bash
cd android && /path/to/gradle-7.5/bin/gradle installDebug
```

### Manual Installation (without ADB)

1. Transfer the APK to your Android device
2. Enable "Unknown sources" in your device settings (Settings > Security > Unknown sources)
3. Install the APK
4. Grant necessary permissions when prompted (especially VPN permissions)

## Debugging on a Connected Phone

### Getting Logs via ADB

1. **Check that the phone is connected:**
   ```bash
   ~/Android/Sdk/platform-tools/adb devices
   ```
   You should see your device listed (e.g., `021f385e0005  device`)

2. **View recent crash logs (dump mode):**
   ```bash
   ~/Android/Sdk/platform-tools/adb logcat -d | grep -iE "FATAL|AndroidRuntime|simpleproxy"
   ```
   The `-d` flag dumps the existing log buffer and exits.

3. **Live-stream application logs while reproducing an error** (press Ctrl+C to stop):
   ```bash
   ~/Android/Sdk/platform-tools/adb logcat -s SimpleProxyBridge:V SimpleProxyVPN:V SimpleProxyVpnService:V AndroidRuntime:E
   ```
   Tags: `SimpleProxyBridge` = Go bridge (tun2socks engine, `tunnel established to <host>:<port> via <vps>:7000`),
   `SimpleProxyVPN` = JNI shim, `SimpleProxyVpnService` = Kotlin service.
   Verify DNS + traffic end-to-end from the device shell:
   ```bash
   adb shell ping -c2 example.com                          # resolution proves the DNS-over-TCP bridge works
   adb shell curl -sI -m10 https://example.com | head -3   # full HTTPS through the XOR tunnel
   ```

4. **Dump the full log to a file for offline analysis:**
   ```bash
   ~/Android/Sdk/platform-tools/adb logcat -d > /tmp/phone_log.txt
   ```

5. **Clear the log buffer before reproducing an error** (so you only see fresh entries):
   ```bash
   ~/Android/Sdk/platform-tools/adb logcat -c
   ```
   Then reproduce the error and run the dump command above.

### Typical Debug Workflow

1. Clear logs: `adb logcat -c`
2. Start live log stream in one terminal: `adb logcat -s SimpleProxyBridge:V SimpleProxyVPN:V AndroidRuntime:E`
3. Reproduce the error in the app on the phone
4. Copy the stack trace from the log output
5. Fix the code, rebuild (`gradle assembleDebug`), reinstall (`adb install -r ...`), repeat

### Notes

- Native (C/JNI/Go) crashes appear as `FATAL EXCEPTION` with `AndroidRuntime` tag, or as native signals (`signal 11 (SIGSEGV)`, `signal 6 (SIGABRT)`) with `libc`/`DEBUG` tags.
- The Go bridge logs directly to logcat under the `SimpleProxyBridge` tag (via `__android_log_print` in `bridge/native.c`); the thin JNI shim uses `SimpleProxyVPN`.
- If you edited `android/bridge/*.go` or `bridge/native.c` but the behavior didn't change, you almost certainly forgot `./build_bridge.sh` — Gradle ships the stale prebuilt `.so`.
- `adb install -r <apk>` reinstalls the app while keeping its data/preferences.
- If the app was force-stopped or crashed, restart it manually from the launcher before reproducing.

This Android application provides a VPN service that tunnels traffic through the simple-proxy XOR obfuscated relay chain (obfuscation, not cryptography).

## Features

- VPN service using Android's VpnService
- XOR obfuscated traffic to remote proxy server
- HMAC-SHA256 authentication
- **Named profiles** (v2rayNG-style list): add, edit, delete, start/stop from the list;
  the running profile is highlighted green; starting another profile stops the current one
- Configurable server settings per profile (name, server IP/port, XOR key, password,
  local proxy port, DNS); fields are saved only on **Save** or **Start**
- Foreground service with persistent notification
- Support for Android 7+ (API 24+)

## Project Structure

```
android/
├── app/
│   ├── build.gradle          # App module build configuration
│   ├── proguard-rules.pro    # ProGuard configuration
│   └── src/
│       └── main/
│           ├── AndroidManifest.xml
│           ├── java/com/example/simpleproxyvpn/
│           │   ├── MainActivity.kt           # Two-screen UI: profile list + profile form
│           │   ├── Profile.kt                # Profile model (name, server, XOR key, password, ...)
│           │   ├── ProfileStore.kt           # Profiles in SharedPreferences JSON (+ legacy migration)
│           │   ├── ProfileAdapter.kt         # RecyclerView adapter for the profile list
│           │   └── SimpleProxyVpnService.kt  # VPN service implementation
│           ├── jni/
│           │   ├── CMakeLists.txt            # Thin shim build (links prebuilt Go bridge)
│           │   └── simpleproxy_vpn.c         # JNI shim: config/TUN fd ferry + protect callback
│           ├── jniLibs/
│           │   └── <abi>/libsimpleproxy_bridge.so  # Prebuilt Go bridge (build_bridge.sh output)
│           └── res/
│               ├── layout/
│               │   ├── activity_main.xml      # Profile list (entry screen)
│               │   ├── activity_profile.xml   # Profile form (fields + logs)
│               │   └── item_profile.xml       # One profile row
│               ├── values/
│               │   ├── strings.xml           # String resources
│               │   ├── colors.xml            # Color resources
│               │   └── themes.xml            # Theme resources (NoActionBar, DayNight)
│               ├── values-night/
│               │   └── colors.xml            # Night variants (secondary_text)
│               ├── drawable/
│               │   ├── ic_launcher_foreground.xml  # App icon
│               │   ├── ic_add.xml / ic_arrow_back.xml / ic_edit.xml
│               │   ├── ic_delete.xml / ic_play_arrow.xml / ic_stop.xml
│               │   └── bg_profile.xml / bg_profile_active.xml  # Row backgrounds
│               └── xml/
│                   ├── backup_rules.xml      # Backup configuration
│                   └── data_extraction_rules.xml  # Data extraction rules
├── bridge/
│   ├── bridge.go             # Go engine: tun2socks gVisor netstack + XOR tunnel client
│   ├── native.c / native.h   # C trampoline (protect callback) + logcat logging
│   └── go.mod                # replace github.com/xjasonlyu/tun2socks/v2 => ../third_party/tun2socks
├── third_party/tun2socks/    # Vendored tun2socks + gVisor netstack
├── build_bridge.sh           # Cross-builds the Go bridge into jniLibs (run before gradle!)
├── build.gradle              # Root build configuration
├── settings.gradle           # Project settings
├── gradle.properties         # Gradle configuration
└── gradle/wrapper/
    └── gradle-wrapper.properties  # Gradle wrapper configuration (no gradlew script in repo)
```

## Building the App

1. Open the project in Android Studio, or use the command line — build the Go bridge
   first (bridge changes only), then assemble with Gradle 7.5 under JDK 11:

```bash
cd android
./build_bridge.sh
JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64 ~/tools/gradle-7.5/bin/gradle assembleDebug
JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64 ~/tools/gradle-7.5/bin/gradle assembleRelease
```

2. The APKs will be generated at:
   - Debug: `app/build/outputs/apk/debug/app-debug.apk`
   - Release: `app/build/outputs/apk/release/app-release.apk`

## Profiles

Profiles are stored as a JSON array (`PROFILES_JSON`) plus the running profile id
(`ACTIVE_PROFILE_ID`) in the `SimpleProxyPrefs` SharedPreferences file. On first
launch after the profiles UI was introduced, the legacy single-config keys
(`SERVER_IP`, `SERVER_PORT`, `XOR_KEY`, `PASSWORD`, `LOCAL_PROXY_PORT`, `DNS`) are
migrated into one profile. A profile is **complete** (play/stop shown in the list)
when the server IP is non-empty, the port is 1–65535, the XOR key parses as hex
0–255, and the password is non-empty. The per-profile "Local Proxy Port" and "DNS"
fields are saved but do not reach the engine (DNS servers are hardcoded to
1.1.1.1 / 8.8.8.8 in the `VpnService.Builder`).

## Usage

1. Install the APK on your Android device
2. Open the SimpleProxyVPN app — the profile list opens (no keyboard)
3. Tap **+** to add a profile, or tap an existing row / the pencil to edit it
4. Configure the profile:
   - Name: Display name (defaults to the server IP when left empty)
   - Server IP: The IP address of your remote proxy server
   - Server Port: The port of your remote proxy server
   - XOR Key: The XOR key in hexadecimal
   - Password: The authentication password
   - Local Proxy Port: Optional local proxy port (saved, not used by the engine)
   - DNS: DNS server to use (saved, not used by the engine)
5. Tap **Save** to persist the profile. Edits are not saved automatically — going
   back with unsaved changes asks to discard them
6. Tap **Start** (or the play icon in the list) to initiate the VPN connection;
   starting another profile stops the running one first. Grant the VPN permission
   when prompted
7. Tap **Stop** (or the stop icon) to disconnect. A running profile cannot be deleted

## Technical Details

- The data plane is a Go c-shared library (`android/bridge/bridge.go`) embedding tun2socks'
  gVisor netstack (real TCP/IP stack); `libsimpleproxy_vpn.so` is a thin JNI shim that hands
  the TUN fd and settings to the Go engine
- Implements the simple-proxy protocol with XOR obfuscation and HMAC-SHA256 authentication
  (Go side uses stdlib `crypto/hmac`/`crypto/sha256`, byte-compatible with the desktop `hmac.c`)
- DNS (UDP/53) from the TUN is bridged to DNS-over-TCP through the tunnel (fresh authenticated
  tunnel per query); other UDP is rejected so apps fall back to TCP
- Uses Android's VpnService to create a virtual network interface
- Runs as a foreground service with persistent notification
- Every tunnel socket is `VpnService.protect()`-ed before `connect()` (via the C trampoline
  `goBridgeProtect`) to avoid routing loops

## Security Note

The XOR encryption used in this application is for obfuscation purposes only and does not provide strong cryptographic security. For sensitive data, consider using a proper VPN protocol like OpenVPN or WireGuard.

## Testing Checklist

- [ ] App opens on the profile list (no keyboard, no auto-saving)
- [ ] Add / edit / delete a profile; name defaults to the server IP when empty
- [ ] Going back with unsaved edits prompts to discard; Save / Start persist
- [ ] Play/stop icons only for complete profiles; running profile is green
- [ ] Starting a second profile stops the first; a running profile cannot be deleted
- [ ] Verify "Auth OK" status upon connection
- [ ] Ensure no routing loops occur for the VPS IP
- [ ] Test browser functionality through the VPN
- [ ] Test messaging apps like Telegram
- [ ] Verify behavior when screen is locked/unlocked
- [ ] Test "Stop" functionality from notification