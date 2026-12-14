# Feasibility Report — Galaxy Hotspot Access Manager (Native SoftAP POC)

**Status:** Phase 0–3 Code & Diagnostic Harness Built; **Physical Galaxy S23 Ultra Field Validation Pending**  
**Application ID:** `com.aistudio.hotspotpoc.kxmpzq`  
**Execution Environment Note:** Built and verified in a headless cloud Android build environment without an attached physical Galaxy S23 Ultra or ADB device. Therefore, no fabricated device results are reported below; all real-device capability verdicts must be captured on the target handset using the app's built-in **Phase 0 Probe** and **Copy Diagnostic Report** export.

---

## 1. Architecture Summary

This POC tests native Samsung SoftAP admission control without VPN/TUN/gVisor, root hacks, or `LocalOnlyHotspot`:

- **Unprivileged App Process (`uid = 10xxx`):** Runs Jetpack Compose UI, `HotspotRepository`, `ConfigBackupStore` (DataStore), `VerificationMonitor`, and local fallback `SoftApReflectionInspector`.
- **Shizuku UserService (`SoftApPrivilegedService` via `ISoftApPrivilegedService.aidl`):** Runs inside Shizuku's actual execution UID (`uid = 2000` ADB shell or `uid = 0` root) with `com.android.shell` context resolution when `uid == 2000` to avoid AppOps package-ownership mismatches.
- **No Fake Enforcement:** Every mutating action (`BLOCK`, `ALLOW`, `RESTORE`) requires explicit confirmation, captures an atomic `SoftApConfiguration` backup first, preserves unrelated SoftAP fields via `SoftApConfiguration.Builder(existingConfig)`, and runs a bounded 10-second `VerificationMonitor` observation window before reporting `VERIFIED_BLOCKED`, `CALL_SUCCEEDED_ENFORCEMENT_UNVERIFIED`, or `NOT_ENFORCED`.

---

## 2. Phase 0 API & Permission Matrix (AOSP / Samsung Baseline)

| API Surface | Required Permission / Privilege | Unprivileged App (`uid=10xxx`) | Shizuku ADB Shell (`uid=2000`) | Shizuku Root (`uid=0`) / System App |
|---|---|---|---|---|
| `WifiManager.getWifiApState()` / `isWifiApEnabled()` | `ACCESS_WIFI_STATE` (or hidden API exemption) | Expected `DENIED` or restricted depending on OEM SDK enforcement | Probed live at runtime; often `GRANTED` or `SecurityException` depending on One UI build | Typically `AUTHORIZED` |
| `WifiManager.registerSoftApCallback(Executor, SoftApCallback)` | `NETWORK_SETTINGS` or `MAINLINE_NETWORK_STACK` (`signature\|privileged`) | `SUPPORTED_BUT_PERMISSION_DENIED` (`SecurityException`) | **Unestablished on One UI:** AOSP `WifiServiceImpl` checks `NETWORK_SETTINGS` (not granted to `shell` UID 2000 unless Samsung grants an OEM exemption) | `SUPPORTED_AND_AUTHORIZED` when `uid=0` or platform-signed |
| `WifiManager.getSoftApConfiguration()` | `NETWORK_SETTINGS` or `OVERRIDE_WIFI_CONFIG` | `SUPPORTED_BUT_PERMISSION_DENIED` | **Unestablished on One UI:** Typically `SecurityException` for `uid=2000` on AOSP 13–16 | `SUPPORTED_AND_AUTHORIZED` |
| `WifiManager.setSoftApConfiguration(SoftApConfiguration)` | `NETWORK_SETTINGS` or `OVERRIDE_WIFI_CONFIG` | `SUPPORTED_BUT_PERMISSION_DENIED` | **Unestablished on One UI:** Expected `SecurityException` for `uid=2000` unless OEM/shell exemption exists | `SUPPORTED_AND_AUTHORIZED` |
| `SoftApCapability.SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT` | Delivered via `SoftApCallback.onCapabilityChanged` | Requires `SoftApCallback` | Probed live once `onCapabilityChanged` fires | Hardware/driver dependent (`config_wifiSofapClientForceDisconnectSupported`) |
| `SoftApCallback.onBlockedClientConnecting` | Delivered via `SoftApCallback` | Requires `SoftApCallback` | Probed live at runtime | Used by `VerificationMonitor` to prove rejoin refusal |
| `SemWifiManager` (`context.getSystemService("sem_wifi")`) | Samsung proprietary MHS / SoftAP permissions | `SecurityException` / restricted | Dynamically inventoried at runtime (`sem_wifi` methods matching `softap`, `wifiap`, `mhs`, `client`, `block`, `allow`) | Dynamically inventoried at runtime |
| `TetheringManager.registerTetheringEventCallback` | `TETHER_PRIVILEGED` (`signature\|privileged`) | `PERMISSION_DENIED` | Typically `PERMISSION_DENIED` for `uid=2000` (`TETHER_PRIVILEGED` is `signature\|privileged`) | `AUTHORIZED` when `uid=0` |

---

## 3. GO / NO-GO Decision Criteria (To Execute on Galaxy S23 Ultra)

1. Install the built APK (`Hotspot POC`) on the Samsung Galaxy S23 Ultra with Shizuku running in Wireless Debugging (`uid=2000`) mode.
2. Grant Shizuku permission inside the app and inspect the **Capability Matrix (Phase 0)** and **API & Samsung Framework Inventory** cards:
   - **GO (Proceed to AT-02..AT-11):** `CLIENT_DISCOVERY`, `READ_SOFTAP_CONFIG`, and `WRITE_CLIENT_POLICY` report `SUPPORTED_AND_AUTHORIZED` from `uid=2000`, AND `AT-04` / `AT-05` demonstrate real client disassociation and blocked rejoin while client B stays online.
   - **NO_GO (Expected AOSP Permission Boundary for `uid=2000`):** If `READ_SOFTAP_CONFIG` or `WRITE_CLIENT_POLICY` reports `SUPPORTED_BUT_PERMISSION_DENIED` with `SecurityException` mentioning `NETWORK_SETTINGS` or `OVERRIDE_WIFI_CONFIG`:
     - **Why:** Android restricts SoftAP client admission lists to `signature|privileged` system apps (`com.android.settings` / `com.samsung.android.settings`), which non-rooted ADB shell `uid=2000` does not hold.
     - **Next Step / Alternative Equipment:** Use Samsung's built-in One UI Mobile Hotspot "Allowed devices only" UI manually, test with a platform-signed/system-privileged build on owned hardware, or offload hotspot + captive-portal / MAC admission control to an external travel router (e.g., OpenWrt / GL.iNet) controlled over a local management API.
