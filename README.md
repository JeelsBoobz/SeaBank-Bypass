# SeaBank Bypass — LSPosed module

Bypass Detection for SeaBank.

- Target: `id.co.bankbkemobile.digitalbank` (SeaBank 3.56.0)
- Module package: `com.jeelsboobz.seabankbypass`
- Entry: `com.jeelsboobz.seabankbypass.MainHook`
- Scope: `id.co.bankbkemobile.digitalbank` (declared in `res/values/arrays.xml`)

## Detection chain (hasil reversing)

```
libshpssdk_bank.so (native, Shopee SPS SDK)
  └─ com.shopee.shpssdkbank.SHPSSDK
       ├─ getRiskSync(Context)                      -> List<SPSType>
       ├─ getRiskAsync(Context, SPSResultCallback)  -> result(List<SPSType>)
       └─ Builder.callback(SPSCallback)
            ├─ pollResult(SPSType)                  ROOT/EMULATOR/DEBUG/HOOK/INSTALL_RISK_APP
            └─ SPSExtCallbackAdapter.pollResult(Map) 100 malware, 101 screenshare
  └─ com.shopee.bke.digitalbank.security.b
       ├─ m4605(type) -> EventBus (toast + UI)
       └─ m4595()     -> finishAffinity + killProcess + System.exit after 1000 ms
  └─ com.shopee.bke.digitalbank.container.user.risk.RiskDataManager.updateData()
```

`security.b` dan `luncher.f$a` memakai nama method obfuscated (unicode), jadi
hook dipasang di API SDK yang namanya asli plus di class callback konkret
(`getDeclaredMethods()`), bukan di `m4595()`.

## Yang di-hook (`BypassHooks.java`)

1. `SHPSSDK.getRiskSync` / `getExtRiskSync` → selalu `[]`.
2. `SHPSSDK.getRiskAsync` / `getExtRiskAsync` → class callback asli di-hook;
   `result(...)` ditelan sebelum sampai ke app.
3. `SHPSSDK$Builder.callback` → `pollResult(SPSType)` dan `pollResult(Map)` /
   `pollGrayResult(Map)` milik instance callback ditelan.
4. `SPSCallbackAdapter` / `SPSExtCallbackAdapter` → jaring pengaman untuk
   callback lain yang tidak override.
5. `RiskDataManager.updateData` → abaikan tipe 100/101/199.
6. Hardening environment:
   - `SystemProperties.get/getInt/getLong/getBoolean`: `ro.debuggable`,
     `ro.secure`, `ro.build.tags/type`, verified boot, warranty bit, qemu, ADB.
   - `Debug.isDebuggerConnected` / `waitingForDebugger` → false.
   - `File.exists` → false untuk path `su`, magisk, supersu, frida, xposed,
     lsposed, riru, zygisk, kernelsu.
   - `ClassLoader.loadClass` → `ClassNotFoundException` (via
     `param.setThrowable`, tanpa log "Exception in hooker") untuk
     `de.robv.android.xposed.*`, `org.lsposed.*`, `io.github.libxposed.*`
     (memutus `DeviceUtils.isXposedExists`).
   - `ApplicationPackageManager.getPackageInfo/getApplicationInfo` → blocklist
     paket root/hook; `getInstalledPackages/getInstalledApplications` difilter.
7. Kill guard: setelah verdict risiko dicegat, selama 5 menit
   `System.exit`, `Runtime.exit/halt`, `Process.killProcess(self)`, dan
   `Activity.finishAffinity` diblokir (re-arm tiap verdict baru).

## Build

Android Studio / Gradle: buka folder ini, jalankan `assembleRelease`.
`app/build.gradle` memakai `compileSdk 33`, `minSdk 26`, Xposed API 82.

Toolchain on-device: javac 21 (`-source/-target 8`), d8, aapt2, zipalign,
apksigner, `toolchain/android-28.jar`, `app/libs/XposedBridgeApi-82.jar`.
Keystore debug dibuat otomatis (`debug.keystore`, pass `android`).

## Install

```sh
su -c 'pm install -r /sdcard/SeaBankBypass_v1.0.apk'
```

Lalu di LSPosed Manager:
1. Aktifkan module **SeaBank Bypass**.
2. Scope: centang **SeaBank** (`id.co.bankbkemobile.digitalbank`).
3. Force stop SeaBank, buka lagi.

## Verifikasi

```sh
logcat -s LSPosed-Bridge | grep SeaBankBypass
```

Harus muncul `hooks installed`. Saat verdict risiko benar-benar datang akan ada
`blocked <Class>#<method>` + `kill guard armed`. Kalau muncul `hookSpsSdk: ...` /
`hookToasts: ...`, class target berubah (versi app baru) dan perlu re-check.

## Batasan

- Ini bypass **enforcement lokal** (kill/toast/block UI). SDK tetap menghitung
  risk token (`getRiskToken`) yang dikirim ke server; backend tetap bisa memberi
  skor risiko/limit. Modul ini tidak memalsukan token tersebut.
- Deteksi native yang berjalan di proses terpisah tetap jalan; yang dicegah
  adalah hasilnya sampai ke callback Java dan aksi kill-nya.
- Play Integrity / attestation perangkat tidak disentuh.
- Nama class SDK (`com.shopee.shpssdkbank.*` dan `RiskDataManager`) stabil antar
  versi; method non-SDK di `security.b` tidak dipakai karena obfuscated.

## Lisensi

Proyek ini mengikuti **GPLv3** (lihat `LICENSE.md`).
