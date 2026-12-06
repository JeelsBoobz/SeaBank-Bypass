# SeaBank Risk Bypass — LSPosed module

Mematikan reaksi dan laporan SPS (Shopee Security) di SeaBank. Semua app
dianggap trusted: tidak ada package/accessibility yang difilter. Yang
dilumpuhkan hanya callback hasil verdict, jadi app berperilaku seolah tidak ada
app berisiko dan tidak mengirim laporan malware ke server.

- Target: `id.co.bankbkemobile.digitalbank` (SeaBank 3.56.0)
- Module package: `com.jeelsboobz.seabankbypass`
- Label: **SeaBank Risk Bypass**
- Entry: `com.jeelsboobz.seabankbypass.MainHook`
- Scope: `id.co.bankbkemobile.digitalbank` (`res/values/arrays.xml`)

## Alur deteksi

```
libshpssdk_bank.so (native)
  ├─ SPSResultCallback.result(List)
  │    -> luncher.f$a#result        -> toast + kill (security.b.m4595)
  ├─ SPSExtResultCallback.result(List)
  │    -> luncher.a#result          -> RiskDataManager.updateData(type)
  └─ SPSExtCallbackAdapter.pollResult(SPSType/Map)
       -> security.b$a#pollResult   -> kill (m4595) + updateData(100/101)
```

`RiskDataManager.updateData` adalah jalur upload ke server:

```
updateData(100) -> reportMalwareRisk     -> event MALWARE_DETECTED
updateData(101) -> reportScreenShareRisk -> event SCREEN_SHARE_DETECTED
```

## Yang di-hook (`BypassHooks.java`, 3 method)

1. `com.shopee.bke.digitalbank.luncher.f$a#result`
   List verdict (ROOT / EMULATOR / INSTALL_RISK_APP). Ditelan → tidak ada
   toast, tidak ada kill.
2. `com.shopee.bke.digitalbank.luncher.a#result`
   Hasil `getExtRiskAsync`. Ditelan → `updateData` tidak jalan.
3. `com.shopee.bke.digitalbank.security.b$a#pollResult`
   Poll verdict. Ditelan → kill dan `updateData(100/101)` tidak jalan.

Tidak ada hook package manager, accessibility, toast, kill guard, atau
environment hardening.

## Build

Android Studio / Gradle:

```sh
./gradlew assembleRelease
```

`compileSdk 33`, `minSdk 26`, target 33, Xposed API 82.

## Install

```sh
su -c 'pm install -r SeaBankRiskBypass_v1.1.apk'
```

LSPosed Manager:
1. Aktifkan module **SeaBank Risk Bypass**.
2. Scope: centang **SeaBank**.
3. Force stop SeaBank, buka lagi.

## Verifikasi

```sh
logcat | grep SeaBankBypass
```

Harus muncul:

```
[SeaBankBypass] hooks installed
[SeaBankBypass] blocked com.shopee.bke.digitalbank.luncher.f$a#result
[SeaBankBypass] blocked com.shopee.bke.digitalbank.luncher.a#result
[SeaBankBypass] blocked com.shopee.bke.digitalbank.security.b$a#pollResult
```

Kalau muncul `not found: <class>`, versi app berubah dan nama class perlu
dicek ulang.

## Batasan

- Bypass hanya di sisi Java/app. SDK native tetap berjalan (termasuk di proses
  terpisah) dan risk token tetap dihitung serta dikirim.
- Verdict dari backend (mis. login `4067065`) tidak bisa dicabut dari client.
- Play Integrity / attestation perangkat tidak disentuh.

## Lisensi

GPLv3 — lihat `LICENSE.md`.
