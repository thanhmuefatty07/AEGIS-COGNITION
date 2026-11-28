# AEGIS macOS Bluetooth Helper (`aegis-bt-helper`)

**Verification Status:** **`NOT VERIFIED`** on this Windows host (requires `swift build` and Aqua GUI `gui/<uid>` TCC Bluetooth permission grant on macOS).

## Purpose
Over headless macOS SSH sessions (`launchctl managername = Background`), CoreBluetooth `CBCentralManager`/`CBPeripheralManager` callbacks are silently withheld (`CBManager.authorization = 0 [notDetermined]`) and `IOBluetoothHostController.default()` blocks. Running `aegis-bt-helper` inside a signed `.app` bundle (`LSUIElement=true`, `NSBluetoothAlwaysUsageDescription`) in the macOS Aqua GUI session bridges headless `aegis-transport` over a `0600` Unix domain socket (`AEGIS_BT_UDS_PATH` or `~/Library/Caches/aegis-bt-helper.sock`).

## Build & Sign (on macOS)
```bash
cd macos/aegis-bt-helper
swift build -c release
```
Package the resulting binary with `Info.plist` into `aegis-bt-helper.app`, codesign, and launch inside the user's Aqua session (`open aegis-bt-helper.app`).
