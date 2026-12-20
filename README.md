# BlueKey Web Flasher

**Live site:** <https://bluekey-flasher.zhiyi-25c.workers.dev>  
**Firmware source:** <https://github.com/zhiyi7/bluekey>

A standalone, zero-setup browser firmware flasher for [BlueKey](https://github.com/zhiyi7/bluekey). No ESP-IDF, Pico SDK, or Python environment is required — pick your board, flash size, and build type, then flash directly from Chrome or Edge.

[中文说明](#中文说明)

## Supported Boards

| Board | Flash Size | Flashing Method |
| --- | --- | --- |
| **ESP32-S3 SuperMini** | `4 MiB` / `8 MiB` | Web Serial (`esptool-js`) — **Full Partition Flash** (first time) or **App Firmware Only** (keeps Vault & BLE pairings) |
| **RP2350-Zero** | `4 MiB` | Direct UF2 write (Chrome/Edge File System Access API) or download & drag onto the `RP2350` BOOTSEL drive |

## Build Types: Community-Signed vs Unsigned

### 1. BlueKey Signed (Community Key)
Built automatically from open-source `zhiyi7/bluekey` commits in GitHub Actions and signed with dedicated community signing keys (public keys in [`keys/`](./keys/)).

- **What it guarantees**
  - Origin and integrity: verifiable independently with `espsecure` (ESP32-S3) or `picotool` (RP2350-Zero) against the published public keys.
  - Compatible with Secure Boot V2 / RP2350 bootkey verification if you later enable hardware protection on your own board.
  - SHA-256 checked in the browser before flashing.
- **What it does NOT guarantee**
  - Does **not** automatically enable eFuse / OTP hardware protection. On a board without hardware protection enabled, someone with physical USB access can flash different firmware.
  - Does **not** prevent physical hardware attacks, side-channel attacks, or bugs in the firmware itself.
  - Still relies on trusting the GitHub Actions CI pipeline. For zero third-party trust, build from source and sign with your own private keys.
- **Key custody & remote data access**
  - Dedicated community private keys (separate from maintainer personal keys) are controlled by the project maintainer (`zhiyi7`) and stored only as encrypted **GitHub Actions Secrets** (`BLUEKEY_COMMUNITY_S3_SIGNING_KEY`, `BLUEKEY_COMMUNITY_RP2350_SIGNING_KEY`). They are never committed to this repo or sent to browsers.
  - Holding the signing key gives **zero** remote access to your hardware, Vault records, passkeys, OATH secrets, or PINs. BlueKey has no cloud backend, no telemetry, and no auto-update mechanism.
  - **Honest caveat:** If you later voluntarily download and flash a future malicious update signed by that key, that code could access device data once executed. You can always audit the source, verify builds, or sign with your own key.

### 2. Unsigned (Testing Only)
Provided strictly for testing and evaluation on development boards **without hardware protection enabled**. Do **not** store real credentials, passkeys, or sensitive data on unsigned builds. No security warranty or authenticity guarantee is provided.

## ESP32-S3 Flashing Modes

| Difference | Full Partition Flash (First Time) | App Firmware Only (Update) |
| --- | --- | --- |
| When to use | Brand-new boards, migrating from other firmware, or rebuilding a mismatched layout | Boards already running the matching BlueKey layout that just need a firmware update |
| Regions written | `bootloader` + `partition-table` (+ `ota_data` on 8 MiB) + `app` | `app` partition only (`0x010000` on 4 MiB, `0x020000` on 8 MiB) |
| Partition table | Newly written / overwritten | Verified via MD5 only — never modified |
| Vault & BLE pairings | Old data from another layout becomes unusable | Preserved untouched |

## Automation (GitHub Actions)

[`.github/workflows/build-and-deploy.yml`](./.github/workflows/build-and-deploy.yml) builds all 6 open-source default-identity targets (`ESP32-S3 4/8 MiB` × signed/unsigned + `RP2350-Zero 4 MiB` × signed/unsigned), verifies signatures, generates `manifest.json`, runs tests, and deploys to Cloudflare when `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` secrets are configured.

Required repository secrets:
- `BLUEKEY_COMMUNITY_S3_SIGNING_KEY` — RSA-3072 private PEM matching [`keys/community-s3.pub.pem`](./keys/community-s3.pub.pem)
- `BLUEKEY_COMMUNITY_RP2350_SIGNING_KEY` — secp256k1 private PEM matching [`keys/community-rp2350.pub.pem`](./keys/community-rp2350.pub.pem)

Optional auto-deploy secrets:
- `CLOUDFLARE_API_TOKEN`
- `CLOUDFLARE_ACCOUNT_ID`

## Local Development

```sh
node --test tests/plan.test.mjs
python3 scripts/serve.py
```

Open <http://127.0.0.1:8788/>. Build artifacts (`dist/firmware/`, `dist/manifest.json`, `.wrangler/`) are excluded via `.gitignore` and never committed to this repository.

## Language Support

Automatically detects your browser language (`zh*` → 中文, otherwise English) and provides a manual `EN / 中文` switcher in the header.

---

## 中文说明

**在线地址：**<https://bluekey-flasher.zhiyi-25c.workers.dev>  
**固件源码：**<https://github.com/zhiyi7/bluekey>

独立的 [BlueKey](https://github.com/zhiyi7/bluekey) 浏览器在线刷机工具，免装 ESP-IDF、Pico SDK 或 Python 环境，打开 Chrome / Edge 即可刷写 **ESP32-S3（4/8 MiB）** 与 **RP2350-Zero（4 MiB）**。

- **社区签名版**：由 GitHub Actions 使用独立社区密钥对签名（公钥公开在 [`keys/`](./keys/)，私钥仅以加密 Secret 存放在本仓库 Actions Credentials 中）。无法在没有物理接触硬件的情况下远程读取设备数据；但不自动开启硬件保护，也不能替代你自己构建和自签。
- **无签名版**：仅用于未开启硬件保护开发板的功能体验与测试，不提供任何安全保证。
- **ESP32-S3 两种模式**：
  - **首次全分区刷写**：写入 `bootloader`、分区表、`ota_data`（8 MiB）和应用固件，建立完整 BlueKey 分区布局。
  - **仅刷应用固件**：先校验分区表 MD5，只更新应用分区，保留现有 Vault 数据与蓝牙配对。
- **语言**：默认根据浏览器语言自动显示中文或英文，也可在右上角手动切换。
- 本仓库不包含任何私钥、固件二进制产物或第三方厂商 USB 描述符。
