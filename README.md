# SteadKey Web Portal (Manager + Flasher)

**Live portal:** <https://steadkey-flasher.zhiyi-25c.workers.dev>
- **Web Manager (BLE / USB):** <https://steadkey-flasher.zhiyi-25c.workers.dev/manage/>
- **Web Flasher (USB):** <https://steadkey-flasher.zhiyi-25c.workers.dev/flash/>

**Firmware & manager source:** <https://github.com/zhiyi7/steadkey>

A public Cloudflare Worker serves both the SteadKey **Web Manager** (`/manage/`) and **Web Flasher** (`/flash/`) behind a minimal portal homepage (`/`). No ESP-IDF, Pico SDK, or Python environment is required — pick your board, flash size, and build type, then flash directly from Chrome or Edge.

[中文说明](#中文说明)

## Supported Boards

| Board | Flash Size | Flashing Method |
| --- | --- | --- |
| **ESP32-S3 SuperMini** | `4 MiB` / `8 MiB` | Web Serial (`esptool-js`) — **Full Partition Flash** (first time) or **App Firmware Only** (keeps Vault & BLE pairings) |
| **RP2350-Zero** | `2 MiB` / `4 MiB` | Direct UF2 write (Chrome/Edge File System Access API) or download & drag onto the `RP2350` BOOTSEL drive |

## Build Types: Community-Signed vs Unsigned

### 1. SteadKey Signed (Community Key)
Built automatically from open-source `zhiyi7/steadkey` commits in GitHub Actions and signed with dedicated community signing keys (public keys in [`keys/`](./keys/)).

- **What it guarantees**
  - Origin and integrity: verifiable independently with `espsecure` (ESP32-S3) or `picotool` (RP2350-Zero) against the published public keys.
  - Compatible with Secure Boot V2 / RP2350 bootkey verification if you later enable hardware protection on your own board.
  - SHA-256 checked in the browser before flashing.
- **What it does NOT guarantee**
  - Does **not** automatically enable eFuse / OTP hardware protection. On a board without hardware protection enabled, someone with physical USB access can flash different firmware.
  - Does **not** prevent physical hardware attacks, side-channel attacks, or bugs in the firmware itself.
  - Still relies on trusting the GitHub Actions CI pipeline. For zero third-party trust, build from source and sign with your own private keys.
- **Key custody & remote data access**
  - Dedicated community private keys (separate from maintainer personal keys) are controlled by the project maintainer (`zhiyi7`) and stored only as encrypted **GitHub Actions Secrets** (`STEADKEY_COMMUNITY_S3_SIGNING_KEY`, `STEADKEY_COMMUNITY_RP2350_SIGNING_KEY`) in `zhiyi7/steadkey`. They are never committed to either repo or sent to browsers.
  - Holding the signing key gives **zero** remote access to your hardware, Vault records, passkeys, OATH secrets, or PINs. SteadKey has no cloud backend, no telemetry, and no auto-update mechanism.
  - **Honest caveat:** If you later voluntarily download and flash a future malicious update signed by that key, that code could access device data once executed. You can always audit the source, verify builds, or sign with your own key.

### 2. Unsigned (Testing Only)
Provided strictly for testing and evaluation on development boards **without hardware protection enabled**. Do **not** store real credentials, passkeys, or sensitive data on unsigned builds. No security warranty or authenticity guarantee is provided.

## ESP32-S3 Flashing Modes

| Difference | Full Partition Flash (First Time) | App Firmware Only (Update) |
| --- | --- | --- |
| When to use | Brand-new boards, migrating from other firmware, or rebuilding a mismatched layout | Boards already running the matching SteadKey layout that just need a firmware update |
| Regions written | `bootloader` + `partition-table` + `app` | `app` partition only (`0x010000`) |
| Partition table | Newly written / overwritten | Verified via MD5 only — never modified |
| Vault & BLE pairings | Old data from another layout becomes unusable | Preserved untouched |

## Automation Architecture (Release → Sync → Deploy)

Firmware and the web UI deploy independently. The browser still uses the web flasher's origin: `steadkey-flasher` routes `/manifest.json` and `/firmware/*` to the private `steadkey-firmware` Worker via a Cloudflare service binding. All other files come from the web Worker.

1. Push a version tag (e.g. `v0.1.4`) to **`zhiyi7/steadkey`**.
   - Its `release.yml` workflow builds all 8 open-source targets (`ESP32-S3 4/8 MiB` × signed/unsigned + `RP2350-Zero 2/4 MiB` × signed/unsigned) using the tag as `PROJECT_VER`.
   - Signs community builds using `STEADKEY_COMMUNITY_S3_SIGNING_KEY` and `STEADKEY_COMMUNITY_RP2350_SIGNING_KEY` stored in `zhiyi7/steadkey` Actions Secrets.
   - Publishes all binaries + `release-manifest.json` to **`zhiyi7/steadkey` GitHub Releases**.
   - Sends a `repository_dispatch` (`steadkey-release`) event to `zhiyi7/steadkey-web-flasher` (when `FLASHER_DISPATCH_TOKEN` is set in `zhiyi7/steadkey`).
2. **`zhiyi7/steadkey-web-flasher`** runs [`.github/workflows/sync-and-deploy.yml`](./.github/workflows/sync-and-deploy.yml) (triggered only by `repository_dispatch` from `zhiyi7/steadkey` or manual `workflow_dispatch` — never by ordinary `push` to `main`):
   - Verifies every asset against `release-manifest.json`, stages binaries and the generated manifest under `.firmware-assets/`, and deploys them together via `wrangler deploy --config wrangler.firmware.jsonc`.
   - Leaves the current firmware deployment untouched when no upstream Release exists. Publish a new tag for new firmware bytes rather than replacing a published tag's files.
3. A UI change on `main` (or a `repository_dispatch` event `steadkey-web-updated` sent automatically by `zhiyi7/steadkey` when `web/**` changes on `main`) runs [Deploy Web Portal (Flasher + Manager)](.github/workflows/deploy-web.yml). It fetches `web/` from `zhiyi7/steadkey`, stages runtime files into `dist/manage/` via `scripts/sync_manage.py` (ignored by Git), runs tests, and deploys only `steadkey-flasher`; it neither downloads nor uploads any firmware. `dist/.assetsignore` also excludes any locally staged manifest and firmware from manual UI deployments.

Both workflows use the same existing Cloudflare deployment credentials; no object storage is needed. For a new Cloudflare account, deploy `steadkey-firmware` with a populated asset directory before enabling the UI service binding.

Secrets summary:
- In **`zhiyi7/steadkey`**:
  - `STEADKEY_COMMUNITY_S3_SIGNING_KEY` (RSA-3072 private PEM matching [`keys/community-s3.pub.pem`](./keys/community-s3.pub.pem))
  - `STEADKEY_COMMUNITY_RP2350_SIGNING_KEY` (secp256k1 private PEM matching [`keys/community-rp2350.pub.pem`](./keys/community-rp2350.pub.pem))
  - `FLASHER_DISPATCH_TOKEN` (optional fine-grained PAT with `Contents: Read and write` scoped to `zhiyi7/steadkey-web-flasher` for instant trigger)
- In **`zhiyi7/steadkey-web-flasher`**:
  - `CLOUDFLARE_API_TOKEN` (Cloudflare API token with Workers Scripts Edit permission)
  - `CLOUDFLARE_ACCOUNT_ID`

## Local Development

```sh
python3 scripts/sync_manage.py ../steadkey/web dist/manage
node --test tests/*.test.mjs
python3 scripts/serve.py
```

Open <http://127.0.0.1:8788/> (portal), <http://127.0.0.1:8788/flash/> (flasher), or <http://127.0.0.1:8788/manage/> (manager). Local preview can use files in `dist/firmware/` and `dist/manifest.json`. These, `dist/manage/`, and CI's `.firmware-assets/` are ignored by Git.

## Language Support

Automatically detects your browser language (`zh*` → 中文, otherwise English) and shares the saved preference (`localStorage["steadkey.lang"]`) across `/`, `/flash/`, and `/manage/`.

---

## 中文说明

**在线入口：**<https://steadkey-flasher.zhiyi-25c.workers.dev>（`/` 入口页，含「进入管理」与「Web Flasher」两个按钮）
- **网页管理（蓝牙 / USB）：**<https://steadkey-flasher.zhiyi-25c.workers.dev/manage/>
- **在线刷机（USB）：**<https://steadkey-flasher.zhiyi-25c.workers.dev/flash/>

**固件与管理页源码：**<https://github.com/zhiyi7/steadkey>

独立的 [SteadKey](https://github.com/zhiyi7/steadkey) 浏览器在线刷机工具，免装 ESP-IDF、Pico SDK 或 Python 环境，打开 Chrome / Edge 即可刷写 **ESP32-S3（4/8 MiB）** 与 **RP2350-Zero（2/4 MiB）**。

- **社区签名版**：在 `zhiyi7/steadkey` 打 `v*` tag 时由 GitHub Actions 使用独立社区密钥对签名并发布到 Releases（公钥公开在 [`keys/`](./keys/)，私钥仅存 `zhiyi7/steadkey` Actions Secrets 中）。本仓库只负责自动拉取 Release 资源到同源静态目录（规避浏览器直连 GitHub Release 的 CORS 限制）并部署网页。
- **无签名版**：仅用于未开启硬件保护开发板的功能体验与测试，不提供任何安全保证。
- **ESP32-S3 两种模式**：
  - **首次全分区刷写**：写入 `bootloader`、分区表和应用固件，建立完整 SteadKey 分区布局。
  - **仅刷应用固件**：先校验分区表 MD5，只更新应用分区，保留现有 Vault 数据与蓝牙配对。
- **语言**：默认根据浏览器语言自动显示中文或英文，也可在右上角手动切换。
- 本仓库不包含任何私钥、固件二进制产物或第三方厂商 USB 描述符。
