import { ESPLoader, Transport } from './assets/esptool.mjs';
import {
  BASE_BAUD,
  COMMUNITY_RP2350_BOOTKEY_HASH,
  COMMUNITY_S3_PUBKEY_DIGEST,
  SUPPORTED_BOARDS,
  UART_RATES,
  baudCandidates,
  classifyLocalS3Files,
  classifyRomSecurity,
  containsBytes,
  findManifestBuild,
  formatBytes,
  hasSbv2SignatureSector,
  hexAddr,
  inspectEspAppImage,
  inspectUf2,
  isRetryableSerialError,
  normalizeMd5Digest,
  parseFlashSizeString,
  rejectedFlashData,
  s3FlashLayout,
  sha256Hex,
  validateManifest,
  verifyRp2350Uf2Signature,
  verifySbv2Image,
} from './plan.mjs';

const $ = id => document.getElementById(id);

const S3_FILTERS = [
  { usbVendorId: 0x1a86, usbProductId: 0x7523 },
  { usbVendorId: 0x303a, usbProductId: 0x1001 },
];

const I18N = {
  en: {
    pageTitle: 'SteadKey Web Flasher',
    brandSub: 'Zero-setup browser flasher · ESP32-S3 & RP2350-Zero',
    manageLink: 'Manage Device',
    flasherRepoLink: 'Flasher Repo',
    githubLink: 'SteadKey Source',
    unsignedTitle: 'Unsigned Firmware — Testing Only · No Security Guarantee',
    unsignedDesc:
      'Unsigned builds are provided strictly for testing and evaluation on development boards without hardware protection enabled. Do <strong>not</strong> use unsigned firmware to store real credentials, passkeys, or sensitive data. No security warranty or authenticity guarantee is provided.',
    unsignedSub: 'Read before using an unsigned build',
    unsignedInline:
      'Reminder: Unsigned firmware is for testing only and provides NO security guarantee.',
    signedTitle: 'SteadKey Signed — Security & Key Custody',
    signedSub:
      'Transparent disclosure of what this signature guarantees, what it does not, and who holds the signing key.',
    signedGuaranteesTitle: 'What it guarantees',
    signedGuarantees: [
      'Origin & integrity: built from the tagged open-source commit and signed by the published community public key (independently verifiable with espsecure / picotool).',
      'Matches Secure Boot V2 (ESP32-S3) / bootkey (RP2350) verification if you later choose to enable hardware protection yourself.',
      'Corrupted or tampered downloads are rejected by SHA-256 checks before flashing.',
    ],
    signedLimitsTitle: 'What it does NOT guarantee',
    signedLimits: [
      'Does NOT automatically enable eFuse / OTP hardware protection — on an unprotected board, someone with physical USB access can flash different firmware.',
      'Does NOT defend against physical hardware attacks, side-channel attacks, or bugs in the open-source firmware itself.',
      'Does NOT eliminate trust in the GitHub Actions build pipeline — for zero third-party trust, build from source and sign with your own key.',
    ],
    signedCustodyTitle: 'Who controls the private key?',
    signedCustodyText:
      'Dedicated community signing keys (separate from personal developer keys) are controlled by the SteadKey maintainer (zhiyi7) and stored exclusively as encrypted GitHub Actions Secrets in zhiyi7/steadkey. Private keys are never committed to either repo or shipped to browsers.',
    signedPubKeyLink: 'View public keys & verification guide →',
    signedDataTitle: 'Can the key holder read your data remotely?',
    signedDataText:
      'No directly. Holding the signing key gives ZERO remote access to your hardware, Vault records, passwords, passkeys, OATH secrets, or PINs — SteadKey has no cloud backend, no telemetry, and no auto-update/backdoor. However, if you voluntarily download and flash a future malicious update signed by that key, that update could read device data once run. Audit the open source or self-sign if you require independent control.',
    heroTitle: 'Flash SteadKey in 3 Steps',
    heroDesc:
      'No ESP-IDF, Pico SDK, or Python required. Pick your board and flash size, connect in download mode, and flash directly from your browser.',
    step1Title: 'Select Firmware',
    step1Desc: 'Choose a published community-signed or unsigned build, or import local image files.',
    srcOnline: 'Online',
    srcLocal: 'Local File',
    labelBoard: 'Board / MCU',
    boardS3Title: 'ESP32-S3 SuperMini',
    boardS3Desc: 'Dual-stack USB + BLE · 4 / 8 MiB · Web Serial',
    boardRpTitle: 'RP2350-Zero',
    boardRpDesc: 'USB only · 2 / 4 MiB · UF2 drive',
    labelFlash: 'Flash Size',
    flashSizeDescS3: mib => (mib === 4 ? 'Standard SuperMini layout' : 'Expanded Vault partition'),
    flashSizeDescRp: mib => `1 MiB app + ${mib - 1} MiB Vault`,
    labelVariant: 'USB Identity Variant',
    variantDescDefault: 'Default open-source USB descriptor',
    variantDescDisclaimer: 'Personal testing only · disclaimer required',
    labelSigning: 'Build Type',
    optSignedTitle: 'SteadKey Signed',
    optSignedDesc: 'Community key · verifiable origin & integrity',
    optSignedUnavailableDesc: 'Not available for this variant',
    optUnsignedTitle: 'Unsigned',
    optUnsignedDesc: 'Testing only · no security guarantee',
    optLocalDesc: 'Import your own .bin or .uf2 (supports self-signed)',
    btnClose: 'Got it',
    labelVersion: 'Firmware Version',
    s3ModeLabel: 'Flash Mode (ESP32-S3) — Choose Carefully',
    modeFullTitle: 'Full Partition Flash (First Time)',
    modeFullDesc:
      'Creates/overwrites the entire layout: bootloader, partition table, and app. Required for blank or non-SteadKey boards.',
    modeAppTitle: 'App Firmware Only (Update & Keep Data)',
    modeAppDesc:
      'Checks the installed layout first, then updates ONLY the main firmware. Keeps saved credentials, settings, and Bluetooth pairings.',
    cmpColItem: 'Difference',
    cmpColFull: 'Full Partition Flash (First Time)',
    cmpColApp: 'App Firmware Only (Update)',
    cmpRowUse: 'When to use',
    cmpFullUse: 'Brand-new boards, migrating from other firmware, or rebuilding a broken/mismatched partition layout.',
    cmpAppUse: 'Boards already running the matching SteadKey layout that just need a firmware update.',
    cmpRowWrite: 'Regions written',
    cmpRowTable: 'Partition table',
    cmpFullTable: 'Newly written or rebuilt to match the SteadKey layout.',
    cmpAppTable: 'Verified only — never modified. Stops safely if the layout does not match.',
    cmpRowData: 'Saved data & pairings',
    cmpFullData: 'Old data from a different layout cannot be reused; switching layouts requires resetting storage separately.',
    cmpAppData: 'Fully preserved (passwords, passkeys, settings, and Bluetooth pairings are untouched).',
    modeFullModalSub: 'Writes bootloader, partition table, and main app firmware.',
    modeFullModalWhat: 'Sets up or rebuilds the complete SteadKey layout on ESP32-S3.',
    modeFullModalWrite: 'Bootloader, partition table, and main app firmware',
    modeAppModalSub: 'Updates only the main app firmware while keeping data.',
    modeAppModalWhat: 'Replaces only the main app firmware without touching saved credentials, settings, or Bluetooth pairings.',
    modeAppModalWrite: 'Main app firmware only',
    modeAppTableProtected: 'Automatic check is skipped in Secure Download mode — make sure this board already uses the matching SteadKey layout.',
    cmpRowWhat: 'What it is',
    step2Title: 'Connect Device (Download Mode)',
    s3Guide: 'Hold BOOT, briefly press RESET, release BOOT, then click "Select Device".',
    rpGuide:
      'Hold BOOTSEL while plugging in USB until the RP2350 drive mounts. Write directly or download UF2 and drag it onto the drive.',
    s3Step1: 'Hold BOOT',
    s3Step2: 'Press RESET',
    s3Step3: 'Release BOOT',
    rpStep1: 'Hold BOOTSEL',
    rpStep2: 'Plug in USB',
    rpStep3: 'RP2350 drive mounts',
    btnConnectS3: 'Select Device (USB Serial)',
    btnConnectAll: 'Show All Serial Ports',
    btnDisconnect: 'Disconnect',
    labelBaud: 'Baud Rate',
    baudAuto: 'Auto (1,500,000 → fallback)',
    baudNativeUsb: 'Native USB',
    baudFallbackSuffix: ' (fallback)',
    baudPrefLabel: p => (p === 'auto' ? 'Auto (1.5M)' : `${Number(p).toLocaleString()} bps`),
    baudEditTitle: 'Change baud rate (falls back automatically if unstable)',
    baudSwitching: 'Switching baud rate…',
    baudSwitched: b => `Baud rate switched to ${b.toLocaleString()} bps.`,
    baudSwitchFail: msg => `Failed to switch baud rate: ${msg}`,
    baudHint: 'Uses the selected rate first and falls back automatically down to 115,200 bps if unstable.',
    btnPickRp: 'Select RP2350 Drive',
    btnDownloadUf2: 'Download UF2 File',
    factStatus: 'Status',
    factChip: 'Detected Chip',
    factFlash: 'Detected Flash',
    factBaud: 'Baud Rate',
    factRpDir: 'Selected Drive',
    notConnected: 'Not connected',
    notSelected: 'Not selected',
    step3Title: 'Flash Firmware',
    step3Desc: 'Do not unplug the USB cable or close this tab while flashing.',
    btnFlash: 'Flash Now',
    techLog: 'Technical Log',
    footerNote:
      'Safety: This tool never burns eFuse / OTP permanent security bits and never forces a USB reset on ESP32-S3. Flash Encryption is rejected. Pre-flash browser verification checks RSA-3072 signatures on ESP32-S3 and secp256k1 signatures on RP2350-Zero.',
    poweredBy: 'Powered by',
    localOnly: 'Runs 100% locally in your browser — nothing is uploaded',
    pillHttps: 'HTTPS required',
    pillSerialOk: 'Web Serial ready',
    pillSerialWarn: 'Use Chrome / Edge',
    pillUf2Ok: 'UF2 direct write & download',
    pillUf2Warn: 'UF2 download & drag',
    waitingStatus: 'Waiting for action…',
    noOnlineVersion: 'No online build available (try "Local File")',
    noOnlineCombo:
      'No published build matches this combination yet. You can switch Build Type or use "Local File".',
    defaultIdentityLabel: 'SteadKey Open-Source Default',
    localHintS3:
      'ESP32-S3: Select app <code>.bin</code> for upgrade mode; for full install select <code>bootloader.bin</code>, <code>partition-table.bin</code>, and app <code>.bin</code>. Accepts unsigned or signed images.',
    localHintRp:
      'RP2350-Zero: Choose a <code>.uf2</code> firmware file (magic bytes and RP2350 family ID are validated automatically).',
    localTitleRp: 'Click to choose or drop an RP2350 .uf2 file',
    localTitleS3Full: 'Click to choose or drop full-install files (bootloader, partition table, app .bin)',
    localTitleS3App: 'Click to choose or drop the main app image (.bin)',
    statusS3Connecting: 'Connecting to ESP32-S3 ROM…',
    statusS3NoPort: 'No serial port selected. If the list was empty, try "Show All Serial Ports".',
    statusS3Connected: chip =>
      `Connected to ${chip}. Review the selection, check the box, and click Flash Now.`,
    statusS3Mismatch: (det, sel) =>
      `Detected physical flash is ${det} MiB, but ${sel} MiB is selected. Switch the Flash Size before flashing.`,
    statusS3ConnFail: msg =>
      `Connection failed: ${msg}. Make sure you held BOOT, briefly pressed RESET, and released BOOT.`,
    statusS3Writing: (n, rateLabel) => `Writing ${n} image segment(s) (${rateLabel})…`,
    statusS3Done: secs =>
      `Flash complete! Release BOOT and briefly press RESET once to start the board. (${secs}s)`,
    statusRpReady: name =>
      `Detected RP2350 drive "${name}". Review the selection, check the box, and click Flash Now.`,
    statusRpDone: name => `Wrote ${name} to the RP2350 drive. The board is rebooting into SteadKey.`,
    statusRpDownloaded: name =>
      `Downloaded ${name}. Hold BOOTSEL while plugging in USB, then drag this file onto the RP2350 drive.`,
    statusFail: msg => `Flash failed: ${msg}`,
    statusDlFail: msg => `Download failed: ${msg}`,
    statusManifestErr: msg =>
      `Could not load manifest.json (${msg}). You can still use "Local File" mode.`,
    summaryNeedFw: 'Select an available online firmware or import local image files.',
    summaryMismatch: (det, sel) =>
      `Warning: Detected physical flash is ${det} MiB, but ${sel} MiB is selected. Update Flash Size before flashing.`,
    summaryS3: (mib, modeText, variantName, sigTag, ready) =>
      `ESP32-S3 ${mib} MiB · ${variantName} · ${sigTag} · ${modeText} · ${ready ? 'Device connected' : 'Not connected'}`,
    modeSummaryFull: 'Full partition flash (bootloader, partition table & app)',
    modeSummaryApp: 'App firmware only (keeps data & BLE pairings)',
    summaryRp: (mib, variantName, sigTag, drive) =>
      `RP2350-Zero ${mib} MiB · ${variantName} · ${sigTag} · UF2 ${drive ? `to "${drive}"` : '(select drive or download)'}`,
    confirmFullSigned: mib =>
      `I have reviewed the signing details ("?" button), my board is ESP32-S3 ${mib} MiB, and full partition flash overwrites the bootloader and partition table.`,
    confirmAppSigned:
      'I have reviewed the signing details ("?" button), and I confirmed the board, flash size, and mode.',
    confirmLocalFullSigned: mib =>
      `I confirmed this signed local build matches my ESP32-S3 ${mib} MiB board, and full partition flash overwrites the bootloader and partition table.`,
    confirmLocalAppSigned: mib =>
      `I confirmed this signed local build matches my ESP32-S3 ${mib} MiB board and selected flash mode.`,
    confirmLocalRpSigned: mib =>
      `I confirmed this signed local UF2 matches my RP2350-Zero ${mib} MiB board (and its BOOTKEY if hardware protection is enabled).`,
    confirmRpOnlineSigned: mib =>
      `I have reviewed the signing details ("?" button) and confirmed my board is RP2350-Zero ${mib} MiB.`,
    confirmFullUnsigned: mib =>
      `I understand this is unsigned firmware for testing only (no security guarantee), my board is ESP32-S3 ${mib} MiB, and full partition flash writes bootloader and partition table.`,
    confirmDefaultUnsigned:
      'I understand this is unsigned firmware for testing only (no security guarantee), and I confirmed the board, flash size, and mode.',
    metaVersion: 'Latest',
    metaSigned: 'Signed (Community Key)',
    metaSignedLocal: 'Signed (non-community key)',
    metaSignedPending: 'Signed (verifying…)',
    metaUnsigned: 'Unsigned (testing only)',
    metaBuilt: 'Built',
    metaCommit: 'Commit',
    metaFiles: 'Files',
    metaReady: 'Ready',
    metaMissing: 'Missing',
    metaFullMissingPrefix: items => `Full Partition Flash mode requires: ${items}.`,
    metaFullMissingHint: 'If you only want to update the firmware, select "App Firmware Only".',
    metaAppIgnoredHint: (ignored, written) =>
      `App Firmware Only mode: ignored ${ignored} (only ${written} will be written). To rebuild partitions, select "Full Partition Flash".`,
    metaBlocks: 'blocks',
    metaSize: 'size',
    stageDownload: n => `Downloading ${n}…`,
    stageVerifyTable: 'Verifying installed partition table digest…',
    stageWriteSeg: n => `Writing ${n}…`,
    stageDone: 'Complete',
    stageWritingFile: n => `Writing ${n}…`,
    stageUf2Done: 'UF2 written',
    modeRom: 'ROM download mode',
    modeSecureDl: 'Protected (Secure Download)',
    modeProtectedPrefix: 'Protected',
    protectedTagSecureDl: 'Secure Download',
    protectedTagSecureBoot: 'Secure Boot V2',
    protectedTagHmac: slots => `HMAC Root (${slots.map(s => `KEY${s}`).join('/')})`,
    protectedTagJtag: 'JTAG Disabled',
    protectedTagFlashEnc: 'Flash Encryption',
    protectedTagFlashEncOpt: 'Flash Encryption (optional)',
    protectedFlash: 'Protected (unreadable)',
    protectedBannerTitle: 'Protected device detected',
    protectedItemFlash: 'Flash size cannot be read in Secure Download mode — verify your board is really 4 or 8 MiB.',
    protectedItemMd5: 'Automatic partition-layout check and post-write verification are skipped in Secure Download mode.',
    protectedItemKey: 'The browser cannot read KEY1 on the chip. Confirm the image is signed with the same key as this board (community-signed board → online build; personal-key board → local signed .bin).',
    protectedItemFull: 'App Firmware Only is recommended on Secure Boot devices to avoid overwriting bootloader or partition table.',
    protectedItemBaud: 'If a high baud rate fails under Secure Download, the flasher automatically falls back down to 115,200 bps.',
    stageVerifyImage: 'Verifying firmware integrity & Secure Boot V2 signature…',
    verifyPending: 'Checking firmware signature in browser…',
    verifyPassSigTitle: community =>
      community
        ? 'Verified: RSA-3072 signature valid (matches community key)'
        : 'Verified: RSA-3072 signature valid (non-community key — confirm it matches your board)',
    verifyPassRpSigTitle: community =>
      community
        ? 'Verified: secp256k1 signature valid (matches community key)'
        : 'Verified: secp256k1 signature valid (non-community key — confirm it matches your board BOOTKEY)',
    verifyPassRpUnsigned: 'Unsigned UF2 image (valid format — cannot boot on hardware-protected boards).',
    verifyDigestLabel: 'Public key digest (SHA-256)',
    verifyRpDigestLabel: 'BOOTKEY digest (SHA-256)',
    rpProtectedTitle: 'Note for hardware-protected RP2350-Zero (plan-a)',
    rpProtectedItem1: 'The browser cannot read OTP security status or BOOTKEY from the RP2350 USB drive.',
    rpProtectedItem2: 'If hardware protection is enabled, confirm the 64-character BOOTKEY digest above matches your board (community key → online signed build; personal key → local signed .uf2).',
    rpProtectedItem3: 'If an unsigned or mismatched .uf2 is written, it will not boot — hold BOOTSEL while plugging in USB to re-flash the correct signed build.',
    localWrongBoardBin: 'This looks like an ESP32-S3 .bin image. Switch Board / MCU to ESP32-S3 SuperMini above.',
    localWrongBoardUf2: 'This looks like an RP2350 .uf2 image. Switch Board / MCU to RP2350-Zero above.',
    verifyPassUnsigned: 'Unsigned image (format/layout valid — cannot be used on Secure Boot boards).',
    verifyFail: reason => `Pre-flash verification failed: ${reason}`,
    verifyRejectUnsignedOnSb: 'This board has Secure Boot V2 enabled. Unsigned firmware cannot boot and was blocked before writing.',
    confirmProtectedApp: mib =>
      `I confirmed this protected board is ESP32-S3 ${mib} MiB with matching SteadKey layout, and (if Secure Boot is enabled) the image signing key matches this board.`,
    confirmProtectedFull: mib =>
      `I confirmed this protected board is ESP32-S3 ${mib} MiB, the bootloader/app signing key matches this board, and full partition flash overwrites bootloader and partition table.`,
    statusS3ProtectedConnected: chip =>
      `Connected to protected ${chip}. Review the security notes, confirm your flash size and signing key, then click Flash Now.`,
    unread: 'Unread',
    rebooting: 'Done (rebooting)',
    disclaimerDefaultTitle: 'Disclaimer — Personal Testing Only',
    disclaimerDefaultAgree: 'I have read and agree to these terms. I am using this build solely for personal testing.',
    disclaimerCancel: 'Cancel',
    disclaimerConfirm: 'Confirm & Continue',
    variantAckText: 'Disclaimer acknowledged (personal testing only)',
    variantAckView: 'Review disclaimer',
  },
  zh: {
    pageTitle: 'SteadKey Web Flasher — 在线刷机工具',
    brandSub: '免编译在线刷机 · 支持 ESP32-S3 与 RP2350-Zero',
    manageLink: '进入管理',
    flasherRepoLink: '刷机工具仓库',
    githubLink: 'SteadKey 源码',
    unsignedTitle: '无签名固件 — 仅供测试使用 · 不提供任何安全保证',
    unsignedDesc:
      '无签名版本仅用于未开启硬件保护开发板的功能体验与测试。切勿使用无签名固件存放真实凭据、通行密钥或敏感数据，本工具不提供任何安全性或来源真实性保证。',
    unsignedSub: '使用无签名版本前请务必了解',
    unsignedInline:
      '提醒：无签名版本仅供测试使用，不提供任何安全保证。',
    signedTitle: 'SteadKey 社区签名版 — 安全边界与私钥归属说明',
    signedSub: '明确说明本签名能保证什么、不能保证什么，以及签名私钥由谁掌控。',
    signedGuaranteesTitle: '本签名版能保证的安全',
    signedGuarantees: [
      '来源与完整性：基于对应开源提交在 GitHub Actions 编译，并用已公开的社区公钥签名（任何人可用 espsecure / picotool 独立验签）。',
      '匹配 Secure Boot V2（ESP32-S3）/ bootkey（RP2350）签名格式，便于你后续自行决定是否开启硬件保护。',
      '刷写前强制核对 SHA-256，防止下载损坏或被中途替换。',
    ],
    signedLimitsTitle: '本签名版不能保证的安全',
    signedLimits: [
      '不会自动开启 eFuse / OTP 硬件保护——在未开启硬件保护的开发板上，能物理接触 USB 的人仍可刷入其他固件。',
      '无法防御物理硬件拆解/侧信道攻击，也不能消除开源固件自身可能存在的漏洞。',
      '仍需信任 GitHub Actions 构建环境未被入侵；如需零第三方信任，请自行拉取源码并用自己的私钥签名。',
    ],
    signedCustodyTitle: '签名私钥由谁掌控？',
    signedCustodyText:
      '社区签名版使用独立于开发者个人日常设备的专用密钥对，由项目维护者（zhiyi7）掌控，私钥仅以加密 Secret 形式存放在 GitHub 仓库 zhiyi7/steadkey 的 Actions Secrets 中，永不写入仓库或下发至浏览器。',
    signedPubKeyLink: '查看公钥与独立验签方法 →',
    signedDataTitle: '无法物理接触硬件时，掌控私钥的人能否拿到你的数据？',
    signedDataText:
      '不能直接拿到。只持有签名私钥没有任何远程访问你设备的能力：SteadKey 无云端后台、无遥测、无自动升级/后门，所有加密密钥只保存在你的实体硬件上。但需要坦诚说明一个前提：如果你日后主动下载并刷入了该私钥签名的恶意新版本固件，恶意代码在你的设备上运行后才能读取数据。因此源码全程公开、构建透明可查，随时欢迎自行审计或自签。',
    heroTitle: '三步刷入 SteadKey 固件',
    heroDesc:
      '无需安装 ESP-IDF、Pico SDK 或 Python 环境。选择板型与容量，进入下载模式连接设备，即可在浏览器内直接刷写。',
    step1Title: '选择目标固件',
    step1Desc: '可选择社区签名版或无签名测试版，也可导入本地镜像文件。',
    srcOnline: '在线版本',
    srcLocal: '本地导入',
    labelBoard: '开发板 / 芯片',
    boardS3Title: 'ESP32-S3 SuperMini',
    boardS3Desc: '双栈 USB + BLE · 4 / 8 MiB · Web Serial 串口刷写',
    boardRpTitle: 'RP2350-Zero',
    boardRpDesc: '纯 USB · 2 / 4 MiB · UF2 盘符写入/下载',
    labelFlash: 'Flash 容量',
    flashSizeDescS3: mib => (mib === 4 ? 'SuperMini 标准布局' : '大容量 Vault 分区'),
    flashSizeDescRp: mib => `1 MiB 应用 + ${mib - 1} MiB 数据`,
    labelVariant: 'USB 身份变体',
    variantDescDefault: '默认开源 USB 描述符',
    variantDescDisclaimer: '仅供个人测试 · 需确认免责声明',
    labelSigning: '构建类型',
    optSignedTitle: 'SteadKey 签名版',
    optSignedDesc: '社区公钥签名 · 可验证来源与完整性',
    optSignedUnavailableDesc: '当前变体暂不提供签名版',
    optUnsignedTitle: '无签名版',
    optUnsignedDesc: '仅供测试使用 · 不提供安全保证',
    optLocalDesc: '导入自有 .bin / .uf2（支持个人私钥签名版）',
    btnClose: '知道了',
    labelVersion: '固件版本',
    s3ModeLabel: '刷写模式（ESP32-S3）— 请务必看清区别',
    modeFullTitle: '首次全分区刷写（新建/重建分区）',
    modeFullDesc:
      '一次写入引导程序、分区表和应用固件，建立完整 SteadKey 分区布局。适合全新开发板或之前刷过其他固件的板子。',
    modeAppTitle: '仅刷应用固件（升级并保留数据）',
    modeAppDesc:
      '先核对板上分区布局，只更新主应用固件，保留已存凭据、设置和蓝牙配对。',
    cmpColItem: '对比项',
    cmpColFull: '首次全分区刷写',
    cmpColApp: '仅刷应用固件',
    cmpRowUse: '适用场景',
    cmpFullUse: '全新开发板、首次刷入 SteadKey、从其他固件迁移，或分区布局不匹配/损坏时。',
    cmpAppUse: '板子已经是对应容量的 SteadKey 分区布局，只想升级或切换固件版本时。',
    cmpRowWrite: '写入区域',
    cmpRowTable: '分区布局',
    cmpFullTable: '新建或重写分区布局，适合首次安装或重新初始化。',
    cmpAppTable: '仅自动核对、绝不改写；若布局不一致会直接中止。',
    cmpRowData: '已存数据与配对',
    cmpFullData: '若原布局不同，旧数据无法沿用（需单独清空/重建）；同布局重刷不影响数据位置。',
    cmpAppData: '完整保留（密码、通行密钥、设置和蓝牙配对都不会被清除）。',
    modeFullModalSub: '一次写入引导程序、分区表和主应用固件。',
    modeFullModalWhat: '新建或重建完整的 SteadKey 分区布局。',
    modeFullModalWrite: '引导程序、分区表、主应用固件',
    modeAppModalSub: '仅更新主应用固件，保留全部数据与配对。',
    modeAppModalWhat: '只覆盖主应用固件，不动引导程序、已存凭据、设置和蓝牙配对。',
    modeAppModalWrite: '仅主应用固件',
    modeAppTableProtected: '安全下载模式下无法自动核对分区布局，请确认开发板已是对应的 SteadKey 布局。',
    cmpRowWhat: '这是什么模式',
    step2Title: '连接设备（进入下载模式）',
    s3Guide: '按住板上的 BOOT 键，短按一次 RESET，然后松开 BOOT 键，再点击「选择设备」。',
    rpGuide: '按住板上的 BOOTSEL 键插入 USB，电脑会出现 RP2350 盘符。支持直接写入或下载后手动拖入。',
    s3Step1: '按住 BOOT',
    s3Step2: '短按 RESET',
    s3Step3: '松开 BOOT',
    rpStep1: '按住 BOOTSEL',
    rpStep2: '插入 USB',
    rpStep3: '出现 RP2350 盘符',
    btnConnectS3: '选择设备（USB 串口）',
    btnConnectAll: '显示全部串口',
    btnDisconnect: '断开连接',
    labelBaud: '波特率',
    baudAuto: '自动（1,500,000 → 自动回退）',
    baudNativeUsb: '原生 USB',
    baudFallbackSuffix: '（已回退）',
    baudPrefLabel: p => (p === 'auto' ? '自动（1.5M）' : `${Number(p).toLocaleString()} bps`),
    baudEditTitle: '修改波特率（不稳定时自动回退）',
    baudSwitching: '正在切换波特率…',
    baudSwitched: b => `已切换波特率至 ${b.toLocaleString()} bps。`,
    baudSwitchFail: msg => `切换波特率失败：${msg}`,
    baudHint: '优先使用所选速率；连接或写入不稳定时自动逐级回退至 115,200 bps。',
    btnPickRp: '选择 RP2350 盘符',
    btnDownloadUf2: '下载 UF2 文件',
    factStatus: '设备状态',
    factChip: '识别芯片',
    factFlash: '实际 Flash',
    factBaud: '串口波特率',
    factRpDir: '目标盘符',
    notConnected: '未连接',
    notSelected: '未选择',
    step3Title: '开始刷写',
    step3Desc: '刷写过程中请勿拔出 USB 数据线，也不要关闭本页面。',
    btnFlash: '开始刷机',
    techLog: '查看技术日志',
    footerNote:
      '安全说明：本工具不会烧写任何 eFuse / OTP 永久安全位，也不会通过 USB 强行重启 ESP32-S3。已启用 Flash Encryption 的设备会被拒绝；刷写前会在浏览器内校验 ESP32-S3（RSA-3072）与 RP2350-Zero（secp256k1）签名。',
    poweredBy: '底层传输：',
    localOnly: '纯前端本地执行，不会上传任何文件或设备信息',
    pillHttps: '需 HTTPS 环境',
    pillSerialOk: '支持 Web Serial',
    pillSerialWarn: '请使用 Chrome / Edge',
    pillUf2Ok: '支持 UF2 直写与下载',
    pillUf2Warn: '支持 UF2 下载拖入',
    waitingStatus: '等待操作…',
    noOnlineVersion: '暂无可用在线固件（可切换构建类型或「本地导入」）',
    noOnlineCombo: '当前组合暂无在线发布产物，可切换「构建类型」或切至「本地导入」。',
    defaultIdentityLabel: 'SteadKey 开源默认身份',
    localHintS3:
      'ESP32-S3：升级模式选择应用 <code>.bin</code>；首次全分区刷写请同时选择 <code>bootloader.bin</code>、<code>partition-table.bin</code>和应用 <code>.bin</code>。支持未签名或已签名镜像。',
    localHintRp: 'RP2350-Zero：请选择 <code>.uf2</code> 固件文件（自动校验魔数与 RP2350 家族 ID）。',
    localTitleRp: '点击选择或拖入 RP2350 的 .uf2 固件文件',
    localTitleS3Full: '点击选择或拖入全分区刷写文件（bootloader、分区表、应用 .bin）',
    localTitleS3App: '点击选择或拖入主应用固件（.bin）',
    statusS3Connecting: '正在连接 ESP32-S3 ROM…',
    statusS3NoPort: '未选择串口。如果列表为空，可以点击「显示全部串口」。',
    statusS3Connected: chip => `已连接 ${chip}，核对选项并勾选确认后即可开始刷机。`,
    statusS3Mismatch: (det, sel) =>
      `检测到物理 Flash 为 ${det} MiB，与当前所选 ${sel} MiB 不一致，请先切换容量。`,
    statusS3ConnFail: msg =>
      `连接失败：${msg}。请确认已按住 BOOT → 短按 RESET → 松开 BOOT。`,
    statusS3Writing: (n, rateLabel) => `正在写入 ${n} 段镜像（${rateLabel}）…`,
    statusS3Done: secs =>
      `写入完成！请松开 BOOT 键，只短按一次 RESET 键重启开发板。（总耗时 ${secs} 秒）`,
    statusRpReady: name => `已识别 RP2350 盘符「${name}」，勾选确认后即可直接写入。`,
    statusRpDone: name => `已将 ${name} 写入 RP2350 盘符，开发板会自动重启并运行 SteadKey。`,
    statusRpDownloaded: name =>
      `已开始下载 ${name}。按住 BOOTSEL 插入 USB 后，将该文件拖进 RP2350 盘符即可。`,
    statusFail: msg => `刷写未完成：${msg}`,
    statusDlFail: msg => `下载失败：${msg}`,
    statusManifestErr: msg => `无法读取在线清单（${msg}），你可以直接使用「本地导入」模式。`,
    summaryNeedFw: '请先选择可用的在线版本或导入本地固件。',
    summaryMismatch: (det, sel) =>
      `警告：检测到物理 Flash 为 ${det} MiB，但当前选择的是 ${sel} MiB，请先调整容量后再刷写。`,
    summaryS3: (mib, modeText, variantName, sigTag, ready) =>
      `ESP32-S3 ${mib} MiB · ${variantName} · ${sigTag} · ${modeText} · ${ready ? '设备已连接' : '待连接设备'}`,
    modeSummaryFull: '首次全分区刷写（引导程序、分区表与主固件）',
    modeSummaryApp: '仅刷应用固件（保留数据与蓝牙配对）',
    summaryRp: (mib, variantName, sigTag, drive) =>
      `RP2350-Zero ${mib} MiB · ${variantName} · ${sigTag} · UF2 ${drive ? `至「${drive}」` : '（选择盘符或下载拖入）'}`,
    confirmFullSigned: mib =>
      `我已查看签名说明（“?” 按钮），确认设备为 ESP32-S3 ${mib} MiB，且全分区刷写会覆盖引导程序和分区表。`,
    confirmAppSigned:
      '我已查看签名说明（“?” 按钮），并已确认开发板、Flash 容量和刷写模式。',
    confirmLocalFullSigned: mib =>
      `我确认此已签名的本地固件与我的 ESP32-S3 ${mib} MiB 设备匹配，且全分区刷写会覆盖引导程序和分区表。`,
    confirmLocalAppSigned: mib =>
      `我确认此已签名的本地固件与我的 ESP32-S3 ${mib} MiB 设备及所选刷写模式匹配。`,
    confirmLocalRpSigned: mib =>
      `我确认此已签名的本地 UF2 与我的 RP2350-Zero ${mib} MiB 设备匹配（如已开启硬件保护，请确认签名公钥一致）。`,
    confirmRpOnlineSigned: mib =>
      `我已查看签名说明（“?” 按钮），并确认设备为 RP2350-Zero ${mib} MiB。`,
    confirmFullUnsigned: mib =>
      `我已知晓无签名固件仅供测试且不提供任何安全保证，设备为 ESP32-S3 ${mib} MiB，且首次全分区刷写会新建/覆盖引导程序和分区表。`,
    confirmDefaultUnsigned:
      '我已知晓无签名固件仅供测试且不提供任何安全保证，并已确认开发板、Flash 容量和刷写模式。',
    metaVersion: '最新版本',
    metaSigned: '社区签名版',
    metaSignedLocal: '已签名（非社区公钥）',
    metaSignedPending: '已附签名扇区（校验中）',
    metaUnsigned: '未签名（仅供测试）',
    metaBuilt: '构建时间',
    metaCommit: '提交',
    metaFiles: '文件数',
    metaReady: '就绪',
    metaMissing: '缺少',
    metaFullMissingPrefix: items => `当前是全分区刷写模式，缺少：${items}。`,
    metaFullMissingHint: '如果想只更新固件，请选择「仅刷应用固件」。',
    metaAppIgnoredHint: (ignored, written) =>
      `当前是仅刷应用固件模式，已自动忽略：${ignored}（仅写入 ${written}）。如果想重建分区，请选择「首次全分区刷写」。`,
    metaBlocks: '块',
    metaSize: '大小',
    stageDownload: n => `正在下载 ${n}…`,
    stageVerifyTable: '正在校验板上分区表摘要…',
    stageWriteSeg: n => `正在写入 ${n}…`,
    stageDone: '写入完成',
    stageWritingFile: n => `正在写入 ${n}…`,
    stageUf2Done: 'UF2 已写入',
    modeRom: 'ROM 下载模式',
    modeSecureDl: '受保护（安全下载）',
    modeProtectedPrefix: '受保护',
    protectedTagSecureDl: '安全下载',
    protectedTagSecureBoot: 'Secure Boot V2',
    protectedTagHmac: slots => `HMAC 根（${slots.map(s => `KEY${s}`).join('/')}）`,
    protectedTagJtag: 'JTAG 已禁用',
    protectedTagFlashEnc: 'Flash 加密',
    protectedTagFlashEncOpt: 'Flash 加密（可选）',
    protectedFlash: '受保护（无法读取）',
    protectedBannerTitle: '检测到受保护设备',
    protectedItemFlash: '安全下载模式下 ROM 禁止读取 Flash 容量，请人工确认开发板确实是 4 MiB 或 8 MiB。',
    protectedItemMd5: '安全下载模式下无法自动核对分区布局与写后完整性，这两项校验会自动跳过。',
    protectedItemKey: '浏览器无法读取芯片 KEY1 公钥摘要，无法自动核对密钥是否一致（社区公钥板请用在线签名版；个人私钥板请用「本地导入」自签固件）。',
    protectedItemFull: '已开启 Secure Boot 的设备建议优先使用「仅刷应用固件」，避免误覆盖引导程序和分区表。',
    protectedItemBaud: '若高波特率在安全下载模式下握手或写入不稳定，会自动逐级回退至 115,200 bps。',
    stageVerifyImage: '正在浏览器内校验固件完整性与 Secure Boot V2 签名…',
    verifyPending: '正在浏览器内校验固件签名…',
    verifyPassSigTitle: community =>
      community
        ? '校验通过：RSA-3072 签名有效（匹配社区公钥）'
        : '校验通过：RSA-3072 签名有效（非社区公钥，请确认与设备一致）',
    verifyPassRpSigTitle: community =>
      community
        ? '校验通过：secp256k1 签名有效（匹配社区公钥）'
        : '校验通过：secp256k1 签名有效（非社区公钥，请确认与设备 BOOTKEY 一致）',
    verifyPassRpUnsigned: '无签名 UF2 镜像（格式校验通过，但不能用于已开启硬件保护的板子）。',
    verifyDigestLabel: '签名公钥摘要（SHA-256）',
    verifyRpDigestLabel: 'BOOTKEY 公钥摘要（SHA-256）',
    rpProtectedTitle: 'RP2350-Zero 硬件保护提示（plan-a）',
    rpProtectedItem1: '网页无法从 RP2350 盘符读取是否已开启硬件保护，也无法读取芯片内锁定的 BOOTKEY。',
    rpProtectedItem2: '如设备已开启硬件保护，请确认下方 64 位公钥摘要与设备 BOOTKEY 一致（社区公钥板用在线签名版；个人私钥板用「本地导入」自签 .uf2）。',
    rpProtectedItem3: '若误刷无签名或密钥不匹配的固件，开发板不会启动；重新按住 BOOTSEL 插入 USB 刷回正确签名版即可恢复。',
    localWrongBoardBin: '检测到这是 ESP32-S3 固件文件（.bin），请先把上方「开发板 / 芯片」切换为 ESP32-S3 SuperMini。',
    localWrongBoardUf2: '检测到这是 RP2350 固件文件（.uf2），请先把上方「开发板 / 芯片」切换为 RP2350-Zero。',
    verifyPassUnsigned: '无签名镜像（镜像头与布局校验通过，但不能用于已开启 Secure Boot 的板子）。',
    verifyFail: reason => `刷前校验未通过：${reason}`,
    verifyRejectUnsignedOnSb: '该设备已开启 Secure Boot V2，无签名固件无法启动，已在写入前拦截。',
    confirmProtectedApp: mib =>
      `我确认该受保护设备为 ESP32-S3 ${mib} MiB 且已是匹配的 SteadKey 布局；（如已开启 Secure Boot）确认待刷镜像与板上 KEY1 使用同一把签名私钥。`,
    confirmProtectedFull: mib =>
      `我确认该受保护设备为 ESP32-S3 ${mib} MiB、引导程序与应用签名密钥与板上 KEY1 一致，且知晓全分区刷写会覆盖引导程序和分区表。`,
    statusS3ProtectedConnected: chip =>
      `已连接受保护设备 ${chip}。请阅读上方提示并确认 Flash 容量与签名密钥匹配后，再开始刷机。`,
    unread: '未读出',
    rebooting: '已完成（设备重启中）',
    disclaimerDefaultTitle: '免责声明 — 仅供个人测试使用',
    disclaimerDefaultAgree: '我已阅读并同意以上条款，承诺仅将此构建用于个人测试。',
    disclaimerCancel: '取消',
    disclaimerConfirm: '确认并继续',
    variantAckText: '已确认免责声明（仅供个人测试）',
    variantAckView: '重新查看声明',
  },
};

const savedLang = (() => {
  try {
    const saved = localStorage.getItem('steadkey.lang') || localStorage.getItem('bluekey-flasher-lang');
    if (saved === 'zh' || saved === 'en') return saved;
  } catch {}
  const prefs =
    Array.isArray(navigator.languages) && navigator.languages.length
      ? navigator.languages
      : [navigator.language || 'en'];
  return String(prefs[0] || 'en').toLowerCase().startsWith('zh') ? 'zh' : 'en';
})();

const savedBaudPref = (() => {
  try {
    const saved = localStorage.getItem('steadkey.s3Baud');
    if (saved === 'auto' || saved === String(BASE_BAUD) || UART_RATES.includes(Number(saved))) return saved;
  } catch {}
  return 'auto';
})();

const state = {
  lang: savedLang,
  source: 'manifest',
  board: 'esp32-s3',
  flashMiB: 4,
  identity: 'steadkey',
  lastSafeIdentity: 'steadkey',
  signing: 'signed',
  version: '',
  s3Mode: 'app_only',
  baudPref: savedBaudPref,
  manifest: { valid: false, identities: [], releases: [], note: '', rawNote: null },
  confirmedDisclaimers: new Set(),
  pendingDisclaimerIdentity: null,
  localFiles: [],
  localUf2: null,
  localS3Plan: null,
  localVerify: null,
  verifySeq: 0,
  s3Session: null,
  rpDirHandle: null,
  busy: false,
  logs: [],
};

const t = key => I18N[state.lang][key];

function getIdentityMeta(id) {
  return state.manifest.identities.find(x => x.id === id) || null;
}

function identityNeedsDisclaimer(id) {
  return Boolean(getIdentityMeta(id)?.requires_disclaimer);
}

function identityConfirmed(id) {
  return !identityNeedsDisclaimer(id) || state.confirmedDisclaimers.has(id);
}

function hasBuildsFor(board, flashMiB, identity, signed) {
  return state.manifest.releases.some(r =>
    r.builds.some(
      b =>
        b.board === board &&
        Number(b.flash_mib) === Number(flashMiB) &&
        b.identity === identity &&
        Boolean(b.signed) === Boolean(signed),
    ),
  );
}

function isEffectiveSigned() {
  if (state.source === 'local') {
    if (state.board === 'rp2350-zero') return Boolean(state.localVerify?.signed);
    return Boolean(state.localS3Plan?.appInspect?.details.hasSignatureSector);
  }
  return state.signing === 'signed';
}

function communityKeyDigestForBoard(board = state.board) {
  return board === 'rp2350-zero' ? COMMUNITY_RP2350_BOOTKEY_HASH : COMMUNITY_S3_PUBKEY_DIGEST;
}

function localizedLabel(obj, fallback) {
  if (!obj) return fallback;
  if (state.lang === 'zh' && obj.label_zh) return obj.label_zh;
  if (state.lang === 'en' && obj.label_en) return obj.label_en;
  return obj.label || fallback;
}

function applyI18nStatic() {
  document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
  document.title = t('pageTitle');
  document.querySelectorAll('[data-i18n]').forEach(node => {
    const key = node.dataset.i18n;
    const val = I18N[state.lang][key];
    if (typeof val === 'string') node.textContent = val;
  });
  document.querySelectorAll('.lang-btn').forEach(btn => {
    btn.classList.toggle('is-active', btn.dataset.lang === state.lang);
  });
}

function openInfoModal(kind) {
  const badge = $('info-modal-badge');
  const title = $('info-modal-title');
  const sub = $('info-modal-sub');
  const content = $('info-modal-content');
  content.innerHTML = '';

  if (kind === 'mode-full' || kind === 'mode-app') {
    const isFull = kind === 'mode-full';
    badge.textContent = '?';
    badge.className = 'modal-badge is-help';
    title.textContent = isFull ? t('modeFullTitle') : t('modeAppTitle');
    sub.textContent = isFull ? t('modeFullModalSub') : t('modeAppModalSub');
    const tableText = isFull
      ? t('cmpFullTable')
      : state.s3Session?.security?.secureDownload
        ? t('modeAppTableProtected')
        : t('cmpAppTable');
    const rows = [
      [t('cmpRowWhat'), isFull ? t('modeFullModalWhat') : t('modeAppModalWhat')],
      [t('cmpRowUse'), isFull ? t('cmpFullUse') : t('cmpAppUse')],
      [t('cmpRowWrite'), isFull ? t('modeFullModalWrite') : t('modeAppModalWrite')],
      [t('cmpRowTable'), tableText],
      [t('cmpRowData'), isFull ? t('cmpFullData') : t('cmpAppData')],
    ];
    const list = document.createElement('div');
    list.className = 'mode-info-list';
    for (const [heading, desc] of rows) {
      const row = document.createElement('div');
      row.className = 'mode-info-row';
      const h = document.createElement('h4');
      h.textContent = heading;
      const p = document.createElement('p');
      p.textContent = desc;
      row.append(h, p);
      list.appendChild(row);
    }
    content.appendChild(list);
  } else if (kind === 'unsigned') {
    badge.textContent = '!';
    badge.className = 'modal-badge is-warn';
    title.textContent = t('unsignedTitle');
    sub.textContent = t('unsignedSub');
    const box = document.createElement('div');
    box.className = 'info-modal-warn-box';
    box.innerHTML = t('unsignedDesc');
    content.appendChild(box);
  } else {
    badge.textContent = '?';
    badge.className = 'modal-badge is-help';
    title.textContent = t('signedTitle');
    sub.textContent = t('signedSub');

    const grid = document.createElement('div');
    grid.className = 'signed-grid';

    const makeListBox = (cls, heading, items) => {
      const box = document.createElement('div');
      box.className = `signed-box ${cls}`;
      const h = document.createElement('h3');
      h.textContent = heading;
      const ul = document.createElement('ul');
      for (const item of items) {
        const li = document.createElement('li');
        li.textContent = item;
        ul.appendChild(li);
      }
      box.append(h, ul);
      return box;
    };

    const custodyBox = document.createElement('div');
    custodyBox.className = 'signed-box signed-box-info';
    const ch = document.createElement('h3');
    ch.textContent = t('signedCustodyTitle');
    const cp = document.createElement('p');
    cp.textContent = t('signedCustodyText');
    const linkWrap = document.createElement('div');
    linkWrap.className = 'signed-key-links';
    const a = document.createElement('a');
    a.href = 'https://github.com/zhiyi7/steadkey-web-flasher/tree/main/keys';
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.textContent = t('signedPubKeyLink');
    linkWrap.appendChild(a);
    custodyBox.append(ch, cp, linkWrap);

    const dataBox = document.createElement('div');
    dataBox.className = 'signed-box signed-box-info';
    const dh = document.createElement('h3');
    dh.textContent = t('signedDataTitle');
    const dp = document.createElement('p');
    dp.textContent = t('signedDataText');
    dataBox.append(dh, dp);

    grid.append(
      makeListBox('signed-box-ok', t('signedGuaranteesTitle'), t('signedGuarantees')),
      makeListBox('signed-box-warn', t('signedLimitsTitle'), t('signedLimits')),
      custodyBox,
      dataBox,
    );
    content.appendChild(grid);
  }

  $('info-modal-close').textContent = t('btnClose');
  $('info-modal').hidden = false;
}

function closeInfoModal() {
  $('info-modal').hidden = true;
}

function renderInlineUnsignedNote() {
  if (state.source === 'local') {
    const v = state.localVerify;
    // Hide unsigned reminder until a loaded image is confirmed unsigned.
    $('unsigned-inline-note').hidden = !v || v.signed;
    return;
  }
  const showUnsigned =
    state.signing === 'unsigned' ||
    !hasBuildsFor(state.board, state.flashMiB, state.identity, true);
  $('unsigned-inline-note').hidden = !showUnsigned;
}

function openDisclaimerModal(identityId) {
  const meta = getIdentityMeta(identityId);
  if (!meta) return;
  state.pendingDisclaimerIdentity = identityId;
  const d = meta.disclaimer_i18n?.[state.lang] || meta.disclaimer_i18n?.en || meta.disclaimer_i18n?.zh || {};
  $('disclaimer-title').textContent = d.title || t('disclaimerDefaultTitle');
  $('disclaimer-variant-name').textContent = localizedLabel(meta, meta.id);

  const body = $('disclaimer-body');
  body.innerHTML = '';
  if (d.summary) {
    const p = document.createElement('p');
    p.style.margin = '0';
    p.textContent = d.summary;
    body.appendChild(p);
  }
  if (Array.isArray(d.points) && d.points.length) {
    const ul = document.createElement('ul');
    for (const pt of d.points) {
      const li = document.createElement('li');
      li.textContent = pt;
      ul.appendChild(li);
    }
    body.appendChild(ul);
  }

  $('disclaimer-agree-text').textContent = d.agree || t('disclaimerDefaultAgree');
  $('disclaimer-cancel').textContent = t('disclaimerCancel');
  $('disclaimer-confirm').textContent = t('disclaimerConfirm');
  $('disclaimer-agree').checked = false;
  $('disclaimer-confirm').disabled = true;
  $('disclaimer-modal').hidden = false;
}

function closeDisclaimerModal(accepted) {
  const pendingId = state.pendingDisclaimerIdentity;
  state.pendingDisclaimerIdentity = null;
  $('disclaimer-modal').hidden = true;
  if (!pendingId) return;
  if (accepted) {
    state.confirmedDisclaimers.add(pendingId);
    state.identity = pendingId;
  } else if (!state.confirmedDisclaimers.has(pendingId)) {
    state.identity = state.lastSafeIdentity;
  }
  $('confirm-check').checked = false;
  refreshAll();
}

function log(line) {
  const ts = new Date().toLocaleTimeString('en-GB', { hour12: false });
  state.logs.push(`[${ts}] ${line}`);
  if (state.logs.length > 200) state.logs.shift();
  $('tech-log').textContent = state.logs.join('\n');
}

function setStatus(text, tone = '') {
  const box = $('status-box');
  if (!text) {
    box.hidden = true;
    box.textContent = '';
    box.className = 'status-box';
    return;
  }
  box.textContent = text;
  box.className = 'status-box' + (tone ? ` is-${tone}` : '');
  box.hidden = false;
}

function setProgress(visible, pct = 0, stage = '') {
  $('progress-wrap').hidden = !visible;
  const clamped = Math.max(0, Math.min(100, Math.floor(pct)));
  $('progress-fill').style.width = `${clamped}%`;
  $('progress-pct').textContent = `${clamped}%`;
  if (stage) $('progress-stage').textContent = stage;
}

function words(...values) {
  const out = new Uint8Array(4 * values.length);
  const view = new DataView(out.buffer);
  values.forEach((v, i) => view.setUint32(i * 4, v, true));
  return out;
}

const fingerprint = info =>
  JSON.stringify([info.flags, info.flashCryptCnt, info.keyPurposes, info.chipId, info.apiVersion]);

class RomLoader extends ESPLoader {
  async flashBlock(data, seq, timeout) {
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        return await super.flashBlock(data, seq, timeout);
      } catch (error) {
        if (attempt === 2 || !rejectedFlashData(error)) throw error;
      }
    }
  }
}

function updateBrowserBadge() {
  const pill = $('browser-pill');
  if (!window.isSecureContext) {
    pill.textContent = t('pillHttps');
    pill.className = 'pill is-warn';
    return;
  }
  if (state.board === 'esp32-s3') {
    pill.textContent = navigator.serial ? t('pillSerialOk') : t('pillSerialWarn');
    pill.className = navigator.serial ? 'pill is-ok' : 'pill is-warn';
  } else {
    const direct = typeof window.showDirectoryPicker === 'function';
    pill.textContent = direct ? t('pillUf2Ok') : t('pillUf2Warn');
    pill.className = direct ? 'pill is-ok' : 'pill is-warn';
  }
}

function renderBoardCards() {
  document.querySelectorAll('input[name="board"]').forEach(radio => {
    radio.checked = radio.value === state.board;
  });
}

function renderFlashCards() {
  const board = SUPPORTED_BOARDS[state.board];
  if (!board.flashMiB.includes(state.flashMiB)) state.flashMiB = board.flashMiB[0];
  const container = $('flash-options');
  container.innerHTML = '';
  for (const mib of board.flashMiB) {
    const label = document.createElement('label');
    label.className = 'mode-card';
    const input = document.createElement('input');
    input.type = 'radio';
    input.name = 'flash-mib';
    input.value = String(mib);
    input.checked = state.flashMiB === mib;
    input.addEventListener('change', () => {
      if (!input.checked) return;
      state.flashMiB = mib;
      state.localVerify = null;
      if (state.localUf2 && !state.localUf2.wrongBoard) {
        state.localUf2.info = inspectUf2(state.localUf2.data, mib);
      }
      $('confirm-check').checked = false;
      refreshAll();
      if (state.source === 'local' && (state.localFiles.length || state.localUf2)) {
        runLocalVerification();
      }
    });
    const text = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'mode-title';
    title.textContent = `${mib} MiB`;
    const desc = document.createElement('div');
    desc.className = 'mode-desc';
    desc.textContent =
      state.board === 'esp32-s3' ? t('flashSizeDescS3')(mib) : t('flashSizeDescRp')(mib);
    text.append(title, desc);
    label.append(input, text);
    container.appendChild(label);
  }
}

function renderVariantAndSigningCards() {
  const ids = state.manifest.identities.length
    ? state.manifest.identities
    : [{ id: 'steadkey', label: t('defaultIdentityLabel'), requires_disclaimer: false }];

  if (!ids.some(x => x.id === state.identity)) state.identity = ids[0].id;
  if (!ids.some(x => x.id === state.lastSafeIdentity)) {
    state.lastSafeIdentity = ids.find(x => !x.requires_disclaimer)?.id || ids[0].id;
  }

  const varContainer = $('variant-options');
  varContainer.innerHTML = '';
  for (const item of ids) {
    const label = document.createElement('label');
    label.className = 'mode-card';
    const input = document.createElement('input');
    input.type = 'radio';
    input.name = 'identity';
    input.value = item.id;
    input.checked = state.identity === item.id;
    input.addEventListener('change', () => {
      if (!input.checked) return;
      const nextId = item.id;
      $('confirm-check').checked = false;
      if (identityNeedsDisclaimer(nextId) && !state.confirmedDisclaimers.has(nextId)) {
        openDisclaimerModal(nextId);
        return;
      }
      state.identity = nextId;
      if (!identityNeedsDisclaimer(nextId)) state.lastSafeIdentity = nextId;
      refreshAll();
    });
    const text = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'mode-title';
    title.textContent = localizedLabel(item, item.id);
    const desc = document.createElement('div');
    desc.className = 'mode-desc';
    desc.textContent = item.requires_disclaimer ? t('variantDescDisclaimer') : t('variantDescDefault');
    text.append(title, desc);
    label.append(input, text);
    varContainer.appendChild(label);
  }

  const ack = $('variant-ack');
  if (
    state.source === 'manifest' &&
    identityNeedsDisclaimer(state.identity) &&
    state.confirmedDisclaimers.has(state.identity)
  ) {
    ack.hidden = false;
    ack.innerHTML = '';
    const span = document.createElement('span');
    span.textContent = t('variantAckText');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = t('variantAckView');
    btn.addEventListener('click', () => openDisclaimerModal(state.identity));
    ack.append(span, btn);
  } else {
    ack.hidden = true;
  }

  // Signing cards availability
  const signedAvailable = hasBuildsFor(state.board, state.flashMiB, state.identity, true);
  const unsignedAvailable = hasBuildsFor(state.board, state.flashMiB, state.identity, false);
  const hasAnyRelease = state.manifest.releases.length > 0;

  if (state.source === 'manifest') {
    if (state.signing === 'signed' && !signedAvailable && unsignedAvailable) state.signing = 'unsigned';
    else if (state.signing === 'unsigned' && !unsignedAvailable && signedAvailable) state.signing = 'signed';
  }

  const cardSigned = $('card-signed');
  const cardUnsigned = $('card-unsigned');
  const cardLocal = $('card-local');
  const radioSigned = cardSigned.querySelector('input[value="signed"]');
  const radioUnsigned = cardUnsigned.querySelector('input[value="unsigned"]');
  const radioLocal = cardLocal?.querySelector('input[value="local"]');

  const signedDisabled = state.source === 'manifest' && hasAnyRelease && !signedAvailable;
  const unsignedDisabled = state.source === 'manifest' && hasAnyRelease && !unsignedAvailable;

  radioSigned.disabled = signedDisabled;
  radioUnsigned.disabled = unsignedDisabled;
  cardSigned.classList.toggle('is-disabled', signedDisabled);
  cardUnsigned.classList.toggle('is-disabled', unsignedDisabled);

  radioSigned.checked = state.source === 'manifest' && state.signing === 'signed';
  radioUnsigned.checked = state.source === 'manifest' && state.signing === 'unsigned';
  if (radioLocal) radioLocal.checked = state.source === 'local';

  cardSigned.querySelector('.mode-desc').textContent = signedDisabled
    ? t('optSignedUnavailableDesc')
    : t('optSignedDesc');

  // Always pick the latest matching release automatically (no version selector)
  const wantSigned = state.signing === 'signed';
  const matchingReleases = state.manifest.releases.filter(r =>
    r.builds.some(
      b =>
        b.board === state.board &&
        Number(b.flash_mib) === state.flashMiB &&
        b.identity === state.identity &&
        Boolean(b.signed) === wantSigned,
    ),
  );
  state.version = matchingReleases.length ? matchingReleases[0].version : '';
}

function renderManifestNotice() {
  const notice = $('manifest-notice');
  const noteObj = state.manifest.rawNote;
  const text =
    typeof noteObj === 'object' && noteObj
      ? (state.lang === 'zh' ? noteObj.zh || noteObj.en : noteObj.en || noteObj.zh) || ''
      : state.manifest.note || '';
  if (text) {
    notice.textContent = text;
    notice.className = 'notice notice-info';
    notice.hidden = false;
  } else {
    notice.hidden = true;
  }
}

function formatCompactBuildMeta(found) {
  if (!found) return '';
  const { release, build } = found;
  const datePart = build.built_at_utc ? build.built_at_utc.slice(0, 10) : '';
  const commitPart = release.commit ? release.commit.slice(0, 7) : '';
  const filesPart = Array.isArray(build.files)
    ? (state.lang === 'zh' ? `${build.files.length} 文件` : `${build.files.length} file${build.files.length > 1 ? 's' : ''}`)
    : '';
  return [release.version, commitPart, datePart, filesPart].filter(Boolean).join(' · ');
}

function findLatestForSigning(signed) {
  const rel = state.manifest.releases.find(r =>
    r.builds.some(
      b =>
        b.board === state.board &&
        Number(b.flash_mib) === state.flashMiB &&
        b.identity === state.identity &&
        Boolean(b.signed) === Boolean(signed),
    ),
  );
  if (!rel) return null;
  return findManifestBuild(state.manifest, {
    board: state.board,
    flashMiB: state.flashMiB,
    identity: state.identity,
    version: rel.version,
    signed,
  });
}

function renderManifestMeta() {
  const signedFound = findLatestForSigning(true);
  const unsignedFound = findLatestForSigning(false);

  const metaSigned = $('meta-signed');
  const metaUnsigned = $('meta-unsigned');
  if (metaSigned) {
    const txt = formatCompactBuildMeta(signedFound);
    metaSigned.textContent = txt;
    metaSigned.hidden = !txt;
  }
  if (metaUnsigned) {
    const txt = formatCompactBuildMeta(unsignedFound);
    metaUnsigned.textContent = txt;
    metaUnsigned.hidden = !txt;
  }

  // Only show the fallback box below if no build matches at all
  const box = $('manifest-meta');
  if (!signedFound && !unsignedFound) {
    box.className = 'firmware-meta';
    box.textContent = t('noOnlineCombo');
    box.hidden = false;
  } else {
    box.hidden = true;
  }
}

function securityTags(security) {
  if (!security) return [];
  const tags = [];
  if (security.secureDownload) tags.push(t('protectedTagSecureDl'));
  if (security.secureBoot) tags.push(t('protectedTagSecureBoot'));
  if (security.hmacRoot) tags.push(t('protectedTagHmac')(security.hmacSlots));
  if (security.jtagDisabled) tags.push(t('protectedTagJtag'));
  return tags;
}

function formatRomStatus(security) {
  if (!security) return t('notConnected');
  return security.protectedDevice ? t('modeProtectedPrefix') : t('modeRom');
}

function renderProtectedNote() {
  const rpNote = $('rp-protected-note');
  if (rpNote) {
    if (state.board === 'rp2350-zero') {
      rpNote.innerHTML = '';
      const strong = document.createElement('strong');
      strong.textContent = t('rpProtectedTitle');
      const ul = document.createElement('ul');
      for (const key of ['rpProtectedItem1', 'rpProtectedItem2', 'rpProtectedItem3']) {
        const li = document.createElement('li');
        li.textContent = t(key);
        ul.appendChild(li);
      }
      rpNote.append(strong, ul);
      rpNote.hidden = false;
    } else {
      rpNote.hidden = true;
      rpNote.innerHTML = '';
    }
  }

  const note = $('s3-protected-note');
  if (!note) return;
  const security = state.board === 'esp32-s3' ? state.s3Session?.security : null;
  if (!security?.protectedDevice) {
    note.hidden = true;
    note.innerHTML = '';
    return;
  }
  const items = [];
  if (security.secureDownload) {
    items.push(t('protectedItemFlash'));
    items.push(t('protectedItemMd5'));
    if (!state.s3Session?.isNativeUsb) items.push(t('protectedItemBaud'));
  }
  if (security.secureBoot) {
    items.push(t('protectedItemKey'));
    if (state.s3Mode === 'full') items.push(t('protectedItemFull'));
  }
  note.innerHTML = '';
  const strong = document.createElement('strong');
  strong.textContent = t('protectedBannerTitle');
  note.appendChild(strong);

  const chips = document.createElement('div');
  chips.className = 'security-chips';
  const addChip = (label, on) => {
    const chip = document.createElement('span');
    chip.className = 'sec-chip ' + (on ? 'is-on' : 'is-opt');
    chip.textContent = on ? `${label} ✓` : label;
    chips.appendChild(chip);
  };
  for (const tag of securityTags(security)) addChip(tag, true);
  if (security.flashCryptKnown) {
    if (security.flashEncrypted) addChip(t('protectedTagFlashEnc'), true);
    else addChip(t('protectedTagFlashEncOpt'), false);
  }
  if (chips.childElementCount) note.appendChild(chips);

  if (items.length) {
    const ul = document.createElement('ul');
    for (const text of items) {
      const li = document.createElement('li');
      li.textContent = text;
      ul.appendChild(li);
    }
    note.appendChild(ul);
  }
  note.hidden = false;
}

function setVerifyStatus(text, tone = '', digest = '', digestLabel = null) {
  const box = $('verify-status');
  if (!box) return;
  if (!text) {
    box.hidden = true;
    box.innerHTML = '';
    box.className = 'firmware-meta verify-box';
    return;
  }
  box.innerHTML = '';
  const title = document.createElement('div');
  title.className = 'verify-title';
  title.textContent = text;
  box.appendChild(title);
  if (digest) {
    const d = document.createElement('div');
    d.className = 'verify-digest';
    d.textContent = `${digestLabel || t('verifyDigestLabel')}: ${digest}`;
    box.appendChild(d);
  }
  box.className = 'firmware-meta verify-box' + (tone ? ` is-${tone}` : '');
  box.hidden = false;
}

async function verifyS3Segments(segments, { expectCommunityKey = false, requireSigned = false } = {}) {
  const layout = s3FlashLayout(state.flashMiB);
  const expectedAddrs = state.s3Mode === 'full' ? [layout.bootloader, layout.table, layout.app] : [layout.app];
  if (segments.length !== expectedAddrs.length || segments.some((s, i) => s.address !== expectedAddrs[i])) {
    return { ok: false, signed: false, pubKeyDigest: '', reasons: ['Firmware addresses do not match selected layout'] };
  }

  const reasons = [];
  const appSeg = segments.find(s => s.address === layout.app);
  const appCheck = inspectEspAppImage(appSeg.data, 9);
  if (!appCheck.ok) reasons.push(...appCheck.reasons);
  if (
    appCheck.details.isSteadKeyApp &&
    appCheck.details.minFlashMiB &&
    appCheck.details.minFlashMiB !== state.flashMiB
  ) {
    reasons.push(`Image requires ${appCheck.details.minFlashMiB} MiB flash, selected ${state.flashMiB} MiB.`);
  }

  const expectedDigest = expectCommunityKey ? COMMUNITY_S3_PUBKEY_DIGEST : null;
  const appSig = await verifySbv2Image(appSeg.data, { expectedPubKeyDigest: expectedDigest });

  let bootSig = null;
  if (state.s3Mode === 'full') {
    const bootSeg = segments.find(s => s.address === layout.bootloader);
    const tableSeg = segments.find(s => s.address === layout.table);
    if (bootSeg.data.length > layout.table) {
      reasons.push('Bootloader overlaps partition table');
    }
    if ((await sha256Hex(tableSeg.data)) !== layout.tableSha256) {
      reasons.push('Partition table SHA-256 does not match selected layout');
    }
    bootSig = await verifySbv2Image(bootSeg.data, { expectedPubKeyDigest: expectedDigest });
    if (bootSig.signed && !bootSig.ok) reasons.push(...bootSig.reasons.map(r => `bootloader: ${r}`));
    if (appSig.signed !== bootSig.signed) {
      reasons.push('Bootloader and app signature states do not match (mix of signed and unsigned images)');
    }
    if (bootSig.signed && appSig.signed) {
      if (bootSig.pubKeyDigest && appSig.pubKeyDigest && bootSig.pubKeyDigest !== appSig.pubKeyDigest) {
        reasons.push('Bootloader and app are signed with different public keys');
      }
      if (bootSig.ok) {
        const bootBody = bootSeg.data.subarray(0, bootSeg.data.length - 4096);
        if (!containsBytes(bootBody, bootSig.pubKeyDigestBytes)) {
          reasons.push('Signed bootloader does not pin its signing key digest');
        }
      }
    }
  }

  if (appSig.signed && !appSig.ok) reasons.push(...appSig.reasons.map(r => `app: ${r}`));
  if (expectCommunityKey && (!appSig.signed || (bootSig && !bootSig.signed))) {
    reasons.push('Online signed build is missing a Secure Boot V2 signature sector');
  }
  if (requireSigned && !appSig.signed) {
    reasons.push(t('verifyRejectUnsignedOnSb'));
  }

  return {
    ok: reasons.length === 0,
    signed: appSig.signed,
    communityMatched: Boolean(expectCommunityKey && appSig.signed && appSig.ok),
    pubKeyDigest: appSig.pubKeyDigest || bootSig?.pubKeyDigest || '',
    reasons: [...new Set(reasons)],
  };
}

async function runLocalVerification() {
  const seq = ++state.verifySeq;
  if (state.source !== 'local') {
    state.localVerify = null;
    renderInlineUnsignedNote();
    renderVerifyStatus();
    return;
  }
  if (state.board === 'rp2350-zero') {
    if (!state.localUf2?.info.ok || !state.localUf2.info.payload) {
      state.localVerify = null;
      renderLocalMeta();
      renderInlineUnsignedNote();
      renderVerifyStatus();
      renderSummaryAndButtons();
      return;
    }
    setVerifyStatus(t('verifyPending'));
    const sig = await verifyRp2350Uf2Signature(state.localUf2.info.payload);
    if (seq !== state.verifySeq) return;
    state.localVerify = {
      ok: !sig.signed || sig.ok,
      signed: sig.signed,
      pubKeyDigest: sig.bootkeyHash,
      reasons: sig.reasons,
    };
    renderLocalMeta();
    renderInlineUnsignedNote();
    renderVerifyStatus();
    renderSummaryAndButtons();
    return;
  }
  if (!state.localFiles.length) {
    state.localVerify = null;
    renderVerifyStatus();
    return;
  }
  const plan = classifyLocalS3Files(state.localFiles, state.flashMiB, state.s3Mode);
  state.localS3Plan = plan;
  if (plan.missing.length) {
    state.localVerify = null;
    renderVerifyStatus();
    return;
  }
  setVerifyStatus(t('verifyPending'));
  const result = await verifyS3Segments(
    plan.segments.map(s => ({ address: s.address, data: s.data, name: s.name })),
    {
      expectCommunityKey: false,
      requireSigned: Boolean(state.s3Session?.security?.secureBoot),
    },
  );
  if (seq !== state.verifySeq) return;
  state.localVerify = result;
  renderLocalMeta();
  renderInlineUnsignedNote();
  renderVerifyStatus();
  renderSummaryAndButtons();
}

function renderVerifyStatus() {
  const isRp = state.board === 'rp2350-zero';
  const commDigest = communityKeyDigestForBoard();
  const digestLabel = isRp ? t('verifyRpDigestLabel') : t('verifyDigestLabel');
  const sbActive = !isRp && Boolean(state.s3Session?.security?.secureBoot);

  if (state.source === 'local') {
    if (isRp) {
      if (!state.localUf2?.info.ok) {
        setVerifyStatus('');
        return;
      }
      const v = state.localVerify;
      if (!v) {
        setVerifyStatus(t('verifyPending'));
        return;
      }
      if (!v.ok) {
        setVerifyStatus(t('verifyFail')(v.reasons.join('; ')), 'error');
      } else if (v.signed) {
        const matchComm = v.pubKeyDigest === commDigest;
        setVerifyStatus(t('verifyPassRpSigTitle')(matchComm), 'ok', v.pubKeyDigest, digestLabel);
      } else {
        setVerifyStatus(t('verifyPassRpUnsigned'), 'warn');
      }
      return;
    }
    if (!state.localS3Plan || state.localS3Plan.missing.length) {
      setVerifyStatus('');
      return;
    }
    const v = state.localVerify;
    if (!v) {
      setVerifyStatus(t('verifyPending'));
      return;
    }
    if (!v.ok) {
      setVerifyStatus(t('verifyFail')(v.reasons.join('; ')), 'error');
    } else if (v.signed) {
      const matchComm = v.pubKeyDigest === commDigest;
      setVerifyStatus(t('verifyPassSigTitle')(matchComm), 'ok', v.pubKeyDigest, digestLabel);
    } else {
      setVerifyStatus(t('verifyPassUnsigned'), sbActive ? 'error' : 'warn');
    }
    return;
  }

  // Online mode
  if (sbActive && state.signing !== 'signed') {
    setVerifyStatus(t('verifyRejectUnsignedOnSb'), 'error');
    return;
  }
  if (state.signing === 'signed' && hasBuildsFor(state.board, state.flashMiB, state.identity, true)) {
    setVerifyStatus(
      isRp ? t('verifyPassRpSigTitle')(true) : t('verifyPassSigTitle')(true),
      'ok',
      commDigest,
      digestLabel,
    );
    return;
  }
  setVerifyStatus('');
}

function localSigLabel(hasSigSector) {
  if (!hasSigSector) return t('metaUnsigned');
  const v = state.localVerify;
  if (!v || !v.signed) return t('metaSignedPending');
  if (v.ok && v.pubKeyDigest === communityKeyDigestForBoard()) return t('metaSigned');
  return v.pubKeyDigest ? `${t('metaSignedLocal')} · ${v.pubKeyDigest.slice(0, 12)}…` : t('metaSignedLocal');
}

function renderLocalMeta() {
  const meta = $('local-meta');
  if (state.source !== 'local') {
    meta.hidden = true;
    return;
  }
  if (state.board === 'rp2350-zero') {
    if (!state.localUf2) {
      meta.hidden = true;
      $('local-file-title').textContent = t('localTitleRp');
      return;
    }
    $('local-file-title').textContent = state.localUf2.name;
    meta.hidden = false;
    if (state.localUf2.wrongBoard) {
      meta.className = 'firmware-meta is-error';
      meta.textContent = t('localWrongBoardBin');
    } else if (state.localUf2.info.ok) {
      const mib = state.localUf2.info.detectedFlashMiB ?? state.flashMiB;
      const sigText = localSigLabel(Boolean(state.localVerify?.signed));
      meta.className = 'firmware-meta';
      meta.textContent = `${t('metaReady')} · ${sigText} · ${mib} MiB · ${formatBytes(state.localUf2.data.length)} · ${state.localUf2.name}`;
    } else {
      meta.className = 'firmware-meta is-error';
      meta.textContent = state.localUf2.info.reason;
    }
    return;
  }

  if (!state.localFiles.length) {
    meta.hidden = true;
    state.localS3Plan = null;
    $('local-file-title').textContent =
      state.s3Mode === 'full' ? t('localTitleS3Full') : t('localTitleS3App');
    return;
  }

  const plan = classifyLocalS3Files(state.localFiles, state.flashMiB, state.s3Mode);
  state.localS3Plan = plan;
  $('local-file-title').textContent = state.localFiles.map(f => f.name).join(', ');
  meta.hidden = false;

  const issues = [];
  const hasUf2Drop = state.localFiles.some(
    f => f.data.length >= 512 && f.data[0] === 0x55 && f.data[1] === 0x46 && f.data[2] === 0x32 && f.data[3] === 0x0a,
  );
  if (hasUf2Drop && !plan.segments.length) {
    meta.className = 'firmware-meta is-error';
    meta.textContent = t('localWrongBoardUf2');
    return;
  }
  if (plan.missing.length) {
    if (state.s3Mode === 'full') {
      const sep = state.lang === 'zh' ? '、' : ', ';
      issues.push(t('metaFullMissingPrefix')(plan.missing.join(sep)));
      const missingBootOrTable = plan.missing.some(m => m.includes('bootloader') || m.includes('partition'));
      if (missingBootOrTable) issues.push(t('metaFullMissingHint'));
    } else {
      issues.push(...plan.missing.map(m => `${t('metaMissing')}: ${m}`));
    }
  }
  if (plan.appInspect && !plan.appInspect.ok) issues.push(...plan.appInspect.reasons);
  if (
    plan.appInspect?.details.isSteadKeyApp &&
    plan.appInspect.details.minFlashMiB &&
    plan.appInspect.details.minFlashMiB !== state.flashMiB
  ) {
    issues.push(
      `Image requires ${plan.appInspect.details.minFlashMiB} MiB flash, selected ${state.flashMiB} MiB.`,
    );
  }
  if (state.localVerify && !state.localVerify.ok) {
    issues.push(...state.localVerify.reasons);
  }

  if (issues.length) {
    meta.className = 'firmware-meta is-error';
    meta.textContent = state.s3Mode === 'full' && plan.missing.length ? issues.join(' ') : issues.join('; ');
  } else {
    const d = plan.appInspect?.details;
    const sigText = localSigLabel(Boolean(d?.hasSignatureSector));
    const fileNames = plan.segments.map(s => s.name).join(', ');
    if (state.s3Mode === 'app_only' && plan.ignored?.length) {
      const sep = state.lang === 'zh' ? '、' : ', ';
      meta.className = 'firmware-meta is-warn';
      meta.textContent = t('metaAppIgnoredHint')(plan.ignored.join(sep), fileNames);
    } else {
      meta.className = 'firmware-meta';
      meta.textContent = `${t('metaReady')} · ${sigText}${d?.version ? ` · ${d.version}` : ''} · ${fileNames}`;
    }
  }
}

function activeFirmwareReady() {
  if (state.source === 'manifest') {
    if (!identityConfirmed(state.identity)) return false;
    if (state.board === 'esp32-s3' && state.s3Session?.security?.secureBoot && state.signing !== 'signed') {
      return false;
    }
    return Boolean(
      state.version &&
        findManifestBuild(state.manifest, {
          board: state.board,
          flashMiB: state.flashMiB,
          identity: state.identity,
          version: state.version,
          signed: state.signing === 'signed',
        }),
    );
  }
  if (state.board === 'rp2350-zero') {
    return Boolean(state.localUf2?.info.ok && state.localVerify?.ok);
  }
  const plan = state.localS3Plan;
  if (!plan || plan.missing.length) return false;
  if (plan.appInspect && !plan.appInspect.ok) return false;
  if (
    plan.appInspect?.details.isSteadKeyApp &&
    plan.appInspect.details.minFlashMiB &&
    plan.appInspect.details.minFlashMiB !== state.flashMiB
  ) {
    return false;
  }
  if (!state.localVerify || !state.localVerify.ok) return false;
  if (state.s3Session?.security?.secureBoot && !hasSbv2SignatureSector(plan.segments.find(s => s.role === 'app')?.data)) {
    return false;
  }
  return plan.segments.length > 0;
}

function renderSummaryAndButtons() {
  const isS3 = state.board === 'esp32-s3';
  const fwReady = activeFirmwareReady();
  const s3FlashMismatch =
    isS3 &&
    state.s3Session?.detectedFlashMiB &&
    state.s3Session.detectedFlashMiB !== state.flashMiB;

  const deviceReady = isS3 ? Boolean(state.s3Session && !s3FlashMismatch) : Boolean(state.rpDirHandle);
  const isSigned = isEffectiveSigned();
  const sigTag =
    state.source === 'local'
      ? localSigLabel(isSigned)
      : isSigned
        ? t('metaSigned')
        : t('metaUnsigned');

  $('s3-mode-group').hidden = !isS3;
  $('connect-s3').hidden = !isS3;
  $('connect-rp2350').hidden = isS3;
  $('local-file-hint').innerHTML = isS3 ? t('localHintS3') : t('localHintRp');
  $('local-file').accept = '.bin,.uf2';
  $('local-file').multiple = isS3;

  $('source-manifest').hidden = state.source !== 'manifest';
  $('source-local').hidden = state.source !== 'local';

  const statusEl = $('fact-status');
  const flashEl = $('fact-flash');
  const security = state.s3Session?.security;
  if (!state.s3Session) {
    statusEl.textContent = t('notConnected');
    statusEl.classList.remove('is-protected');
    flashEl.classList.remove('is-protected');
  } else {
    statusEl.textContent = formatRomStatus(security);
    statusEl.classList.toggle('is-protected', Boolean(security?.protectedDevice));
    if (state.s3Session.flashProtected) {
      flashEl.textContent = t('protectedFlash');
      flashEl.classList.add('is-protected');
    } else {
      flashEl.textContent = state.s3Session.detectedFlashMiB ? `${state.s3Session.detectedFlashMiB} MiB` : t('unread');
      flashEl.classList.remove('is-protected');
    }
  }
  if (!state.rpDirHandle && $('fact-rp-dir').textContent !== t('rebooting')) {
    $('fact-rp-dir').textContent = t('notSelected');
  }

  $('btn-disconnect-s3').hidden = !state.s3Session;
  $('btn-connect-s3').disabled = state.busy || !navigator.serial;
  $('btn-connect-all').disabled = state.busy || !navigator.serial;
  const baudSel = $('s3-baud');
  const editBaudBtn = $('btn-edit-baud');
  const isNative = Boolean(state.s3Session?.isNativeUsb);
  if (baudSel) {
    baudSel.value = state.baudPref;
    baudSel.disabled = state.busy || isNative;
    if (isNative) baudSel.hidden = true;
  }
  if (editBaudBtn) {
    editBaudBtn.hidden = isNative;
    editBaudBtn.disabled = state.busy;
    editBaudBtn.title = t('baudEditTitle');
    editBaudBtn.setAttribute('aria-label', t('baudEditTitle'));
  }
  const baudEl = $('fact-baud');
  if (baudEl) {
    if (!state.s3Session) {
      baudEl.textContent = t('baudPrefLabel')(state.baudPref);
    } else if (isNative) {
      baudEl.textContent = t('baudNativeUsb');
    } else {
      const suffix = state.s3Session.baudFallback ? t('baudFallbackSuffix') : '';
      baudEl.textContent = `${state.s3Session.baud.toLocaleString()} bps${suffix}`;
    }
  }
  $('btn-pick-rp2350').disabled = state.busy || typeof window.showDirectoryPicker !== 'function';
  $('btn-download-uf2').disabled = state.busy || isS3 || !fwReady;

  const variantName =
    state.source === 'local'
      ? state.lang === 'zh'
        ? '本地文件'
        : 'Local File'
      : localizedLabel(getIdentityMeta(state.identity), state.identity);

  if (s3FlashMismatch) {
    $('flash-summary').textContent = t('summaryMismatch')(state.s3Session.detectedFlashMiB, state.flashMiB);
  } else if (!fwReady) {
    $('flash-summary').textContent = t('summaryNeedFw');
  } else if (isS3) {
    const modeLabel = state.s3Mode === 'full' ? t('modeSummaryFull') : t('modeSummaryApp');
    $('flash-summary').textContent = t('summaryS3')(state.flashMiB, modeLabel, variantName, sigTag, Boolean(state.s3Session));
  } else {
    $('flash-summary').textContent = t('summaryRp')(state.flashMiB, variantName, sigTag, state.rpDirHandle?.name || '');
  }

  if (isS3 && security?.protectedDevice) {
    $('confirm-text').textContent =
      state.s3Mode === 'full' ? t('confirmProtectedFull')(state.flashMiB) : t('confirmProtectedApp')(state.flashMiB);
  } else if (isSigned && state.source === 'manifest') {
    $('confirm-text').textContent = !isS3
      ? t('confirmRpOnlineSigned')(state.flashMiB)
      : state.s3Mode === 'full'
        ? t('confirmFullSigned')(state.flashMiB)
        : t('confirmAppSigned');
  } else if (isSigned && state.source === 'local') {
    $('confirm-text').textContent = !isS3
      ? t('confirmLocalRpSigned')(state.flashMiB)
      : state.s3Mode === 'full'
        ? t('confirmLocalFullSigned')(state.flashMiB)
        : t('confirmLocalAppSigned')(state.flashMiB);
  } else {
    $('confirm-text').textContent =
      isS3 && state.s3Mode === 'full' ? t('confirmFullUnsigned')(state.flashMiB) : t('confirmDefaultUnsigned');
  }

  $('btn-flash').disabled = state.busy || !fwReady || !deviceReady || !$('confirm-check').checked;
}

function refreshAll() {
  applyI18nStatic();
  updateBrowserBadge();
  renderBoardCards();
  renderFlashCards();
  renderVariantAndSigningCards();
  renderInlineUnsignedNote();
  renderManifestNotice();
  renderManifestMeta();
  renderLocalMeta();
  renderProtectedNote();
  renderVerifyStatus();
  renderSummaryAndButtons();
}

async function loadManifest() {
  try {
    const resp = await fetch('/manifest.json', { cache: 'no-store' });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const raw = await resp.json();
    const parsed = validateManifest(raw);
    if (!parsed.valid) throw new Error(parsed.reason);
    parsed.rawNote = raw.note_i18n ?? null;
    state.manifest = parsed;
    log(`Loaded manifest.json (${parsed.releases.length} release(s), ${parsed.identities.length} variant(s))`);
  } catch (err) {
    const notice = $('manifest-notice');
    notice.textContent = t('statusManifestErr')(err.message);
    notice.className = 'notice notice-warn';
    notice.hidden = false;
    log(`manifest.json load failed: ${err.message}`);
  }
  refreshAll();
}

async function disconnectS3() {
  const active = state.s3Session;
  state.s3Session = null;
  if (active) await active.loader.transport.disconnect().catch(() => {});
  $('fact-status').textContent = t('notConnected');
  $('fact-status').classList.remove('is-protected');
  $('fact-chip').textContent = '—';
  $('fact-flash').textContent = '—';
  $('fact-flash').classList.remove('is-protected');
  $('fact-baud').textContent = '—';
  renderProtectedNote();
  renderVerifyStatus();
  renderSummaryAndButtons();
}

async function openS3ROM(port, { below = Infinity, expected = null, trace = [], preferredBaud = state.baudPref } = {}) {
  const { usbVendorId, usbProductId } = port.getInfo();
  const isNativeUsb = usbVendorId === 0x303a && usbProductId === 0x1001;
  const allowFast = !isNativeUsb && (preferredBaud !== 'auto' || (usbVendorId === 0x1a86 && usbProductId === 0x7523));
  const terminal = { clean() {}, writeLine() {}, write() {} };

  async function tryOpen(baud, reconnect = false) {
    const transport = new Transport(port);
    const loader = new RomLoader({ transport, baudrate: baud, romBaudrate: baud, terminal });
    try {
      await loader.detectChip('no_reset', baud === BASE_BAUD ? 4 : 1);
      const info = await loader.getSecurityInfo(false);
      const security = classifyRomSecurity(info, loader.secureDownloadMode, loader.IS_STUB);
      const baseline = fingerprint(info);
      if (!security.supported || (expected && baseline !== expected)) {
        const detail = !security.supported
          ? security.reason
          : 'ROM security state changed on reconnect';
        const err = new Error(`${detail} (chip ${info.chipId}, flags 0x${(info.flags >>> 0).toString(16)})`);
        if (baud === BASE_BAUD) err.targetMismatch = true;
        throw err;
      }
      for (let i = 0; baud > BASE_BAUD && i < 3; i++) {
        if (fingerprint(await loader.getSecurityInfo(false)) !== baseline) {
          throw new Error('High-speed UART failed to read a consistent ROM security digest');
        }
      }
      if (reconnect && expected !== baseline) throw new Error('ROM state changed on reconnect');
      let detectedFlashMiB = null;
      const flashProtected = security.secureDownload;
      if (baud === BASE_BAUD && !reconnect) {
        if (security.secureDownload) {
          log('Secure Download Mode active: skipping flash ID read (flash size unreadable)');
        } else {
          try {
            await loader.flashSpiAttach(0);
            const sizeStr = await loader.detectFlashSize();
            detectedFlashMiB = parseFlashSizeString(sizeStr);
          } catch (err) {
            log(`Flash size auto-detect skipped: ${err.message}`);
          }
        }
      }
      return { loader, port, baseline, baud, info, security, detectedFlashMiB, flashProtected, isNativeUsb, baudFallback: false, trace };
    } catch (error) {
      if (port.readable || port.writable) await transport.disconnect().catch(() => {});
      throw error;
    }
  }

  let slow = await tryOpen(BASE_BAUD, expected !== null);
  const { detectedFlashMiB, flashProtected } = slow;
  const candidates = baudCandidates(preferredBaud, { allowFast, below }).filter(r => r > BASE_BAUD);
  if (!candidates.length) {
    if (isNativeUsb) log('Native USB Serial/JTAG detected (0x303a:0x1001): UART baud rate is not used');
    return slow;
  }

  expected = slow.baseline;
  await slow.loader.transport.disconnect();

  for (const baud of candidates) {
    try {
      const fast = await tryOpen(baud, true);
      trace.push(`${baud} bps: direct ROM handshake OK (3x verified)`);
      log(`Handshake OK at ${baud.toLocaleString()} bps (direct, 3x verified)`);
      return { ...fast, detectedFlashMiB, flashProtected };
    } catch (err) {
      trace.push(`${baud} bps: direct handshake failed (${err.message})`);
      log(`${baud.toLocaleString()} bps direct handshake failed: ${err.message}`);
    }

    try {
      slow = await tryOpen(BASE_BAUD, true);
      const { loader } = slow;
      await loader.command(loader.ESP_CHANGE_BAUDRATE, words(baud, 0));
      await loader.transport.changeBaudrate(baud);
      if (typeof loader.transport.drainInput === 'function') {
        await loader.transport.drainInput(50, 250);
      }
      for (let i = 0; i < 3; i++) {
        const x = await loader.getSecurityInfo(false);
        const sec = classifyRomSecurity(x, loader.secureDownloadMode, loader.IS_STUB);
        if (!sec.supported || fingerprint(x) !== expected) {
          throw new Error('ROM security digest mismatch after baud change');
        }
      }
      trace.push(`${baud} bps: explicit ESP_CHANGE_BAUDRATE OK (3x verified)`);
      log(`Handshake OK at ${baud.toLocaleString()} bps (explicit baud switch, 3x verified)`);
      return { ...slow, baud, detectedFlashMiB, flashProtected };
    } catch (err) {
      trace.push(`${baud} bps: explicit baud switch failed (${err.message})`);
      log(`${baud.toLocaleString()} bps explicit baud switch failed, falling back: ${err.message}`);
      if (port.readable || port.writable) await slow.loader.transport.disconnect().catch(() => {});
      if (err.targetMismatch) throw err;
    }
  }
  const fallback = await tryOpen(BASE_BAUD, true);
  log(`Using fallback rate ${BASE_BAUD.toLocaleString()} bps`);
  return { ...fallback, detectedFlashMiB, flashProtected, baudFallback: true };
}

async function connectS3(showAll = false) {
  if (state.busy) return;
  state.busy = true;
  $('confirm-check').checked = false;
  setStatus(t('statusS3Connecting'));
  renderSummaryAndButtons();
  try {
    await disconnectS3();
    const port = await navigator.serial.requestPort(showAll ? {} : { filters: S3_FILTERS });
    const session = await openS3ROM(port, { preferredBaud: state.baudPref });
    state.s3Session = session;
    const chipName = session.loader.chip?.CHIP_NAME ?? `Chip ID ${session.info.chipId}`;
    $('fact-chip').textContent = chipName;
    log(
      `Connected ${chipName} (${session.isNativeUsb ? 'native USB' : session.baud + ' bps'}), flags=0x${(session.info.flags >>> 0).toString(16)}, ` +
      `keyPurposes=[${session.info.keyPurposes.slice(0, 6).join(',')}], ` +
      `flash=${session.flashProtected ? 'protected/unreadable' : (session.detectedFlashMiB ?? 'unknown') + ' MiB'}`,
    );

    if (session.security.secureBoot && state.s3Mode === 'full') {
      state.s3Mode = 'app_only';
      const radio = document.querySelector('input[name="s3-mode"][value="app_only"]');
      if (radio) radio.checked = true;
      log('Secure Boot V2 detected: switched default flash mode to App Firmware Only');
    }

    if (state.source === 'local' && state.localFiles.length) {
      await runLocalVerification();
    }

    if (
      session.detectedFlashMiB &&
      [4, 8].includes(session.detectedFlashMiB) &&
      session.detectedFlashMiB !== state.flashMiB
    ) {
      setStatus(t('statusS3Mismatch')(session.detectedFlashMiB, state.flashMiB), 'warn');
    } else {
      setStatus('');
    }
  } catch (err) {
    if (err.name === 'NotFoundError') setStatus(t('statusS3NoPort'));
    else {
      setStatus(t('statusS3ConnFail')(err.message), 'err');
      log(`S3 connect failed: ${err.message}`);
    }
  } finally {
    state.busy = false;
    refreshAll();
  }
}

async function fetchManifestAsset(fileMeta) {
  setProgress(true, 0, t('stageDownload')(fileMeta.name ?? fileMeta.url));
  const assetUrl = new URL(fileMeta.url, location.origin + '/').toString();
  const resp = await fetch(assetUrl, { cache: 'no-store' });
  if (!resp.ok) throw new Error(`HTTP ${resp.status} for ${assetUrl}`);
  const bytes = new Uint8Array(await resp.arrayBuffer());
  if (fileMeta.sha256) {
    const actual = await sha256Hex(bytes);
    if (actual !== fileMeta.sha256.toLowerCase()) {
      throw new Error(`SHA-256 mismatch for ${fileMeta.name ?? fileMeta.url}`);
    }
  }
  return bytes;
}

async function resolveS3Segments() {
  if (state.source === 'local') {
    return state.localS3Plan.segments.map(s => ({ address: s.address, data: s.data, name: s.name }));
  }
  const found = findManifestBuild(state.manifest, {
    board: state.board,
    flashMiB: state.flashMiB,
    identity: state.identity,
    version: state.version,
    signed: state.signing === 'signed',
  });
  if (!found) throw new Error('Matching firmware entry not found');
  const files = state.s3Mode === 'full' ? found.build.files : found.build.files.filter(f => f.role === 'app');
  if (!files.length) throw new Error('Missing required image files in manifest');
  const out = [];
  for (const f of files) {
    out.push({ address: Number(f.address), data: await fetchManifestAsset(f), name: f.name ?? f.role });
  }
  out.sort((a, b) => a.address - b.address);
  return out;
}

async function resolveUf2Payload() {
  if (state.source === 'local') {
    if (!state.localUf2?.info.ok) throw new Error('Select a valid .uf2 file first');
    const sig = await verifyRp2350Uf2Signature(state.localUf2.info.payload);
    if (sig.signed && !sig.ok) {
      setVerifyStatus(t('verifyFail')(sig.reasons.join('; ')), 'error');
      throw new Error(sig.reasons.join('; '));
    }
    if (sig.signed) {
      const matchComm = sig.bootkeyHash === COMMUNITY_RP2350_BOOTKEY_HASH;
      setVerifyStatus(t('verifyPassRpSigTitle')(matchComm), 'ok', sig.bootkeyHash, t('verifyRpDigestLabel'));
      log(`Pre-flash RP2350 secp256k1 verify OK (BOOTKEY=${sig.bootkeyHash}, community=${matchComm})`);
    } else {
      setVerifyStatus(t('verifyPassRpUnsigned'), 'warn');
      log('Pre-flash RP2350 UF2 verify OK (unsigned build)');
    }
    return { name: state.localUf2.name, data: state.localUf2.data };
  }
  const found = findManifestBuild(state.manifest, {
    board: state.board,
    flashMiB: state.flashMiB,
    identity: state.identity,
    version: state.version,
    signed: state.signing === 'signed',
  });
  const uf2Meta = found?.build.files?.find(f => f.role === 'uf2' || f.url?.endsWith('.uf2'));
  if (!uf2Meta) throw new Error('UF2 file missing in manifest');
  const data = await fetchManifestAsset(uf2Meta);
  const check = inspectUf2(data);
  if (!check.ok) throw new Error(check.reason);
  if (found.build.signed) {
    setProgress(true, 10, t('stageVerifyImage'));
    const sig = await verifyRp2350Uf2Signature(check.payload, {
      expectedBootkeyHash: COMMUNITY_RP2350_BOOTKEY_HASH,
    });
    if (!sig.signed || !sig.ok) {
      const msg = sig.reasons.length ? sig.reasons.join('; ') : 'Online signed UF2 is missing a signature block';
      setVerifyStatus(t('verifyFail')(msg), 'error');
      throw new Error(msg);
    }
    setVerifyStatus(t('verifyPassRpSigTitle')(true), 'ok', sig.bootkeyHash, t('verifyRpDigestLabel'));
    log(`Pre-flash RP2350 secp256k1 verify OK (community BOOTKEY=${sig.bootkeyHash})`);
  }
  return { name: uf2Meta.name ?? `steadkey-rp2350-${found.release.version}.uf2`, data };
}

async function flashS3() {
  const layout = s3FlashLayout(state.flashMiB);
  const segments = await resolveS3Segments();
  const expectCommunityKey = state.source === 'manifest' && state.signing === 'signed';
  const requireSigned = Boolean(state.s3Session?.security?.secureBoot);

  // Full in-browser verification BEFORE touching flash
  setProgress(true, 0, t('stageVerifyImage'));
  const verify = await verifyS3Segments(segments, { expectCommunityKey, requireSigned });
  if (!verify.ok) {
    setVerifyStatus(t('verifyFail')(verify.reasons.join('; ')), 'error');
    throw new Error(verify.reasons.join('; '));
  }
  if (verify.signed) {
    const matchComm = verify.pubKeyDigest === COMMUNITY_S3_PUBKEY_DIGEST;
    setVerifyStatus(t('verifyPassSigTitle')(matchComm), 'ok', verify.pubKeyDigest);
    log(`Pre-flash SBV2 verify OK (pubkey digest=${verify.pubKeyDigest}, community=${matchComm})`);
  } else {
    setVerifyStatus(t('verifyPassUnsigned'), 'warn');
    log('Pre-flash image verify OK (unsigned build)');
  }

  const totalBytes = segments.reduce((sum, s) => sum + s.data.length, 0);
  const { port, baseline, trace } = state.s3Session;

  const start = performance.now();
  for (;;) {
    const { loader, baud, security } = state.s3Session;
    try {
      if (fingerprint(await loader.getSecurityInfo(false)) !== baseline) {
        throw new Error('ROM security state changed; aborting');
      }
      await loader.flashSpiAttach(0);
      await loader.checkCommand('set ROM SPI parameters', 0x0b, words(0, layout.flashBytes, 65536, 4096, 256, 0xffff));

      if (state.s3Mode === 'app_only') {
        if (security.secureDownload) {
          log('Secure Download Mode active: skipping partition-table MD5 check');
        } else {
          setProgress(true, 0, t('stageVerifyTable'));
          const digest = normalizeMd5Digest(await loader.flashMd5sum(layout.table, 3072));
          if (digest !== layout.tableDigest) {
            throw new Error('Partition table mismatch. For blank boards, switch to Full Partition Flash.');
          }
        }
      }

      loader.FLASH_WRITE_SIZE = baud > 921600 ? 0x200 : 0x400;
      const doneOffsets = new Array(segments.length).fill(0);
      const rateLabel = state.s3Session.isNativeUsb ? t('baudNativeUsb') : `${baud.toLocaleString()} bps`;
      setStatus(t('statusS3Writing')(segments.length, rateLabel));
      await loader.writeFlash({
        fileArray: segments.map(s => ({ address: s.address, data: s.data })),
        flashSize: 'keep',
        flashMode: 'keep',
        flashFreq: 'keep',
        eraseAll: false,
        compress: false,
        reportProgress: (idx, written) => {
          doneOffsets[idx] = written;
          const sum = doneOffsets.reduce((a, b) => a + b, 0);
          setProgress(
            true,
            (100 * sum) / totalBytes,
            t('stageWriteSeg')(segments[idx].name),
          );
        },
      });
      break;
    } catch (err) {
      if (baud <= BASE_BAUD || !isRetryableSerialError(err)) throw err;
      log(`${baud} bps unstable, lowering baud: ${err.message}`);
      await loader.transport.disconnect().catch(() => {});
      state.s3Session = await openS3ROM(port, { below: baud, expected: baseline, trace, preferredBaud: state.baudPref });
      renderSummaryAndButtons();
    }
  }

  if (fingerprint(await state.s3Session.loader.getSecurityInfo(false)) !== baseline) {
    throw new Error('Unexpected ROM security state after write; do not reset');
  }
  const secs = Math.round((performance.now() - start) / 1000);
  setProgress(true, 100, t('stageDone'));
  setStatus(t('statusS3Done')(secs), 'ok');
  log(`S3 flash complete in ${secs}s`);
  await disconnectS3();
}

async function pickRp2350Dir() {
  if (state.busy) return;
  try {
    const dir = await window.showDirectoryPicker({ mode: 'readwrite' });
    let infoText = '';
    try {
      const handle = await dir.getFileHandle('INFO_UF2.TXT');
      infoText = await (await handle.getFile()).text();
    } catch {
      throw new Error('INFO_UF2.TXT not found. Select the RP2350 BOOTSEL USB drive.');
    }
    state.rpDirHandle = dir;
    $('fact-rp-dir').textContent = dir.name;
    $('fact-rp-info').textContent = infoText.split('\n')[0]?.trim() || 'OK';
    setStatus('');
    log(`Selected RP2350 drive: ${dir.name}`);
  } catch (err) {
    if (err.name !== 'AbortError') {
      setStatus(err.message, 'err');
      log(`RP2350 drive selection failed: ${err.message}`);
    }
  }
  renderSummaryAndButtons();
}

async function flashRp2350() {
  if (!state.rpDirHandle) throw new Error('Select the RP2350 drive first');
  const { name, data } = await resolveUf2Payload();
  setProgress(true, 35, t('stageWritingFile')(name));
  const fileHandle = await state.rpDirHandle.getFileHandle(name, { create: true });
  const writable = await fileHandle.createWritable();
  await writable.write(data);
  await writable.close();
  setProgress(true, 100, t('stageUf2Done'));
  setStatus(t('statusRpDone')(name), 'ok');
  log(`UF2 written to ${state.rpDirHandle.name}/${name} (${data.length} B)`);
  state.rpDirHandle = null;
  $('fact-rp-dir').textContent = t('rebooting');
}

async function downloadUf2() {
  if (state.busy) return;
  if (state.source === 'manifest' && !identityConfirmed(state.identity)) {
    openDisclaimerModal(state.identity);
    return;
  }
  try {
    const { name, data } = await resolveUf2Payload();
    const blob = new Blob([data], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setStatus(t('statusRpDownloaded')(name), 'ok');
  } catch (err) {
    setStatus(t('statusDlFail')(err.message), 'err');
  } finally {
    setProgress(false);
  }
}

async function handleLocalFiles(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  if (state.board === 'rp2350-zero') {
    const f = files[0];
    const data = new Uint8Array(await f.arrayBuffer());
    const looksLikeEsp = data.length >= 36 && data[0] === 0xe9;
    state.localUf2 = {
      name: f.name,
      data,
      wrongBoard: looksLikeEsp,
      info: looksLikeEsp ? { ok: false, reason: t('localWrongBoardBin') } : inspectUf2(data, state.flashMiB),
    };
    state.localVerify = null;
  } else {
    state.localFiles = await Promise.all(
      files.map(async f => ({ name: f.name, data: new Uint8Array(await f.arrayBuffer()) })),
    );
    state.localVerify = null;
  }
  $('confirm-check').checked = false;
  renderLocalMeta();
  renderInlineUnsignedNote();
  renderVerifyStatus();
  renderSummaryAndButtons();
  await runLocalVerification();
}

async function startFlash() {
  if (state.busy) return;
  if (state.source === 'manifest' && !identityConfirmed(state.identity)) {
    openDisclaimerModal(state.identity);
    return;
  }
  state.busy = true;
  renderSummaryAndButtons();
  const guard = e => {
    e.preventDefault();
    e.returnValue = '';
  };
  window.addEventListener('beforeunload', guard);
  try {
    if (state.board === 'esp32-s3') await flashS3();
    else await flashRp2350();
  } catch (err) {
    setStatus(t('statusFail')(err.message), 'err');
    log(`Flash error: ${err.message}`);
  } finally {
    window.removeEventListener('beforeunload', guard);
    state.busy = false;
    $('confirm-check').checked = false;
    renderSummaryAndButtons();
  }
}

async function applyBaudPreference(nextPref) {
  state.baudPref = nextPref || 'auto';
  try {
    localStorage.setItem('steadkey.s3Baud', state.baudPref);
  } catch {}
  log(`Preferred baud rate set to ${state.baudPref}`);

  const baudSel = $('s3-baud');
  if (baudSel) baudSel.hidden = true;

  const active = state.s3Session;
  if (!active || active.isNativeUsb) {
    renderSummaryAndButtons();
    return;
  }

  // Re-negotiate baud rate on the already-open ROM serial port without resetting.
  if (state.busy) return;
  state.busy = true;
  setStatus(t('baudSwitching'));
  renderSummaryAndButtons();
  const { port, baseline, trace, detectedFlashMiB, flashProtected } = active;
  try {
    await active.loader.transport.disconnect().catch(() => {});
    const next = await openS3ROM(port, { expected: baseline, trace, preferredBaud: state.baudPref });
    state.s3Session = { ...next, detectedFlashMiB, flashProtected };
    setStatus(t('baudSwitched')(next.baud), 'ok');
  } catch (err) {
    state.s3Session = null;
    setStatus(t('baudSwitchFail')(err.message), 'err');
    log(`Baud switch failed: ${err.message}`);
  } finally {
    state.busy = false;
    refreshAll();
  }
}

function bindEvents() {
  document.querySelectorAll('.lang-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      state.lang = btn.dataset.lang === 'zh' ? 'zh' : 'en';
      try {
        localStorage.setItem('steadkey.lang', state.lang);
      } catch {}
      setStatus('');
      refreshAll();
    });
  });

  document.querySelectorAll('input[name="board"]').forEach(r => {
    r.addEventListener('change', async e => {
      if (!e.target.checked) return;
      if (state.s3Session) await disconnectS3();
      state.board = e.target.value;
      state.localFiles = [];
      state.localUf2 = null;
      state.localVerify = null;
      $('local-file').value = '';
      $('confirm-check').checked = false;
      refreshAll();
    });
  });

  document.querySelectorAll('input[name="signing"]').forEach(r => {
    r.addEventListener('change', e => {
      if (!e.target.checked) return;
      if (e.target.value === 'local') {
        state.source = 'local';
      } else {
        state.source = 'manifest';
        state.signing = e.target.value === 'unsigned' ? 'unsigned' : 'signed';
      }
      $('confirm-check').checked = false;
      refreshAll();
      if (state.source === 'local' && (state.localFiles.length || state.localUf2)) {
        runLocalVerification();
      }
    });
  });

  // Top-right corner info buttons: open modal WITHOUT selecting/toggling the card
  const stopAndOpen = (btnId, kind) => {
    const btn = $(btnId);
    if (!btn) return;
    btn.addEventListener('click', e => {
      e.preventDefault();
      e.stopPropagation();
      openInfoModal(kind);
    });
  };
  stopAndOpen('btn-info-signed', 'signed');
  stopAndOpen('btn-info-unsigned', 'unsigned');
  stopAndOpen('btn-info-mode-full', 'mode-full');
  stopAndOpen('btn-info-mode-app', 'mode-app');

  $('info-modal-close').addEventListener('click', closeInfoModal);
  $('info-modal').addEventListener('click', e => {
    if (e.target === $('info-modal')) closeInfoModal();
  });

  $('disclaimer-agree').addEventListener('change', e => {
    $('disclaimer-confirm').disabled = !e.target.checked;
  });
  $('disclaimer-cancel').addEventListener('click', () => closeDisclaimerModal(false));
  $('disclaimer-confirm').addEventListener('click', () => {
    if ($('disclaimer-agree').checked) closeDisclaimerModal(true);
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      if (!$('info-modal').hidden) closeInfoModal();
      else if (!$('disclaimer-modal').hidden) closeDisclaimerModal(false);
    }
  });

  document.querySelectorAll('input[name="s3-mode"]').forEach(r => {
    r.addEventListener('change', e => {
      if (e.target.checked) {
        state.s3Mode = e.target.value;
        state.localVerify = null;
        $('confirm-check').checked = false;
        renderLocalMeta();
        renderProtectedNote();
        renderVerifyStatus();
        renderSummaryAndButtons();
        if (state.board === 'esp32-s3' && state.source === 'local' && state.localFiles.length) {
          runLocalVerification();
        }
      }
    });
  });

  const editBaudBtn = $('btn-edit-baud');
  const baudSel = $('s3-baud');
  if (editBaudBtn && baudSel) {
    editBaudBtn.addEventListener('click', () => {
      baudSel.hidden = !baudSel.hidden;
      if (!baudSel.hidden) {
        baudSel.value = state.baudPref;
        baudSel.focus();
      }
    });
    baudSel.addEventListener('change', e => {
      applyBaudPreference(e.target.value);
    });
  }

  $('local-file').addEventListener('change', e => handleLocalFiles(e.target.files));
  const dz = $('local-dropzone');
  dz.addEventListener('dragover', e => {
    e.preventDefault();
    dz.classList.add('is-drag');
  });
  dz.addEventListener('dragleave', () => dz.classList.remove('is-drag'));
  dz.addEventListener('drop', e => {
    e.preventDefault();
    dz.classList.remove('is-drag');
    handleLocalFiles(e.dataTransfer?.files);
  });

  $('btn-connect-s3').addEventListener('click', () => connectS3(false));
  $('btn-connect-all').addEventListener('click', () => connectS3(true));
  $('btn-disconnect-s3').addEventListener('click', disconnectS3);
  $('btn-pick-rp2350').addEventListener('click', pickRp2350Dir);
  $('btn-download-uf2').addEventListener('click', downloadUf2);
  $('confirm-check').addEventListener('change', renderSummaryAndButtons);
  $('btn-flash').addEventListener('click', startFlash);
}

bindEvents();
setStatus('');
refreshAll();
loadManifest();
