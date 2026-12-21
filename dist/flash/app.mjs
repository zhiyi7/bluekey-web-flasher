import { ESPLoader, Transport } from './assets/esptool.mjs';
import {
  SUPPORTED_BOARDS,
  classifyLocalS3Files,
  findManifestBuild,
  formatBytes,
  hexAddr,
  inspectUf2,
  isRetryableSerialError,
  normalizeMd5Digest,
  parseFlashSizeString,
  rejectedFlashData,
  s3FlashLayout,
  sha256Hex,
  supportedROM,
  validateManifest,
} from './plan.mjs';

const $ = id => document.getElementById(id);

const S3_FILTERS = [
  { usbVendorId: 0x1a86, usbProductId: 0x7523 },
  { usbVendorId: 0x303a, usbProductId: 0x1001 },
];
const UART_RATES = [2000000, 1500000, 1000000, 921600, 460800, 230400];

const I18N = {
  en: {
    pageTitle: 'BlueKey Web Flasher',
    brandSub: 'Zero-setup browser flasher · ESP32-S3 & RP2350-Zero',
    manageLink: 'Manage Device',
    flasherRepoLink: 'Flasher Repo',
    githubLink: 'BlueKey Source',
    unsignedTitle: 'Unsigned Firmware — Testing Only · No Security Guarantee',
    unsignedDesc:
      'Unsigned builds are provided strictly for testing and evaluation on development boards without hardware protection enabled. Do <strong>not</strong> use unsigned firmware to store real credentials, passkeys, or sensitive data. No security warranty or authenticity guarantee is provided.',
    unsignedSub: 'Read before using an unsigned build',
    unsignedInline:
      'Reminder: Unsigned firmware is for testing only and provides NO security guarantee.',
    signedTitle: 'BlueKey Signed — Security & Key Custody',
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
      'Dedicated community signing keys (separate from personal developer keys) are controlled by the BlueKey maintainer (zhiyi7) and stored exclusively as encrypted GitHub Actions Secrets in zhiyi7/bluekey. Private keys are never committed to either repo or shipped to browsers.',
    signedPubKeyLink: 'View public keys & verification guide →',
    signedDataTitle: 'Can the key holder read your data remotely?',
    signedDataText:
      'No directly. Holding the signing key gives ZERO remote access to your hardware, Vault records, passwords, passkeys, OATH secrets, or PINs — BlueKey has no cloud backend, no telemetry, and no auto-update/backdoor. However, if you voluntarily download and flash a future malicious update signed by that key, that update could read device data once run. Audit the open source or self-sign if you require independent control.',
    heroTitle: 'Flash BlueKey in 3 Steps',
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
    optSignedTitle: 'BlueKey Signed',
    optSignedDesc: 'Community key · verifiable origin & integrity',
    optSignedUnavailableDesc: 'Not available for this variant',
    optUnsignedTitle: 'Unsigned',
    optUnsignedDesc: 'Testing only · no security guarantee',
    btnClose: 'Got it',
    labelVersion: 'Firmware Version',
    s3ModeLabel: 'Flash Mode (ESP32-S3) — Choose Carefully',
    modeFullTitle: 'Full Partition Flash (First Time)',
    modeFullDesc:
      'Creates/overwrites the entire layout: bootloader, partition table, and app. Required for blank or non-BlueKey boards.',
    modeAppTitle: 'App Firmware Only (Update & Keep Data)',
    modeAppDesc:
      'Checks the installed partition table first, then writes ONLY the app partition. Keeps Vault records, settings, and BLE pairings.',
    cmpColItem: 'Difference',
    cmpColFull: 'Full Partition Flash (First Time)',
    cmpColApp: 'App Firmware Only (Update)',
    cmpRowUse: 'When to use',
    cmpFullUse: 'Brand-new boards, migrating from other firmware, or rebuilding a broken/mismatched partition layout.',
    cmpAppUse: 'Boards already running the matching BlueKey layout that just need a firmware update.',
    cmpRowWrite: 'Regions written',
    cmpRowTable: 'Partition table',
    cmpFullTable: 'Newly written / overwritten (establishes the BlueKey layout).',
    cmpAppTable: 'Verified via MD5 only — never modified. Aborts if layout does not match.',
    cmpRowData: 'Vault & BLE pairings',
    cmpFullData: 'Existing data from another layout becomes unusable; if switching layouts, erase/re-init Vault separately.',
    cmpAppData: 'Preserved untouched (NVS and Vault regions are not written).',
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
      'Safety: This tool never burns eFuse / OTP permanent security bits and never forces a USB reset on ESP32-S3. Devices with Secure Boot or Flash Encryption enabled are automatically rejected.',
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
    defaultIdentityLabel: 'BlueKey Open-Source Default',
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
    statusS3Writing: (n, baud) => `Writing ${n} image segment(s) (${baud.toLocaleString()} bps)…`,
    statusS3Done: secs =>
      `Flash complete! Release BOOT and briefly press RESET once to start the board. (${secs}s)`,
    statusRpReady: name =>
      `Detected RP2350 drive "${name}". Review the selection, check the box, and click Flash Now.`,
    statusRpDone: name => `Wrote ${name} to the RP2350 drive. The board is rebooting into BlueKey.`,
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
      `Target: ESP32-S3 ${mib} MiB · Variant: ${variantName} · ${sigTag} · Mode: ${modeText} · ${ready ? 'Device connected' : 'Connect device first'}`,
    modeSummaryFull: addrs => `Full partition flash (${addrs})`,
    modeSummaryApp: addr => `App firmware only (${addr}, keeps NVS & Vault)`,
    summaryRp: (mib, variantName, sigTag, drive) =>
      `Target: RP2350-Zero ${mib} MiB · Variant: ${variantName} · ${sigTag} · Method: UF2 ${drive ? `to "${drive}"` : '(select RP2350 drive or download manually)'}`,
    confirmFullSigned: mib =>
      `I have reviewed the signing details ("?" button), my board is ESP32-S3 ${mib} MiB, and full partition flash writes bootloader and partition table.`,
    confirmAppSigned:
      'I have reviewed the signing details ("?" button), and I confirmed the board, flash size, and mode.',
    confirmFullUnsigned: mib =>
      `I understand this is unsigned firmware for testing only (no security guarantee), my board is ESP32-S3 ${mib} MiB, and full partition flash writes bootloader and partition table.`,
    confirmDefaultUnsigned:
      'I understand this is unsigned firmware for testing only (no security guarantee), and I confirmed the board, flash size, and mode.',
    metaVersion: 'Latest',
    metaSigned: 'Signed (Community Key)',
    metaUnsigned: 'Unsigned (testing only)',
    metaBuilt: 'Built',
    metaCommit: 'Commit',
    metaFiles: 'Files',
    metaReady: 'Ready',
    metaMissing: 'Missing',
    metaBlocks: 'blocks',
    metaSize: 'size',
    stageDownload: n => `Downloading ${n}…`,
    stageVerifyTable: 'Verifying installed partition table digest…',
    stageWriteSeg: (n, addr) => `Writing ${n} @ ${addr}…`,
    stageDone: 'Complete',
    stageWritingFile: n => `Writing ${n}…`,
    stageUf2Done: 'UF2 written',
    modeRom: 'ROM download mode',
    modeSecureDl: 'Secure download mode',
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
    pageTitle: 'BlueKey Web Flasher — 在线刷机工具',
    brandSub: '免编译在线刷机 · 支持 ESP32-S3 与 RP2350-Zero',
    manageLink: '进入管理',
    flasherRepoLink: '刷机工具仓库',
    githubLink: 'BlueKey 源码',
    unsignedTitle: '无签名固件 — 仅供测试使用 · 不提供任何安全保证',
    unsignedDesc:
      '无签名版本仅用于未开启硬件保护开发板的功能体验与测试。切勿使用无签名固件存放真实凭据、通行密钥或敏感数据，本工具不提供任何安全性或来源真实性保证。',
    unsignedSub: '使用无签名版本前请务必了解',
    unsignedInline:
      '提醒：无签名版本仅供测试使用，不提供任何安全保证。',
    signedTitle: 'BlueKey 社区签名版 — 安全边界与私钥归属说明',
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
      '社区签名版使用独立于开发者个人日常设备的专用密钥对，由项目维护者（zhiyi7）掌控，私钥仅以加密 Secret 形式存放在 GitHub 仓库 zhiyi7/bluekey 的 Actions Secrets 中，永不写入仓库或下发至浏览器。',
    signedPubKeyLink: '查看公钥与独立验签方法 →',
    signedDataTitle: '无法物理接触硬件时，掌控私钥的人能否拿到你的数据？',
    signedDataText:
      '不能直接拿到。只持有签名私钥没有任何远程访问你设备的能力：BlueKey 无云端后台、无遥测、无自动升级/后门，所有加密密钥只保存在你的实体硬件上。但需要坦诚说明一个前提：如果你日后主动下载并刷入了该私钥签名的恶意新版本固件，恶意代码在你的设备上运行后才能读取数据。因此源码全程公开、构建透明可查，随时欢迎自行审计或自签。',
    heroTitle: '三步刷入 BlueKey 固件',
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
    optSignedTitle: 'BlueKey 签名版',
    optSignedDesc: '社区公钥签名 · 可验证来源与完整性',
    optSignedUnavailableDesc: '当前变体暂不提供签名版',
    optUnsignedTitle: '无签名版',
    optUnsignedDesc: '仅供测试使用 · 不提供安全保证',
    btnClose: '知道了',
    labelVersion: '固件版本',
    s3ModeLabel: '刷写模式（ESP32-S3）— 请务必看清区别',
    modeFullTitle: '首次全分区刷写（新建/重建分区）',
    modeFullDesc:
      '一次写入引导程序、分区表和应用固件，建立完整 BlueKey 分区布局。适合全新开发板或之前刷过其他固件的板子。',
    modeAppTitle: '仅刷应用固件（升级并保留数据）',
    modeAppDesc:
      '先校验板上分区表摘要，只覆盖应用分区，不动引导程序、分区表、NVS 蓝牙配对和 Vault 数据。',
    cmpColItem: '对比项',
    cmpColFull: '首次全分区刷写',
    cmpColApp: '仅刷应用固件',
    cmpRowUse: '适用场景',
    cmpFullUse: '全新开发板、首次刷入 BlueKey、从其他固件迁移，或分区布局不匹配/损坏时。',
    cmpAppUse: '板子已经是对应容量的 BlueKey 分区布局，只想升级或切换固件版本时。',
    cmpRowWrite: '写入区域',
    cmpRowTable: '分区表',
    cmpFullTable: '新建 / 覆盖写入（重新建立 BlueKey 分区布局）。',
    cmpAppTable: '仅做 MD5 校验，绝不改写；若不匹配会直接中止并提示改选全分区刷写。',
    cmpRowData: 'Vault 与配对数据',
    cmpFullData: '若原布局不同，旧数据无法沿用（需单独清空/重建 Vault）；同布局重刷时 NVS/Vault 地址不变。',
    cmpAppData: '完全保留（不写入 NVS 系统配对区和 Vault 数据区）。',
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
      '安全说明：本工具不会烧写任何 eFuse / OTP 永久安全位，也不会通过 USB 强行重启 ESP32-S3。已启用 Secure Boot 或 Flash Encryption 的设备会被自动拒绝写入。',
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
    defaultIdentityLabel: 'BlueKey 开源默认身份',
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
    statusS3Writing: (n, baud) => `正在写入 ${n} 段镜像（${baud.toLocaleString()} bps）…`,
    statusS3Done: secs =>
      `写入完成！请松开 BOOT 键，只短按一次 RESET 键重启开发板。（总耗时 ${secs} 秒）`,
    statusRpReady: name => `已识别 RP2350 盘符「${name}」，勾选确认后即可直接写入。`,
    statusRpDone: name => `已将 ${name} 写入 RP2350 盘符，开发板会自动重启并运行 BlueKey。`,
    statusRpDownloaded: name =>
      `已开始下载 ${name}。按住 BOOTSEL 插入 USB 后，将该文件拖进 RP2350 盘符即可。`,
    statusFail: msg => `刷写未完成：${msg}`,
    statusDlFail: msg => `下载失败：${msg}`,
    statusManifestErr: msg => `无法读取在线清单（${msg}），你可以直接使用「本地导入」模式。`,
    summaryNeedFw: '请先选择可用的在线版本或导入本地固件。',
    summaryMismatch: (det, sel) =>
      `警告：检测到物理 Flash 为 ${det} MiB，但当前选择的是 ${sel} MiB，请先调整容量后再刷写。`,
    summaryS3: (mib, modeText, variantName, sigTag, ready) =>
      `目标：ESP32-S3 ${mib} MiB · 身份：${variantName} · ${sigTag} · 模式：${modeText} · ${ready ? '设备已就绪' : '请先连接设备'}`,
    modeSummaryFull: addrs => `首次全分区刷写（${addrs}）`,
    modeSummaryApp: addr => `仅刷应用固件（只写 ${addr}，保留 NVS 与 Vault）`,
    summaryRp: (mib, variantName, sigTag, drive) =>
      `目标：RP2350-Zero ${mib} MiB · 身份：${variantName} · ${sigTag} · 方式：UF2 ${drive ? `至「${drive}」` : '（请选择 RP2350 盘符，或下载后手动拖入）'}`,
    confirmFullSigned: mib =>
      `我已查看签名说明（“?” 按钮），确认设备为 ESP32-S3 ${mib} MiB，且首次全分区刷写会新建/覆盖引导程序和分区表。`,
    confirmAppSigned:
      '我已查看签名说明（“?” 按钮），并已确认开发板、Flash 容量和刷写模式。',
    confirmFullUnsigned: mib =>
      `我已知晓无签名固件仅供测试且不提供任何安全保证，设备为 ESP32-S3 ${mib} MiB，且首次全分区刷写会新建/覆盖引导程序和分区表。`,
    confirmDefaultUnsigned:
      '我已知晓无签名固件仅供测试且不提供任何安全保证，并已确认开发板、Flash 容量和刷写模式。',
    metaVersion: '最新版本',
    metaSigned: '社区签名版',
    metaUnsigned: '未签名（仅供测试）',
    metaBuilt: '构建时间',
    metaCommit: '提交',
    metaFiles: '文件数',
    metaReady: '就绪',
    metaMissing: '缺少',
    metaBlocks: '块',
    metaSize: '大小',
    stageDownload: n => `正在下载 ${n}…`,
    stageVerifyTable: '正在校验板上分区表摘要…',
    stageWriteSeg: (n, addr) => `正在写入 ${n} @ ${addr}…`,
    stageDone: '写入完成',
    stageWritingFile: n => `正在写入 ${n}…`,
    stageUf2Done: 'UF2 已写入',
    modeRom: 'ROM 下载模式',
    modeSecureDl: '安全下载模式',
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
    const saved = localStorage.getItem('bluekey.lang') || localStorage.getItem('bluekey-flasher-lang');
    if (saved === 'zh' || saved === 'en') return saved;
  } catch {}
  const prefs =
    Array.isArray(navigator.languages) && navigator.languages.length
      ? navigator.languages
      : [navigator.language || 'en'];
  return String(prefs[0] || 'en').toLowerCase().startsWith('zh') ? 'zh' : 'en';
})();

const state = {
  lang: savedLang,
  source: 'manifest',
  board: 'esp32-s3',
  flashMiB: 4,
  identity: 'bluekey',
  lastSafeIdentity: 'bluekey',
  signing: 'signed',
  version: '',
  s3Mode: 'full',
  manifest: { valid: false, identities: [], releases: [], note: '', rawNote: null },
  confirmedDisclaimers: new Set(),
  pendingDisclaimerIdentity: null,
  localFiles: [],
  localUf2: null,
  localS3Plan: null,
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
    return Boolean(state.localS3Plan?.appInspect?.details.hasSignatureSector);
  }
  return state.signing === 'signed';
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

  if (kind === 'unsigned') {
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
    a.href = 'https://github.com/zhiyi7/bluekey-web-flasher/tree/main/keys';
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
  const showUnsigned =
    state.source === 'local' ||
    state.signing === 'unsigned' ||
    !hasBuildsFor(state.board, state.flashMiB, state.identity, true);
  $('unsigned-inline-note').hidden = !showUnsigned;
}

function renderModeComparison() {
  const body = $('mode-compare-body');
  if (!body) return;
  const layout = s3FlashLayout(state.board === 'esp32-s3' ? state.flashMiB : 4);
  const fullParts = [
    `bootloader ${hexAddr(layout.bootloader)}`,
    `partition-table ${hexAddr(layout.table)}`,
    `app ${hexAddr(layout.app)}`,
  ].join(', ');
  const appParts = `app ${hexAddr(layout.app)}`;
  const rows = [
    [t('cmpRowUse'), t('cmpFullUse'), t('cmpAppUse')],
    [t('cmpRowWrite'), fullParts, appParts],
    [t('cmpRowTable'), t('cmpFullTable'), t('cmpAppTable')],
    [t('cmpRowData'), t('cmpFullData'), t('cmpAppData')],
  ];
  body.innerHTML = '';
  for (const [label, fullText, appText] of rows) {
    const tr = document.createElement('tr');
    for (const cellText of [label, fullText, appText]) {
      const td = document.createElement('td');
      td.textContent = cellText;
      tr.appendChild(td);
    }
    body.appendChild(tr);
  }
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
  box.textContent = text;
  box.className = 'status-box' + (tone ? ` is-${tone}` : '');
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
      if (state.localUf2) state.localUf2.info = inspectUf2(state.localUf2.data, mib);
      $('confirm-check').checked = false;
      refreshAll();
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
    : [{ id: 'bluekey', label: t('defaultIdentityLabel'), requires_disclaimer: false }];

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

  if (state.signing === 'signed' && !signedAvailable && unsignedAvailable) state.signing = 'unsigned';
  else if (state.signing === 'unsigned' && !unsignedAvailable && signedAvailable) state.signing = 'signed';

  const cardSigned = $('card-signed');
  const cardUnsigned = $('card-unsigned');
  const radioSigned = cardSigned.querySelector('input[value="signed"]');
  const radioUnsigned = cardUnsigned.querySelector('input[value="unsigned"]');

  const signedDisabled = hasAnyRelease && !signedAvailable;
  const unsignedDisabled = hasAnyRelease && !unsignedAvailable;

  radioSigned.disabled = signedDisabled;
  radioUnsigned.disabled = unsignedDisabled;
  cardSigned.classList.toggle('is-disabled', signedDisabled);
  cardUnsigned.classList.toggle('is-disabled', unsignedDisabled);

  radioSigned.checked = state.signing === 'signed';
  radioUnsigned.checked = state.signing === 'unsigned';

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

function renderLocalMeta() {
  const meta = $('local-meta');
  if (state.board === 'rp2350-zero') {
    if (!state.localUf2) {
      meta.hidden = true;
      $('local-file-title').textContent = t('localTitleRp');
      return;
    }
    $('local-file-title').textContent = state.localUf2.name;
    meta.hidden = false;
    if (state.localUf2.info.ok) {
      meta.className = 'firmware-meta';
      meta.textContent = `UF2 OK · ${state.localUf2.info.blocks} ${t('metaBlocks')} · ${t('metaSize')} ${formatBytes(state.localUf2.data.length)}`;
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

  const issues = [...plan.missing.map(m => `${t('metaMissing')}: ${m}`)];
  if (plan.appInspect && !plan.appInspect.ok) issues.push(...plan.appInspect.reasons);
  if (
    plan.appInspect?.details.isBlueKeyApp &&
    plan.appInspect.details.minFlashMiB &&
    plan.appInspect.details.minFlashMiB !== state.flashMiB
  ) {
    issues.push(
      `Image requires ${plan.appInspect.details.minFlashMiB} MiB flash, selected ${state.flashMiB} MiB.`,
    );
  }

  if (issues.length) {
    meta.className = 'firmware-meta is-error';
    meta.textContent = issues.join('; ');
  } else {
    meta.className = 'firmware-meta';
    const d = plan.appInspect?.details;
    const sigText = d?.hasSignatureSector ? t('metaSigned') : t('metaUnsigned');
    const segText = plan.segments.map(s => `${s.name} @ ${hexAddr(s.address)}`).join(', ');
    meta.textContent = `${t('metaReady')} (${sigText}${d?.version ? ` · ${d.version}` : ''}): ${segText}`;
  }
}

function activeFirmwareReady() {
  if (state.source === 'manifest') {
    if (!identityConfirmed(state.identity)) return false;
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
  if (state.board === 'rp2350-zero') return Boolean(state.localUf2?.info.ok);
  const plan = state.localS3Plan;
  if (!plan || plan.missing.length) return false;
  if (plan.appInspect && !plan.appInspect.ok) return false;
  if (
    plan.appInspect?.details.isBlueKeyApp &&
    plan.appInspect.details.minFlashMiB &&
    plan.appInspect.details.minFlashMiB !== state.flashMiB
  ) {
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
  const sigTag = isSigned ? t('metaSigned') : t('metaUnsigned');

  $('s3-mode-group').hidden = !isS3;
  $('connect-s3').hidden = !isS3;
  $('connect-rp2350').hidden = isS3;
  $('local-file-hint').innerHTML = isS3 ? t('localHintS3') : t('localHintRp');
  $('local-file').accept = isS3 ? '.bin' : '.uf2';
  $('local-file').multiple = isS3;

  $('source-manifest').hidden = state.source !== 'manifest';
  $('source-local').hidden = state.source !== 'local';
  document.querySelectorAll('.seg-btn').forEach(btn => {
    const active = btn.dataset.source === state.source;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', String(active));
  });

  if (!state.s3Session) $('fact-status').textContent = t('notConnected');
  else $('fact-status').textContent = state.s3Session.info.flags === 4 ? t('modeSecureDl') : t('modeRom');
  if (!state.rpDirHandle && $('fact-rp-dir').textContent !== t('rebooting')) {
    $('fact-rp-dir').textContent = t('notSelected');
  }

  $('btn-disconnect-s3').hidden = !state.s3Session;
  $('btn-connect-s3').disabled = state.busy || !navigator.serial;
  $('btn-connect-all').disabled = state.busy || !navigator.serial;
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
    const layout = s3FlashLayout(state.flashMiB);
    const fullAddrs = [
      hexAddr(layout.bootloader),
      hexAddr(layout.table),
      hexAddr(layout.app),
    ].join(' / ');
    const modeLabel =
      state.s3Mode === 'full' ? t('modeSummaryFull')(fullAddrs) : t('modeSummaryApp')(hexAddr(layout.app));
    $('flash-summary').textContent = t('summaryS3')(state.flashMiB, modeLabel, variantName, sigTag, Boolean(state.s3Session));
  } else {
    $('flash-summary').textContent = t('summaryRp')(state.flashMiB, variantName, sigTag, state.rpDirHandle?.name || '');
  }

  if (isSigned && state.source === 'manifest') {
    $('confirm-text').textContent =
      isS3 && state.s3Mode === 'full' ? t('confirmFullSigned')(state.flashMiB) : t('confirmAppSigned');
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
  renderModeComparison();
  renderManifestNotice();
  renderManifestMeta();
  renderLocalMeta();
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
  $('fact-chip').textContent = '—';
  $('fact-flash').textContent = '—';
  $('fact-baud').textContent = '—';
  renderSummaryAndButtons();
}

async function openS3ROM(port, { below = Infinity, expected = null, trace = [] } = {}) {
  const { usbVendorId, usbProductId } = port.getInfo();
  const allowFast = usbVendorId === 0x1a86 && usbProductId === 0x7523;
  const terminal = { clean() {}, writeLine() {}, write() {} };

  async function tryOpen(baud, reconnect = false) {
    const transport = new Transport(port);
    const loader = new RomLoader({ transport, baudrate: baud, romBaudrate: baud, terminal });
    try {
      await loader.detectChip('no_reset', baud === 115200 ? 4 : 1);
      const info = await loader.getSecurityInfo(false);
      const baseline = fingerprint(info);
      if (!supportedROM(info, loader.secureDownloadMode, loader.IS_STUB) || (expected && baseline !== expected)) {
        const err = new Error(`Unsupported ROM security state (chip ${info.chipId}, flags ${info.flags})`);
        if (baud === 115200) err.targetMismatch = true;
        throw err;
      }
      if (reconnect && expected !== baseline) throw new Error('ROM state changed on reconnect');
      let detectedFlashMiB = null;
      if (baud === 115200 && !reconnect) {
        try {
          await loader.flashSpiAttach(0);
          const sizeStr = await loader.detectFlashSize();
          detectedFlashMiB = parseFlashSizeString(sizeStr);
        } catch (err) {
          log(`Flash size auto-detect skipped: ${err.message}`);
        }
      }
      return { loader, port, baseline, baud, info, detectedFlashMiB, trace };
    } catch (error) {
      if (port.readable || port.writable) await transport.disconnect().catch(() => {});
      throw error;
    }
  }

  let slow = await tryOpen(115200, expected !== null);
  const detectedFlashMiB = slow.detectedFlashMiB;
  if (!allowFast || below <= 230400) return slow;

  const baseline = (expected = slow.baseline);
  await slow.loader.transport.disconnect();

  for (const baud of UART_RATES.filter(r => r < below)) {
    try {
      const fast = await tryOpen(baud, true);
      trace.push(`${baud} bps OK`);
      return { ...fast, detectedFlashMiB };
    } catch (err) {
      trace.push(`${baud} bps failed: ${err.message}`);
    }
  }
  const fallback = await tryOpen(115200, true);
  return { ...fallback, detectedFlashMiB };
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
    const session = await openS3ROM(port);
    state.s3Session = session;
    const chipName = session.loader.chip?.CHIP_NAME ?? `Chip ID ${session.info.chipId}`;
    $('fact-status').textContent = session.info.flags === 4 ? t('modeSecureDl') : t('modeRom');
    $('fact-chip').textContent = chipName;
    $('fact-flash').textContent = session.detectedFlashMiB ? `${session.detectedFlashMiB} MiB` : t('unread');
    $('fact-baud').textContent = `${session.baud.toLocaleString()} bps`;
    log(`Connected ${chipName} (${session.baud} bps), detected flash: ${session.detectedFlashMiB ?? 'unknown'} MiB`);

    if (
      session.detectedFlashMiB &&
      [4, 8].includes(session.detectedFlashMiB) &&
      session.detectedFlashMiB !== state.flashMiB
    ) {
      setStatus(t('statusS3Mismatch')(session.detectedFlashMiB, state.flashMiB), 'warn');
    } else {
      setStatus(t('statusS3Connected')(chipName), 'ok');
    }
  } catch (err) {
    if (err.name === 'NotFoundError') setStatus(t('statusS3NoPort'));
    else {
      setStatus(t('statusS3ConnFail')(err.message), 'err');
      log(`S3 connect failed: ${err.message}`);
    }
  } finally {
    state.busy = false;
    renderSummaryAndButtons();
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
  return { name: uf2Meta.name ?? `bluekey-rp2350-${found.release.version}.uf2`, data };
}

async function flashS3() {
  const layout = s3FlashLayout(state.flashMiB);
  const segments = await resolveS3Segments();
  const addresses = state.s3Mode === 'full' ? [layout.bootloader, layout.table, layout.app] : [layout.app];
  if (segments.length !== addresses.length || segments.some((s, i) => s.address !== addresses[i])) {
    throw new Error('Firmware addresses do not match selected layout');
  }
  if (state.s3Mode === 'full' && (segments[0].data.length > layout.table ||
      await sha256Hex(segments[1].data) !== layout.tableSha256)) {
    throw new Error('Bootloader size or partition table does not match selected layout');
  }
  const totalBytes = segments.reduce((sum, s) => sum + s.data.length, 0);
  const { port, baseline, trace } = state.s3Session;

  const start = performance.now();
  for (;;) {
    const { loader, baud } = state.s3Session;
    try {
      if (fingerprint(await loader.getSecurityInfo(false)) !== baseline) {
        throw new Error('ROM security state changed; aborting');
      }
      await loader.flashSpiAttach(0);
      await loader.checkCommand('set ROM SPI parameters', 0x0b, words(0, layout.flashBytes, 65536, 4096, 256, 0xffff));

      if (state.s3Mode === 'app_only') {
        setProgress(true, 0, t('stageVerifyTable'));
        const digest = normalizeMd5Digest(await loader.flashMd5sum(layout.table, 3072));
        if (digest !== layout.tableDigest) {
          throw new Error('Partition table mismatch. For blank boards, switch to Full Partition Flash.');
        }
      }

      loader.FLASH_WRITE_SIZE = baud > 921600 ? 0x200 : 0x400;
      const doneOffsets = new Array(segments.length).fill(0);
      setStatus(t('statusS3Writing')(segments.length, baud));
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
            t('stageWriteSeg')(segments[idx].name, hexAddr(segments[idx].address)),
          );
        },
      });
      break;
    } catch (err) {
      if (baud <= 115200 || !isRetryableSerialError(err)) throw err;
      log(`${baud} bps unstable, lowering baud: ${err.message}`);
      await loader.transport.disconnect().catch(() => {});
      state.s3Session = await openS3ROM(port, { below: baud, expected: baseline, trace });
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
    setStatus(t('statusRpReady')(dir.name), 'ok');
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
    state.localUf2 = { name: f.name, data, info: inspectUf2(data, state.flashMiB) };
  } else {
    state.localFiles = await Promise.all(
      files.map(async f => ({ name: f.name, data: new Uint8Array(await f.arrayBuffer()) })),
    );
  }
  $('confirm-check').checked = false;
  renderLocalMeta();
  renderSummaryAndButtons();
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

function bindEvents() {
  document.querySelectorAll('.lang-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      state.lang = btn.dataset.lang === 'zh' ? 'zh' : 'en';
      try {
        localStorage.setItem('bluekey.lang', state.lang);
      } catch {}
      setStatus(t('waitingStatus'));
      refreshAll();
    });
  });

  document.querySelectorAll('.seg-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      state.source = btn.dataset.source;
      $('confirm-check').checked = false;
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
      $('local-file').value = '';
      $('confirm-check').checked = false;
      refreshAll();
    });
  });

  document.querySelectorAll('input[name="signing"]').forEach(r => {
    r.addEventListener('change', e => {
      if (!e.target.checked) return;
      state.signing = e.target.value === 'unsigned' ? 'unsigned' : 'signed';
      $('confirm-check').checked = false;
      refreshAll();
    });
  });

  // Top-right corner info buttons: open modal WITHOUT selecting/toggling the card
  const stopAndOpen = (btnId, kind) => {
    const btn = $(btnId);
    btn.addEventListener('click', e => {
      e.preventDefault();
      e.stopPropagation();
      openInfoModal(kind);
    });
  };
  stopAndOpen('btn-info-signed', 'signed');
  stopAndOpen('btn-info-unsigned', 'unsigned');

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
        $('confirm-check').checked = false;
        renderLocalMeta();
        renderSummaryAndButtons();
      }
    });
  });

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
setStatus(t('waitingStatus'));
refreshAll();
loadManifest();
