# Community Signing Public Keys

These **public** keys are used solely for automated community-signed release builds produced by GitHub Actions in [`zhiyi7/steadkey`](https://github.com/zhiyi7/steadkey) and published to its Releases page. They are completely separate from any maintainer personal device keys.

| File | Target | Algorithm | SHA-256 of PEM |
| --- | --- | --- | --- |
| `community-s3.pub.pem` | ESP32-S3 (4 MiB / 8 MiB) | RSA-3072 (Secure Boot V2) | `582ecd48a5eb4c55d84f0eda0da41fa55e59d8ec892bd9b3de4ab37338129a57` |
| `community-rp2350.pub.pem` | RP2350-Zero (4 MiB) | secp256k1 | `5431dfdc8d914f9dcf5832602c1b0831e6fd641b906f2ede851ab54ba384b5da` |

ESP32-S3 Secure Boot V2 public key digest (`espsecure digest-sbv2-public-key`):

```text
28be0b3a7e764f81b7272e2030777cdc6009ad3f434d3a63ee21e45d4d9578ca
```

## Verify Downloads Independently

### ESP32-S3

```sh
uv tool run --from 'esptool==5.7.0' espsecure verify-signature \
  --version 2 --keyfile keys/community-s3.pub.pem steadkey.signed.bin
uv tool run --from 'esptool==5.7.0' espsecure verify-signature \
  --version 2 --keyfile keys/community-s3.pub.pem bootloader.signed.bin
```

### RP2350-Zero

```sh
picotool verify steadkey_rp2350_zero.signed.uf2
picotool info -a steadkey_rp2350_zero.signed.uf2
```

(Verify the reported `BOOTKEY0` / key digest matches `community-rp2350.pub.pem`.)
