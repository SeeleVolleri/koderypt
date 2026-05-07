---
name: kobackup-decrypt
description: Decrypt Huawei/Honor KoBackup v10 encrypted backups and extract WiFi passwords. Use when the user has an encrypted backup from a Huawei or Honor device and needs to decrypt it or extract WiFi credentials.
version: 1.0.0
author: reverse-engineered from com.hihonor.koBackup
---

# KoBackup v10 Backup Decryptor

Decrypts Huawei/Honor KoBackup encrypted backups (.db files) and extracts WiFi passwords from WifiConfigStore.xml embedded in setting.db.

## When to use

- User has an encrypted Huawei/Honor backup and needs to decrypt it
- User needs WiFi passwords from an Honor/Huawei device backup
- User has an `.ab` or KoBackup backup folder with `info.xml`
- kobackupdec fails with "Empty CheckMsg" or produces garbage output

## Supported targets

| Component | Version |
|-----------|---------|
| KoBackup  | v10 (2020+) — `type_attch=3`, `checkMsg=null` |
| Android   | 12, 13, 14 |
| Device    | Huawei P30/P40/P50, Honor 70/80/90/X, MagicOS 8.0 |
| Backup type | Encrypted backups with password (`e_perbackupkey` + `pwkey_salt`) |

## How it works

### Encryption scheme (reverse-engineered)

```
Password ──PBKDF2(10000 iter)──▶ strE (32 bytes)
                                       │
                    AES-256-GCM decrypt │ key=strE
                                       ▼
e_perbackupkey ──────────────────▶ k (32-char hex string)
                                       │
                    BKEY = k.encode('utf-8')  (32 bytes)
                                       │
                    PBKDF2(5000 iter) + encMsgV3[:32]
                                       ▼
                              per-file CTR key ──▶ decrypt .db files
```

### Key difference from kobackupdec (20200705)

| Parameter | kobackupdec | Correct (v10) |
|-----------|-------------|---------------|
| PBKDF2 iter (BKEY) | 5000 | **10000** |
| BKEY source | PBKDF2 output (32 raw bytes) | Decrypted k (32 hex chars → 32 UTF-8 bytes) |
| GCM plaintext | 64+ bytes (PBKDF2 hex output) | 32 bytes (random hex key k) |

### WiFi data location

WiFi configuration is stored inside `setting.db` (not a separate `wifiConfig.db`). The database contains `WifiConfigStore.xml` data with `PreSharedKey` fields.

## Usage

```bash
# Install dependencies
pip install pycryptodome

# Decrypt backup and extract WiFi passwords
python3 kobackup_decrypt.py <password> <backup_path> -o <output_dir>

# Extract WiFi only (skip saving .db files)
python3 kobackup_decrypt.py --wifi-only <password> <backup_path>
```

### Finding the backup

The backup is typically located at:
```
/sdcard/Honor/Backup/<DeviceName>__<snHash>__<salt>/backupFiles1/<timestamp>/
```

Or mounted via MTP at `/tmp/FC1A-XXXX/Honor/Backup/...`

## Implementation notes

1. Password verification is not possible (`checkMsg` is null in v10 backups)
2. WiFi backup option may be hidden if PMS session can't read `/data/misc/wifi/WifiConfigStore.xml`
3. Backup must include "setting" module (always included by default)
4. Some networks may have corrupted password entries if the device marked them as wrong password
