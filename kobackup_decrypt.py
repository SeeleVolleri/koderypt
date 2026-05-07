#!/usr/bin/env python3
"""
KoBackup v10 Backup Decryptor
==============================
Decrypts Huawei/Honor KoBackup (HiSuite/Backup app) encrypted backups.
Extracts WiFi passwords from WifiConfigStore.xml data stored in setting.db.

Applies to:
  - KoBackup v10 (backup format version 2020+)
  - Android 12-14 with MagicOS / EMUI
  - Encrypted backups (type_attch=3, checkMsg=null)
  - Huawei P30/P40/P50, Honor 70/80/90/X series

Key difference from kobackupdec (v20200705):
  - Uses 10000 PBKDF2 iterations (not 5000) for BKEY derivation
  - BKEY = decrypted random key k (32-char hex string, not raw PBKDF2 output)
  - Per-file keys still use 5000 iterations

Author: Reverse-engineered from KoBackup APK (com.hihonor.koBackup)
License: MIT
"""

import argparse
import binascii
import os
import re
import sys
import xml.dom.minidom
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Hash import SHA256, HMAC
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util import Counter


def prf(p: bytes, s: bytes) -> bytes:
    return HMAC.new(p, s, SHA256).digest()


def derive_bkey(e_perbackupkey_hex: str, pwkey_salt_hex: str, password: str) -> bytes:
    """
    Derive the backup encryption key (BKEY) from backup metadata.

    KoBackup v10 scheme:
      1. strE = PBKDF2(password, encrypt_salt, 10000, 32)  -> 64 hex chars (32 raw bytes)
      2. key = strE (32 raw bytes)
      3. k = AES-256-GCM-Decrypt(e_perbackupkey, key, nonce)  -> first 32 bytes = k_hex
      4. BKEY = k_hex as UTF-8 bytes (32-character hex string)

    This differs from older kobackupdec which used:
      - 5000 iterations (not 10000)
      - PBKDF2 output directly as BKEY (not the encrypted random k)
    """
    e_perbackupkey = binascii.unhexlify(e_perbackupkey_hex)
    pwkey_salt = binascii.unhexlify(pwkey_salt_hex)

    encrypt_salt = pwkey_salt[:16]   # First 16 bytes = PBKDF2 salt
    gcm_nonce = pwkey_salt[16:]      # Last 16 bytes = AES-GCM nonce

    # Step 1: PBKDF2 with 10000 iterations (not 5000!)
    strE = PBKDF2(password.encode("utf-8"), encrypt_salt, 32, 10000, prf)

    # Step 2: Decrypt e_perbackupkey with strE as AES-256-GCM key
    cipher = AES.new(strE, mode=AES.MODE_GCM, nonce=gcm_nonce)
    full = cipher.decrypt(e_perbackupkey)

    # Step 3: Extract k_hex (first 32 bytes of plaintext)
    k_hex = full[:32].decode("ascii")

    # Step 4: BKEY = k_hex as UTF-8 (32 bytes)
    return k_hex.encode("ascii")


def decrypt_file(encrypted_path: str, bkey_str: bytes, enc_msg_v3_hex: str) -> bytes:
    """
    Decrypt a single backup database file.

    Per-file scheme:
      file_key = PBKDF2(BKEY, encMsgV3[:32], 32, 5000)
      plaintext = AES-256-CTR(encrypted_data, file_key, counter_iv=encMsgV3[32:])
    """
    enc_msg = binascii.unhexlify(enc_msg_v3_hex)
    file_salt = enc_msg[:32]
    counter_iv = enc_msg[32:]

    file_key = PBKDF2(bkey_str, file_salt, 32, 5000, prf)

    with open(encrypted_path, "rb") as f:
        encrypted_data = f.read()

    ctr = Counter.new(
        128,
        initial_value=int.from_bytes(counter_iv, byteorder="big"),
        little_endian=False,
    )
    decryptor = AES.new(file_key, mode=AES.MODE_CTR, counter=ctr)
    return decryptor.decrypt(encrypted_data)


def extract_wifi_passwords(setting_db_path: str) -> list[dict]:
    """Extract WiFi networks and passwords from decrypted setting.db."""
    with open(setting_db_path, "rb") as f:
        data = f.read()

    text = data.decode("utf-8", errors="replace")

    # The setting.db contains WifiConfigStore.xml data as WifiConfiguration blocks
    blocks = re.findall(
        r"<WifiConfiguration>(.*?)</WifiConfiguration>", text, re.DOTALL
    )

    networks = []
    for block in blocks:
        ssid_m = re.search(
            r'<string name="SSID">&quot;(.*?)&quot;</string>', block
        )
        psk_m = re.search(
            r'<string name="PreSharedKey">&quot;(.*?)&quot;</string>', block
        )
        keymgmt_m = re.search(
            r'<string name="ConfigKey">&quot;.*?&quot;(.*?)</string>', block
        )

        if not ssid_m:
            continue
        ssid = ssid_m.group(1).strip()
        if not ssid or "%" in ssid:  # Skip CloudClone/HwBackup placeholders
            continue

        networks.append(
            {
                "ssid": ssid,
                "password": psk_m.group(1).strip() if psk_m else None,
                "security": keymgmt_m.group(1).strip() if keymgmt_m else "unknown",
            }
        )

    return networks


def parse_info_xml(info_xml_path: str) -> tuple[str, str, dict]:
    """Parse info.xml to extract encryption params and module list."""
    dom = xml.dom.minidom.parse(info_xml_path)

    e_perbackupkey = pwkey_salt = None
    modules = {}

    for row in dom.getElementsByTagName("row"):
        table = row.getAttribute("table")

        if table == "BackupFilesTypeInfo":
            for col in row.getElementsByTagName("column"):
                name = col.getAttribute("name")
                val = _get_column_value(col)
                if name == "e_perbackupkey":
                    e_perbackupkey = val
                elif name == "pwkey_salt":
                    pwkey_salt = val

        elif table in ("BackupFileModuleInfo", "BackupFileModuleInfo_SystemData"):
            mod_name = enc_msg = None
            for col in row.getElementsByTagName("column"):
                cname = col.getAttribute("name")
                val = _get_column_value(col)
                if cname == "name":
                    mod_name = val
                elif cname == "encMsgV3":
                    enc_msg = val
            if mod_name and enc_msg:
                modules[mod_name] = enc_msg

    return e_perbackupkey, pwkey_salt, modules


def _get_column_value(col) -> str | int | None:
    """Extract value from an info.xml <column> element."""
    for child in col.childNodes:
        if hasattr(child, "getAttribute"):
            for attr in ("String", "Integer", "Long", "Boolean"):
                val = child.getAttribute(attr)
                if val:
                    return val
            if child.getAttribute("Null") is not None:
                return None
    return None


def find_backup_dir(backup_path: Path) -> Path:
    """Find the actual backup files directory (handles nested structures)."""
    # Direct: backup_path/info.xml
    if (backup_path / "info.xml").exists():
        return backup_path

    # Nested: backup_path/backupFiles1/<timestamp>/info.xml
    for pattern in ["backupFiles1", "backupFiles"]:
        bf = backup_path / pattern
        if bf.is_dir():
            for sub in sorted(bf.iterdir(), reverse=True):
                if (sub / "info.xml").exists():
                    return sub

    raise FileNotFoundError(f"No info.xml found in {backup_path}")


def main():
    parser = argparse.ArgumentParser(
        description="KoBackup v10 backup decryptor - extracts WiFi passwords"
    )
    parser.add_argument("password", help="Backup password")
    parser.add_argument("backup_path", help="Path to backup directory")
    parser.add_argument(
        "-o", "--output", default="/tmp/decrypted", help="Output directory"
    )
    parser.add_argument(
        "--wifi-only", action="store_true", help="Only extract WiFi passwords"
    )
    args = parser.parse_args()

    backup_path = Path(args.backup_path)
    if not backup_path.is_dir():
        sys.exit(f"Backup path not found: {backup_path}")

    # Find the actual backup data directory
    data_dir = find_backup_dir(backup_path)
    info_xml = data_dir / "info.xml"
    print(f"[*] Using backup data: {data_dir}")

    # Parse info.xml
    e_perbackupkey, pwkey_salt, modules = parse_info_xml(str(info_xml))
    if not e_perbackupkey or not pwkey_salt:
        sys.exit("[-] Failed to extract encryption params from info.xml")

    print(f"[*] Modules found: {len(modules)}")

    # Derive BKEY
    print(f"[*] Deriving BKEY with PBKDF2(10000 iter)...")
    bkey_str = derive_bkey(e_perbackupkey, pwkey_salt, args.password)
    print(f"[+] BKEY: {bkey_str.decode()}")

    # Decrypt files
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    for name, enc_msg in modules.items():
        db_path = data_dir / f"{name}.db"
        if not db_path.exists():
            print(f"[-] {name}.db: not found")
            continue

        decrypted = decrypt_file(str(db_path), bkey_str, enc_msg)

        if decrypted[:6] == b"SQLite":
            print(f"[+] {name}.db: decrypted ({len(decrypted)} bytes)")

            out_path = output_dir / f"{name}.db"
            if not args.wifi_only:
                out_path.write_bytes(decrypted)
            elif name == "setting":
                out_path.write_bytes(decrypted)  # Always save setting.db for WiFi extraction
        else:
            print(f"[!] {name}.db: decryption may have failed (no SQLite header)")

    # Extract WiFi passwords
    setting_db = output_dir / "setting.db"
    if setting_db.exists():
        networks = extract_wifi_passwords(str(setting_db))
        if networks:
            print(f"\n{'='*60}")
            print(f"  WiFi Networks & Passwords ({len(networks)} found)")
            print(f"{'='*60}")
            for net in networks:
                pwd = net["password"] or "(open network)"
                print(f"  {net['ssid']:25s} | {pwd:25s} | {net['security']}")

            # Save to file
            wifi_file = output_dir / "wifi_passwords.txt"
            with open(wifi_file, "w") as f:
                for net in networks:
                    f.write(f"{net['ssid']}\t{net['password'] or '(open)'}\t{net['security']}\n")
            print(f"\n[*] Saved to {wifi_file}")


if __name__ == "__main__":
    main()
