## Usage

```bash
# Install dependencies
pip install pycryptodome

# Decrypt backup and extract WiFi passwords
python3 kobackup_decrypt.py <password> <backup_path> -o <output_dir>

# Extract WiFi only (skip saving .db files)
python3 kobackup_decrypt.py --wifi-only <password> <backup_path>
```
