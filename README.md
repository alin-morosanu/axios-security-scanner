# Axios Security Scanner

A bash script to detect if your system is affected by the axios supply chain attack.

## Background

Compromised versions of axios were published that included the malicious `plain-crypto-js` package:
- **axios@1.14.1** (compromised)
- **axios@0.30.4** (compromised)

## Quick Check

Manually check your lockfile:

```bash
grep -E "axios@(1\.14\.1|0\.30\.4)|plain-crypto-js" package-lock.json
```

## Usage

```bash
# Download and run
curl -sL https://raw.githubusercontent.com/alin-morosanu/axios-security-scanner/main/check-axios-issue.sh | bash

# Or clone and run
git clone https://github.com/alin-morosanu/axios-security-scanner.git
cd axios-security-scanner
chmod +x check-axios-issue.sh
./check-axios-issue.sh
```

The script will scan:
- All `package-lock.json` files in your home directory
- All `yarn.lock` files in your home directory
- Common project directories (`/var/www`, `/srv`, `/opt`)

## If You're Affected

If anything is found, treat that machine as compromised:

1. **Downgrade** to `axios@1.14.0` (or `0.30.3` for 0.x users)
2. **Delete** `node_modules/plain-crypto-js/`
3. **Rotate** every secret, token, and credential on that machine
4. **Check network logs** for connections to:
   - `sfrclak.com`
   - `142.11.206.73` on port 8000
5. **If this happened on a CI runner**, rotate any secrets that were injected during the affected build

## License

MIT
