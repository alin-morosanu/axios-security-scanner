#!/bin/bash

# Script to check for compromised axios versions and malicious plain-crypto-js package
# Based on the axios supply chain attack affecting axios@1.14.1 and axios@0.30.4

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo "========================================"
echo "Axios Security Issue Scanner"
echo "========================================"
echo ""
echo "Checking for:"
echo "  - axios@1.14.1 (compromised)"
echo "  - axios@0.30.4 (compromised)"
echo "  - plain-crypto-js (malicious package)"
echo ""

FOUND_ISSUES=0
SCANNED_DIRS=0

# Function to check a single package-lock.json
check_lockfile() {
    local lockfile="$1"
    local dir=$(dirname "$lockfile")
    
    if grep -qE "axios@(1\.14\.1|0\.30\.4)|plain-crypto-js" "$lockfile" 2>/dev/null; then
        echo -e "${RED}[ALERT]${NC} Found in: $lockfile"
        
        # Show specific matches
        if grep -q "axios@1\.14\.1" "$lockfile" 2>/dev/null; then
            echo -e "  ${RED}⚠ axios@1.14.1 detected${NC}"
        fi
        if grep -q "axios@0\.30\.4" "$lockfile" 2>/dev/null; then
            echo -e "  ${RED}⚠ axios@0.30.4 detected${NC}"
        fi
        if grep -q "plain-crypto-js" "$lockfile" 2>/dev/null; then
            echo -e "  ${RED}⚠ plain-crypto-js detected (malicious package)${NC}"
        fi
        
        # Check for plain-crypto-js in node_modules
        if [ -d "$dir/node_modules/plain-crypto-js" ]; then
            echo -e "  ${RED}⚠ node_modules/plain-crypto-js directory exists!${NC}"
        fi
        
        FOUND_ISSUES=$((FOUND_ISSUES + 1))
        return 1
    fi
    return 0
}

# Function to check yarn.lock files
check_yarnlock() {
    local lockfile="$1"
    local dir=$(dirname "$lockfile")
    
    if grep -qE "axios@.*1\.14\.1|axios@.*0\.30\.4|plain-crypto-js" "$lockfile" 2>/dev/null; then
        echo -e "${RED}[ALERT]${NC} Found in: $lockfile"
        FOUND_ISSUES=$((FOUND_ISSUES + 1))
        return 1
    fi
    return 0
}

echo "Scanning home directory for Node.js projects..."
echo ""

# Search for package-lock.json files
while IFS= read -r -d '' lockfile; do
    SCANNED_DIRS=$((SCANNED_DIRS + 1))
    check_lockfile "$lockfile"
done < <(find "$HOME" -name "package-lock.json" -type f -print0 2>/dev/null)

# Search for yarn.lock files
while IFS= read -r -d '' lockfile; do
    SCANNED_DIRS=$((SCANNED_DIRS + 1))
    check_yarnlock "$lockfile"
done < <(find "$HOME" -name "yarn.lock" -type f -print0 2>/dev/null)

# Also check common project directories
COMMON_DIRS=("/var/www" "/srv" "/opt")
for dir in "${COMMON_DIRS[@]}"; do
    if [ -d "$dir" ]; then
        while IFS= read -r -d '' lockfile; do
            SCANNED_DIRS=$((SCANNED_DIRS + 1))
            check_lockfile "$lockfile"
        done < <(find "$dir" -name "package-lock.json" -type f -print0 2>/dev/null)
    fi
done

echo ""
echo "========================================"
echo "Scan Complete"
echo "========================================"
echo "Lockfiles scanned: $SCANNED_DIRS"

if [ $FOUND_ISSUES -gt 0 ]; then
    echo -e "${RED}Issues found: $FOUND_ISSUES${NC}"
    echo ""
    echo -e "${YELLOW}RECOMMENDED ACTIONS:${NC}"
    echo "1. Downgrade to axios@1.14.0 (or 0.30.3 for 0.x users)"
    echo "2. Delete node_modules/plain-crypto-js/ directory"
    echo "3. Rotate ALL secrets, tokens, and credentials on this machine"
    echo "4. Check network logs for connections to:"
    echo "   - sfrclak.com"
    echo "   - 142.11.206.73 on port 8000"
    echo "5. If this happened on a CI runner, rotate any secrets"
    echo "   that were injected during the affected build"
    echo ""
    echo -e "${RED}TREAT THIS MACHINE AS POTENTIALLY COMPROMISED${NC}"
    exit 1
else
    echo -e "${GREEN}No issues found!${NC}"
    echo "Your system appears to be clean of the compromised axios versions."
    exit 0
fi