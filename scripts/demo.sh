#!/bin/sh
# Demo: record a sample folder, change it, verify it.
set -e
cd "$(dirname "$0")/.."
rm -rf demo demo.manifest
mkdir -p demo/sub
echo "hello"  > demo/a.txt
echo "notes"  > demo/b.txt
echo "nested" > demo/sub/c.txt

echo "=== 1. Record the folder ==="
build/fic init demo -m demo.manifest

echo
echo "=== 2. Verify: nothing changed yet ==="
build/fic verify demo -m demo.manifest || true

echo
echo "=== 3. Modify a.txt, delete b.txt, add d.txt ==="
echo "HACKED" > demo/a.txt
rm demo/b.txt
echo "new" > demo/d.txt

echo
echo "=== 4. Verify again ==="
build/fic verify demo -m demo.manifest || true
