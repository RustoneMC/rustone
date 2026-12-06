#!/usr/bin/env bash
# The repository must not contain proprietary executables, disassembler databases, analysis
# caches, credentials or bulky files. Run from the repository root (CI and `scripts/check-repo.sh`).
set -u
fail=0
say() { echo "check-repo: $*"; fail=1; }

# `target/` is a build directory and is never part of the repository
files=$(find . -path ./target -prune -o -path ./.git -prune -o -type f -print)

# 1. executables: ELF / PE / Mach-O magic at offset 0
while IFS= read -r f; do
  magic=$(head -c4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')
  case "$magic" in
    7f454c46|4d5a*|cffaedfe|cafebabe) say "executable file: $f" ;;
  esac
done <<< "$files"

# 2. disassembler databases and Bedrock server leftovers
echo "$files" | grep -Ei '\.(i64|idb|id0|id1|id2|nam|til|bndb|gzf|rzdb)$|bedrock_server|bedrock-server' && say "disassembler database or Bedrock server file"

# 3. caches and downloads
echo "$files" | grep -E '(^|/)(\.cache|rustone-cache)/|\.zip$|\.tar(\.gz)?$' && say "cache or archive"

# 4. credentials
echo "$files" | grep -Ei '(^|/)(\.env|id_rsa|id_ed25519|credentials(\.json)?|.*\.pem|.*\.key)$' && say "credential-looking file"
if grep -rIlE '(AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})' --exclude-dir=target --exclude-dir=.git --exclude=check-repo.sh . ; then say "credential-looking content"; fi

# 5. bulky files (the largest legitimate file is the dependency lock)
big=$(echo "$files" | while IFS= read -r f; do [ "$(stat -c %s "$f")" -gt 1048576 ] && echo "$f"; done)
[ -n "$big" ] && say "file over 1 MiB: $big"

[ "$fail" -eq 0 ] && echo "check-repo: ok ($(echo "$files" | wc -l) files)"
exit "$fail"
