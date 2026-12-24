#!/usr/bin/env bash
# Check observed effective signing policy without modifying pacman config.
# An absent per-repository SigLevel inherits global (pacman.conf(5)).
set -euo pipefail
global="$(pacman-conf SigLevel)"
for flag in PackageRequired PackageTrustedOnly DatabaseRequired DatabaseTrustedOnly; do
  printf '%s\n' "$global" | grep -Fxq "$flag"
done
check_flags() {
  local value="$1" line
  while IFS= read -r line; do
    case "$line" in
      PackageRequired|PackageTrustedOnly|DatabaseRequired|DatabaseTrustedOnly|'') ;;
      *) echo 'Unexpected signature policy, refusing installation' >&2; return 1 ;;
    esac
  done <<< "$value"
}
check_flags "$global"
repos="$(pacman-conf --repo-list)"
printf '%s\n' "$repos" | grep -Fxq ucrt64
while IFS= read -r repo; do
  test -n "$repo"
  policy="$(pacman-conf --repo "$repo" SigLevel)"
  # Explicit safe options only, or inherited strict global when absent.
  check_flags "$policy"
  if [[ -z "$policy" ]]; then echo "$repo: strict required/trusted global inherited"; else echo "$repo: strict required/trusted options"; fi
done <<< "$repos"
