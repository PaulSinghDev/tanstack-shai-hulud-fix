#!/usr/bin/env bash
# hulad-detect.sh — scan a filesystem tree for indicators of the
# Mini Shai-Hulud npm supply-chain compromise. Optionally remediate.
# Detection-only by default; pass --fix to quarantine + bump deps.
# https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem

set -u

if [[ -t 1 ]]; then
  C_RED=$'\033[31m'; C_YELLOW=$'\033[33m'; C_GREEN=$'\033[32m'
  C_BOLD=$'\033[1m'; C_DIM=$'\033[2m';    C_RESET=$'\033[0m'
else
  C_RED=''; C_YELLOW=''; C_GREEN=''; C_BOLD=''; C_DIM=''; C_RESET=''
fi

QUIET=0
FIX=0
YES=0
SAFE_VERSIONS=""
QUARANTINE_ONLY=0
AUTO=0
AUTO_NO_PIN=0
ROOT=""

usage() {
  cat <<EOF
Usage: $(basename "$0") [-q] [--auto | --fix [--safe-versions <file> | --quarantine-only] [--yes]] [scan_root]

Scans for indicators of the Mini Shai-Hulud npm supply-chain attack,
and (optionally) remediates affected projects.

  scan_root           Directory to scan (default: \$HOME)
  -q, --quiet         Print only findings, suppress progress
  --auto              Fully automatic mode. Equivalent to '--fix --yes'
                      with safe-versions auto-discovered from:
                        \$HULAD_SAFE_VERSIONS env var
                        <script-dir>/safe-versions.txt
                        \$HOME/.hulad-safe-versions.txt
                      If none is found, falls back to quarantine-only
                      (deps NOT pinned) with a loud warning. Never runs
                      install — prints the install command for you to run.
  --fix               After scanning, remediate affected projects. Requires
                      either --safe-versions or --quarantine-only.
  --safe-versions FILE
                      Pin every @tanstack/* dep in each affected package.json
                      to the version listed in FILE. Format: one entry per
                      line, either
                          @tanstack/react-query@5.50.1
                          @tanstack/react-router 1.93.0
                      Lines starting with '#' are comments. The version string
                      is written verbatim, so use '5.50.1' for an exact pin or
                      '^5.50.1' for a caret range. Packages not listed in FILE
                      are skipped (with a warning) — use this to pin only the
                      @tanstack/* packages that the StepSecurity table lists
                      as compromised.
  --quarantine-only   Skip package.json edits; only quarantine node_modules
                      and lockfiles. Use this if you'll manually run
                      'npm install pkg@safe-version' afterwards.
  --yes, -y           Skip the interactive confirmation prompt before --fix.
  -h, --help          Show this help

Remediation actions (when --fix or --auto is active):
  - Back up package.json -> package.json.hulad-backup.<ts>
  - Pin @tanstack/* deps per --safe-versions (unless --quarantine-only)
  - Rename node_modules -> node_modules.hulad-quarantine.<ts>
  - Rename lockfiles    -> <lockfile>.hulad-quarantine.<ts>
  - Print the install command to regenerate (does NOT run it).
Non-@tanstack affected packages (draftlab / draftauth / taskflow-corp /
tolka) are NEVER auto-modified — remove them manually with
'npm uninstall <pkg>' before reinstalling.

Exit codes:
  0  nothing suspicious found, or remediation completed successfully
  1  no confirmed IOCs, but lockfile mentions affected package names
  2  confirmed IOCs found, or invalid usage, or remediation error
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -q|--quiet)             QUIET=1; shift ;;
    --fix)                  FIX=1;   shift ;;
    --auto)                 AUTO=1; FIX=1; YES=1; shift ;;
    --yes|-y)               YES=1;   shift ;;
    --safe-versions)        SAFE_VERSIONS="${2:-}"; shift 2 ;;
    --safe-versions=*)      SAFE_VERSIONS="${1#--safe-versions=}"; shift ;;
    --quarantine-only)      QUARANTINE_ONLY=1; shift ;;
    -h|--help)              usage; exit 0 ;;
    -*)                     echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    *)                      ROOT="$1"; shift ;;
  esac
done

if [[ $FIX -eq 1 ]]; then
  # --auto: try to discover a safe-versions file before validating flags.
  if [[ $AUTO -eq 1 && -z "$SAFE_VERSIONS" && $QUARANTINE_ONLY -eq 0 ]]; then
    SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
    for candidate in "${HULAD_SAFE_VERSIONS:-}" "$SCRIPT_DIR/safe-versions.txt" "$HOME/.hulad-safe-versions.txt"; do
      if [[ -n "$candidate" && -f "$candidate" ]]; then
        SAFE_VERSIONS="$candidate"
        break
      fi
    done
    # Still nothing → degrade to quarantine-only behavior; warn at remediation time.
    if [[ -z "$SAFE_VERSIONS" ]]; then
      QUARANTINE_ONLY=1
      AUTO_NO_PIN=1
    fi
  fi

  if [[ -z "$SAFE_VERSIONS" && $QUARANTINE_ONLY -eq 0 ]]; then
    echo "Error: --fix requires either --safe-versions <file> or --quarantine-only." >&2
    echo "Run with --help for details." >&2
    exit 2
  fi
  if [[ -n "$SAFE_VERSIONS" && $QUARANTINE_ONLY -eq 1 && $AUTO_NO_PIN -ne 1 ]]; then
    echo "Error: --safe-versions and --quarantine-only are mutually exclusive." >&2
    exit 2
  fi
  if [[ -n "$SAFE_VERSIONS" && ! -f "$SAFE_VERSIONS" ]]; then
    echo "Error: safe-versions file not found: $SAFE_VERSIONS" >&2
    exit 2
  fi
fi

ROOT="${ROOT:-$HOME}"

if [[ ! -d "$ROOT" ]]; then
  echo "Scan root is not a directory: $ROOT" >&2
  exit 2
fi
ROOT="$(cd "$ROOT" && pwd)"

AFFECTED_PKG_REGEX='@tanstack/|draftlab|draftauth|taskflow-corp|tolka'

WORK=$(mktemp -d "${TMPDIR:-/tmp}/hulad-detect.XXXXXX") || { echo "mktemp failed" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT

LOCK_HITS="$WORK/lockfile_hits.txt"
ROUTER_HITS="$WORK/router_init_hits.txt"
SETUP_HITS="$WORK/tanstack_setup_hits.txt"
CI_HITS="$WORK/ci_workflow_hits.txt"
STRAY_HITS="$WORK/stray_payload_hits.txt"
LOCK_PATHS="$WORK/lockfile_paths.txt"     # plain paths only, for remediation
SETUP_PATHS="$WORK/tanstack_setup_paths.txt"
: > "$LOCK_HITS"; : > "$ROUTER_HITS"; : > "$SETUP_HITS"; : > "$CI_HITS"; : > "$STRAY_HITS"
: > "$LOCK_PATHS"; : > "$SETUP_PATHS"

progress() { [[ $QUIET -eq 0 ]] && printf '%s%s%s\n' "$C_DIM" "$*" "$C_RESET" >&2; return 0; }
header()   { printf '\n%s━━━ %s ━━━%s\n' "$C_BOLD" "$*" "$C_RESET"; }
count_marks() {
  local n
  n=$(grep -c '●' "$1" 2>/dev/null)
  printf '%s' "${n:-0}"
}

printf '%sHulad Detector%s — scanning %s%s%s\n' "$C_BOLD" "$C_RESET" "$C_BOLD" "$ROOT" "$C_RESET"
progress "Workspace: $WORK"

# ============================================================================
# Step A — single traversal for everything outside node_modules
# ============================================================================
progress "Enumerating lockfiles, workflow files, and stray payload files..."

find "$ROOT" \
  \( -type d \
     \( -name node_modules -o -name .Trash -o -name Library -o -name .git \
        -o -name .cache  -o -name .npm   -o -name .pnpm-store -o -name .yarn \
        -o -name Caches  -o -name .nvm   -o -name .vscode-server \) \
     -prune \) -o \
  -type f \
     \( -name package-lock.json -o -name pnpm-lock.yaml -o -name yarn.lock \
        -o -name router_init.js -o -name tanstack_runner.js \
        -o -path '*/.github/workflows/*.yml' \
        -o -path '*/.github/workflows/*.yaml' \) \
     -print \
  2>/dev/null > "$WORK/files_outside_nm.txt"

grep -E '/(package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$' "$WORK/files_outside_nm.txt" > "$WORK/lockfiles.txt" || true
grep -E '/\.github/workflows/[^/]+\.ya?ml$'                "$WORK/files_outside_nm.txt" > "$WORK/workflows.txt" || true
grep -E '/(router_init\.js|tanstack_runner\.js)$'          "$WORK/files_outside_nm.txt" > "$WORK/stray.txt"     || true

progress "Locating top-level node_modules directories..."
find "$ROOT" \
  \( -type d \
     \( -name .Trash -o -name Library -o -name .git -o -name .cache \
        -o -name Caches -o -name .nvm -o -name .vscode-server \) \
     -prune \) -o \
  -type d -name node_modules -prune -print \
  2>/dev/null > "$WORK/nm_dirs.txt"

NM_COUNT=$(wc -l < "$WORK/nm_dirs.txt" | tr -d ' ')
LOCK_COUNT=$(wc -l < "$WORK/lockfiles.txt" | tr -d ' ')
WF_COUNT=$(wc -l < "$WORK/workflows.txt" | tr -d ' ')
progress "Found $LOCK_COUNT lockfile(s), $NM_COUNT node_modules tree(s), $WF_COUNT workflow file(s)."

# ============================================================================
# Check 1 — Lockfiles referencing affected package names
# ============================================================================
header "Check 1 — Lockfiles referencing affected package names"

while IFS= read -r lock; do
  [[ -z "$lock" ]] && continue
  matches=$(grep -nE "$AFFECTED_PKG_REGEX" "$lock" 2>/dev/null) || continue
  [[ -z "$matches" ]] && continue
  echo "$lock" >> "$LOCK_PATHS"
  {
    printf '%s● %s%s\n' "$C_YELLOW" "$lock" "$C_RESET"
    printf '%s\n' "$matches" | sed 's/^/    /'
    printf '\n'
  } >> "$LOCK_HITS"
done < "$WORK/lockfiles.txt"

if [[ -s "$LOCK_HITS" ]]; then
  cat "$LOCK_HITS"
  LOCK_HIT_COUNT=$(count_marks "$LOCK_HITS")
  printf '%s⚠ %s lockfile(s) mention affected package names.%s\n' "$C_YELLOW" "$LOCK_HIT_COUNT" "$C_RESET"
  printf '%s  Cross-reference resolved versions above against:%s\n' "$C_YELLOW" "$C_RESET"
  printf '%s  https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem%s\n' "$C_YELLOW" "$C_RESET"
else
  printf '%s✓ No lockfile mentions affected package names.%s\n' "$C_GREEN" "$C_RESET"
  LOCK_HIT_COUNT=0
fi

# ============================================================================
# Check 2 — router_init.js inside node_modules (confirmed IOC)
# ============================================================================
header "Check 2 — router_init.js inside node_modules (CONFIRMED IOC)"

while IFS= read -r nm; do
  [[ -z "$nm" ]] && continue
  find "$nm" -type f -name router_init.js 2>/dev/null
done < "$WORK/nm_dirs.txt" > "$ROUTER_HITS"

if [[ -s "$ROUTER_HITS" ]]; then
  while IFS= read -r f; do
    printf '%s● %s%s\n' "$C_RED" "$f" "$C_RESET"
  done < "$ROUTER_HITS"
  ROUTER_HIT_COUNT=$(wc -l < "$ROUTER_HITS" | tr -d ' ')
  printf '%s✗ %s router_init.js file(s) found inside node_modules — CONFIRMED IOC.%s\n' "$C_RED" "$ROUTER_HIT_COUNT" "$C_RESET"
else
  printf '%s✓ No router_init.js found inside any node_modules.%s\n' "$C_GREEN" "$C_RESET"
  ROUTER_HIT_COUNT=0
fi

# ============================================================================
# Check 3 — @tanstack/setup referenced in node_modules package.json
# ============================================================================
header "Check 3 — @tanstack/setup referenced in node_modules package.json (CONFIRMED IOC)"

while IFS= read -r nm; do
  [[ -z "$nm" ]] && continue
  grep -rln --include='package.json' -F '@tanstack/setup' "$nm" 2>/dev/null
done < "$WORK/nm_dirs.txt" > "$WORK/setup_files.txt"

while IFS= read -r pj; do
  [[ -z "$pj" ]] && continue
  echo "$pj" >> "$SETUP_PATHS"
  {
    printf '%s● %s%s\n' "$C_RED" "$pj" "$C_RESET"
    grep -n -F '@tanstack/setup' "$pj" 2>/dev/null | sed 's/^/    /'
  } >> "$SETUP_HITS"
done < "$WORK/setup_files.txt"

if [[ -s "$SETUP_HITS" ]]; then
  cat "$SETUP_HITS"
  SETUP_HIT_COUNT=$(count_marks "$SETUP_HITS")
  printf '%s✗ %s package.json(s) reference @tanstack/setup — CONFIRMED IOC.%s\n' "$C_RED" "$SETUP_HIT_COUNT" "$C_RESET"
else
  printf '%s✓ No package.json under node_modules references @tanstack/setup.%s\n' "$C_GREEN" "$C_RESET"
  SETUP_HIT_COUNT=0
fi

# ============================================================================
# Check 4 — GitHub Actions workflow files
# ============================================================================
header "Check 4 — GitHub Actions workflow files for worm strings"

while IFS= read -r wf; do
  [[ -z "$wf" ]] && continue
  m=$(grep -nE '@tanstack/setup|tanstack_runner\.js|router_init\.js' "$wf" 2>/dev/null) || continue
  [[ -z "$m" ]] && continue
  {
    printf '%s● %s%s\n' "$C_RED" "$wf" "$C_RESET"
    printf '%s\n' "$m" | sed 's/^/    /'
    printf '\n'
  } >> "$CI_HITS"
done < "$WORK/workflows.txt"

if [[ -s "$CI_HITS" ]]; then
  cat "$CI_HITS"
  CI_HIT_COUNT=$(count_marks "$CI_HITS")
  printf '%s✗ %s workflow file(s) reference worm strings — CONFIRMED IOC.%s\n' "$C_RED" "$CI_HIT_COUNT" "$C_RESET"
else
  printf '%s✓ No workflow files reference worm strings.%s\n' "$C_GREEN" "$C_RESET"
  CI_HIT_COUNT=0
fi
printf '%sReminder: GitHub Actions *run logs* live on GitHub, not your laptop. Check the Actions UI for recent runs that mention @tanstack/setup, "bun run tanstack_runner.js", or router_init.js.%s\n' "$C_DIM" "$C_RESET"

# ============================================================================
# Check 5 — Stray router_init.js / tanstack_runner.js outside node_modules
# ============================================================================
header "Check 5 — Stray router_init.js / tanstack_runner.js outside node_modules"

cp "$WORK/stray.txt" "$STRAY_HITS"
if [[ -s "$STRAY_HITS" ]]; then
  while IFS= read -r f; do
    printf '%s● %s%s\n' "$C_RED" "$f" "$C_RESET"
  done < "$STRAY_HITS"
  STRAY_HIT_COUNT=$(wc -l < "$STRAY_HITS" | tr -d ' ')
  printf '%s✗ %s stray payload file(s) found outside node_modules — investigate.%s\n' "$C_RED" "$STRAY_HIT_COUNT" "$C_RESET"
else
  printf '%s✓ No stray payload files outside node_modules.%s\n' "$C_GREEN" "$C_RESET"
  STRAY_HIT_COUNT=0
fi

# ============================================================================
# Summary
# ============================================================================
IOC_TOTAL=$((ROUTER_HIT_COUNT + SETUP_HIT_COUNT + CI_HIT_COUNT + STRAY_HIT_COUNT))

header "Summary"
printf '  Manual-review items (lockfile mentions): %s%d%s\n' "$C_YELLOW" "$LOCK_HIT_COUNT" "$C_RESET"
printf '  Confirmed IOC items:                     %s%d%s\n' "$C_RED" "$IOC_TOTAL" "$C_RESET"
printf '    router_init.js in node_modules: %d\n' "$ROUTER_HIT_COUNT"
printf '    @tanstack/setup references:     %d\n' "$SETUP_HIT_COUNT"
printf '    Workflow file references:       %d\n' "$CI_HIT_COUNT"
printf '    Stray payload files:            %d\n' "$STRAY_HIT_COUNT"

if [[ $IOC_TOTAL -gt 0 ]]; then
  printf '\n%s%sCONFIRMED IOCs FOUND. Treat affected projects as compromised:%s\n' "$C_RED" "$C_BOLD" "$C_RESET"
  printf '%s  - Rotate any secrets the worm could have accessed (env vars, ~/.npmrc tokens, SSH keys, cloud creds).%s\n' "$C_RED" "$C_RESET"
  printf '%s  - Delete affected node_modules + lockfiles, pin known-good versions, reinstall from a clean cache.%s\n' "$C_RED" "$C_RESET"
  printf '%s  - Audit CI runs that installed affected versions and revoke tokens those runs could read.%s\n' "$C_RED" "$C_RESET"
  SCAN_EXIT=2
elif [[ $LOCK_HIT_COUNT -gt 0 ]]; then
  printf '\n%sNo confirmed IOCs, but lockfile references found — verify resolved versions manually.%s\n' "$C_YELLOW" "$C_RESET"
  SCAN_EXIT=1
else
  printf '\n%sClean: no IOCs and no affected package names referenced.%s\n' "$C_GREEN" "$C_RESET"
  SCAN_EXIT=0
fi

if [[ $FIX -ne 1 ]]; then
  exit $SCAN_EXIT
fi

# ============================================================================
# Remediation (--fix)
# ============================================================================
header "Remediation (--fix)"

if [[ $AUTO_NO_PIN -eq 1 ]]; then
  printf '%s%sWARNING: --auto running WITHOUT a safe-versions file.%s\n' "$C_YELLOW" "$C_BOLD" "$C_RESET"
  printf '%spackage.json will NOT be pinned to known-clean versions. Reinstall will pull whatever%s\n' "$C_YELLOW" "$C_RESET"
  printf '%syour existing version ranges resolve to — may include compromised versions if the%s\n' "$C_YELLOW" "$C_RESET"
  printf '%sregistry has not unpublished them. For proper pinning, create one of:%s\n' "$C_YELLOW" "$C_RESET"
  printf '%s  $HOME/.hulad-safe-versions.txt%s\n' "$C_YELLOW" "$C_RESET"
  printf '%s  %s/safe-versions.txt%s\n' "$C_YELLOW" "$SCRIPT_DIR" "$C_RESET"
  printf '%sFormat: one "@tanstack/pkg@version" per line (paste from the StepSecurity table).%s\n\n' "$C_YELLOW" "$C_RESET"
fi

if [[ $LOCK_HIT_COUNT -eq 0 && $IOC_TOTAL -eq 0 ]]; then
  printf '%sNothing to remediate — scan was clean.%s\n' "$C_GREEN" "$C_RESET"
  exit 0
fi

if [[ $QUARANTINE_ONLY -ne 1 ]] && ! command -v node >/dev/null 2>&1; then
  printf '%s--fix (with --safe-versions) requires "node" on PATH for safe package.json edits.%s\n' "$C_RED" "$C_RESET" >&2
  exit 2
fi

# --- Parse the --safe-versions file (if any) into a pkg<TAB>version map. ---
SAFE_MAP="$WORK/safe_versions.txt"
: > "$SAFE_MAP"
if [[ -n "$SAFE_VERSIONS" ]]; then
  progress "Parsing safe-versions file: $SAFE_VERSIONS"
  parse_errors=0
  lineno=0
  while IFS= read -r raw || [[ -n "$raw" ]]; do
    lineno=$((lineno + 1))
    stripped="${raw%%#*}"
    stripped=$(printf '%s' "$stripped" | sed -E 's/^[[:space:]]+|[[:space:]]+$//g')
    [[ -z "$stripped" ]] && continue
    name=""; version=""
    if [[ "$stripped" == *[[:space:]]* ]]; then
      name="${stripped%%[[:space:]]*}"
      version="${stripped##*[[:space:]]}"
    elif [[ "$stripped" == *"@"* ]]; then
      name="${stripped%@*}"
      version="${stripped##*@}"
    fi
    if [[ -z "$name" || -z "$version" ]]; then
      printf '%sWarning: ignoring malformed line %d in %s: %s%s\n' "$C_YELLOW" "$lineno" "$SAFE_VERSIONS" "$raw" "$C_RESET" >&2
      parse_errors=$((parse_errors + 1))
      continue
    fi
    printf '%s\t%s\n' "$name" "$version" >> "$SAFE_MAP"
  done < "$SAFE_VERSIONS"
  SAFE_ENTRIES=$(wc -l < "$SAFE_MAP" | tr -d ' ')
  progress "Loaded $SAFE_ENTRIES safe-version entries."
fi

lookup_safe() {
  awk -F'\t' -v p="$1" '$1 == p { print $2; exit }' "$SAFE_MAP"
}

# --- 1. Collect candidate project directories from each evidence source. ---
# A "project" is the nearest ancestor of a finding that contains package.json.
{
  # Lockfile hits: project root = directory containing the lockfile.
  while IFS= read -r p; do [[ -n "$p" ]] && dirname "$p"; done < "$LOCK_PATHS"

  # router_init.js inside node_modules: project root = path before /node_modules/.
  while IFS= read -r p; do
    [[ -z "$p" ]] && continue
    printf '%s\n' "$p" | sed -E 's|/node_modules/.*||'
  done < "$ROUTER_HITS"

  # @tanstack/setup in node_modules/.../package.json: same — strip /node_modules/...
  while IFS= read -r p; do
    [[ -z "$p" ]] && continue
    printf '%s\n' "$p" | sed -E 's|/node_modules/.*||'
  done < "$SETUP_PATHS"

  # Stray loose files: parent dir, only if it has a package.json.
  while IFS= read -r p; do
    [[ -z "$p" ]] && continue
    d=$(dirname "$p")
    [[ -f "$d/package.json" ]] && printf '%s\n' "$d"
  done < "$STRAY_HITS"
} | sort -u > "$WORK/projects.txt"

# Keep only candidates that actually have a package.json.
: > "$WORK/projects_valid.txt"
while IFS= read -r d; do
  [[ -n "$d" && -f "$d/package.json" ]] && echo "$d" >> "$WORK/projects_valid.txt"
done < "$WORK/projects.txt"

PROJECT_COUNT=$(wc -l < "$WORK/projects_valid.txt" | tr -d ' ')

if [[ $PROJECT_COUNT -eq 0 ]]; then
  printf '%sNo affected directories contain a package.json — nothing to auto-fix.%s\n' "$C_YELLOW" "$C_RESET"
  printf '%s(Workflow-only or stray-file findings still need manual review.)%s\n' "$C_DIM" "$C_RESET"
  exit $SCAN_EXIT
fi

printf 'Affected projects (%d):\n' "$PROJECT_COUNT"
sed 's/^/  /' "$WORK/projects_valid.txt"

# --- 2. For each project, list @tanstack/* deps and non-tanstack affected deps. ---
: > "$WORK/bumps.txt"      # lines: <project>\t<pkgname>
: > "$WORK/nontanstack.txt" # lines: <project>\t<pkgname>

while IFS= read -r d; do
  [[ -z "$d" ]] && continue
  node - "$d/package.json" "$d" <<'NODE' >> "$WORK/bumps.txt" 2>/dev/null
  const fs = require("fs");
  const [pjPath, projDir] = process.argv.slice(2);
  let pj; try { pj = JSON.parse(fs.readFileSync(pjPath, "utf8")); } catch (e) { process.exit(0); }
  const fields = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"];
  const seen = new Set();
  for (const f of fields) {
    if (!pj[f] || typeof pj[f] !== "object") continue;
    for (const k of Object.keys(pj[f])) {
      if (k.startsWith("@tanstack/") && !seen.has(k)) { seen.add(k); console.log(projDir + "\t" + k); }
    }
  }
NODE

  node - "$d/package.json" "$d" <<'NODE' >> "$WORK/nontanstack.txt" 2>/dev/null
  const fs = require("fs");
  const [pjPath, projDir] = process.argv.slice(2);
  let pj; try { pj = JSON.parse(fs.readFileSync(pjPath, "utf8")); } catch (e) { process.exit(0); }
  const fields = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"];
  const bad = new Set(["draftlab", "draftauth", "taskflow-corp", "tolka"]);
  const seen = new Set();
  for (const f of fields) {
    if (!pj[f] || typeof pj[f] !== "object") continue;
    for (const k of Object.keys(pj[f])) {
      if (bad.has(k) && !seen.has(k)) { seen.add(k); console.log(projDir + "\t" + k); }
    }
  }
NODE
done < "$WORK/projects_valid.txt"

# --- Resolve each @tanstack/* dep to its planned action (pin or skip). ---
: > "$WORK/bumps_planned.txt"   # lines: project<TAB>pkg<TAB>version-or-SKIP
if [[ $QUARANTINE_ONLY -ne 1 && -s "$WORK/bumps.txt" ]]; then
  while IFS=$'\t' read -r proj pkg; do
    [[ -z "$proj" || -z "$pkg" ]] && continue
    safe=$(lookup_safe "$pkg")
    if [[ -z "$safe" ]]; then
      printf '%s\t%s\tSKIP\n' "$proj" "$pkg" >> "$WORK/bumps_planned.txt"
    else
      printf '%s\t%s\t%s\n' "$proj" "$pkg" "$safe" >> "$WORK/bumps_planned.txt"
    fi
  done < "$WORK/bumps.txt"
fi

if [[ $QUARANTINE_ONLY -eq 1 ]]; then
  printf '\n%s--quarantine-only: package.json files will not be modified.%s\n' "$C_DIM" "$C_RESET"
elif [[ -s "$WORK/bumps_planned.txt" ]]; then
  printf '\nPlanned %s@tanstack/*%s pins (from --safe-versions):\n' "$C_BOLD" "$C_RESET"
  awk -F'\t' '
    $3 == "SKIP" { printf "  %s   -> SKIP (not in safe-versions file)   [in %s]\n", $2, $1; next }
                 { printf "  %s   -> %s   [in %s]\n",                     $2, $3, $1 }
  ' "$WORK/bumps_planned.txt" | sort -u
  if grep -q $'\tSKIP$' "$WORK/bumps_planned.txt"; then
    printf '%sSome @tanstack/* deps are not listed in your safe-versions file — those will be left as-is.%s\n' "$C_YELLOW" "$C_RESET"
    printf '%sAdd them to the file (one per line: pkg@version) if you want them pinned.%s\n' "$C_YELLOW" "$C_RESET"
  fi
else
  printf '\n%sNo @tanstack/* deps found in any affected package.json.%s\n' "$C_DIM" "$C_RESET"
  printf '%sQuarantine will still apply (node_modules + lockfile).%s\n' "$C_DIM" "$C_RESET"
fi

if [[ -s "$WORK/nontanstack.txt" ]]; then
  printf '\n%sNON-@tanstack affected packages found in package.json — will NOT auto-modify:%s\n' "$C_YELLOW" "$C_RESET"
  awk -F'\t' '{print "  " $2 "   [in " $1 "]"}' "$WORK/nontanstack.txt" | sort -u
  printf '%sRemove these manually with `npm uninstall <pkg>` (or the pnpm/yarn equivalent).%s\n' "$C_YELLOW" "$C_RESET"
fi

# --- 3. Confirm. ---
if [[ $YES -ne 1 ]]; then
  if [[ -t 0 ]]; then
    printf '\nProceed? [y/N] '
    read -r REPLY
  elif [[ -r /dev/tty ]]; then
    printf '\nProceed? [y/N] '
    read -r REPLY < /dev/tty
  else
    printf '%sCannot prompt: stdin is not a TTY and /dev/tty is unavailable. Pass --yes to skip.%s\n' "$C_RED" "$C_RESET" >&2
    exit 2
  fi
  case "$REPLY" in
    y|Y|yes|YES) ;;
    *) printf '%sAborted by user. No changes made.%s\n' "$C_YELLOW" "$C_RESET"; exit $SCAN_EXIT ;;
  esac
fi

TS=$(date +%Y%m%d-%H%M%S)
REMEDIATION_ERRORS=0
SKIPPED_PINS=0

# --- Per-project: backup pkg.json, pin @tanstack/* deps, quarantine. ---
while IFS= read -r d; do
  [[ -z "$d" ]] && continue
  printf '\n%s=> %s%s\n' "$C_BOLD" "$d" "$C_RESET"

  if [[ $QUARANTINE_ONLY -ne 1 ]]; then
    # Back up package.json before any edit.
    cp "$d/package.json" "$d/package.json.hulad-backup.$TS"

    # Pin each affected @tanstack/* dep per the safe-versions map.
    planned=$(awk -F'\t' -v dir="$d" '$1 == dir { print $2 "\t" $3 }' "$WORK/bumps_planned.txt")
    if [[ -n "$planned" ]]; then
      while IFS=$'\t' read -r pkg safe; do
        [[ -z "$pkg" ]] && continue
        if [[ "$safe" == "SKIP" ]]; then
          printf '   skipping %s (no entry in --safe-versions file)\n' "$pkg"
          SKIPPED_PINS=$((SKIPPED_PINS + 1))
          continue
        fi
        printf '   pinning %s ... ' "$pkg"
        node - "$d/package.json" "$pkg" "$safe" <<'NODE'
        const fs = require("fs");
        const [pjPath, pkgName, version] = process.argv.slice(2);
        const pj = JSON.parse(fs.readFileSync(pjPath, "utf8"));
        const fields = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"];
        let touched = false;
        for (const f of fields) {
          if (pj[f] && Object.prototype.hasOwnProperty.call(pj[f], pkgName)) {
            pj[f][pkgName] = version;
            touched = true;
          }
        }
        if (touched) fs.writeFileSync(pjPath, JSON.stringify(pj, null, 2) + "\n");
NODE
        if [[ $? -eq 0 ]]; then
          printf '%s%s%s\n' "$C_GREEN" "$safe" "$C_RESET"
        else
          printf '%sedit failed%s\n' "$C_RED" "$C_RESET"
          REMEDIATION_ERRORS=$((REMEDIATION_ERRORS + 1))
        fi
      done <<< "$planned"
    fi
  fi

  # Quarantine node_modules.
  if [[ -d "$d/node_modules" ]]; then
    mv "$d/node_modules" "$d/node_modules.hulad-quarantine.$TS"
    printf '   quarantined node_modules -> node_modules.hulad-quarantine.%s\n' "$TS"
  fi

  # Quarantine lockfiles.
  for lf in package-lock.json pnpm-lock.yaml yarn.lock; do
    if [[ -f "$d/$lf" ]]; then
      mv "$d/$lf" "$d/$lf.hulad-quarantine.$TS"
      printf '   quarantined %s -> %s.hulad-quarantine.%s\n' "$lf" "$lf" "$TS"
    fi
  done
done < "$WORK/projects_valid.txt"

pm_for_project() {
  local d="$1"
  if   compgen -G "$d/pnpm-lock.yaml.hulad-quarantine.*" >/dev/null; then printf 'pnpm'
  elif compgen -G "$d/yarn.lock.hulad-quarantine.*"      >/dev/null; then printf 'yarn'
  else                                                                    printf 'npm'
  fi
}

# --- 6. Print the reinstall commands the user should run. ---
header "Next steps"
printf 'Run these to regenerate clean node_modules and lockfiles:\n\n'
while IFS= read -r d; do
  [[ -z "$d" ]] && continue
  pm=$(pm_for_project "$d")
  printf '  (cd %q && %s install)\n' "$d" "$pm"
done < "$WORK/projects_valid.txt"

printf '\n%sBackups for rollback:%s\n' "$C_DIM" "$C_RESET"
[[ $QUARANTINE_ONLY -ne 1 ]] && printf '%s  package.json.hulad-backup.%s%s\n' "$C_DIM" "$TS" "$C_RESET"
printf '%s  node_modules.hulad-quarantine.%s%s\n' "$C_DIM" "$TS" "$C_RESET"
printf '%s  <lockfile>.hulad-quarantine.%s%s\n' "$C_DIM" "$TS" "$C_RESET"
printf '%sRe-run this script (without --fix) after reinstall to confirm clean.%s\n' "$C_DIM" "$C_RESET"

if [[ $SKIPPED_PINS -gt 0 ]]; then
  printf '\n%s%d @tanstack/* dep(s) were not pinned (missing from --safe-versions file).%s\n' "$C_YELLOW" "$SKIPPED_PINS" "$C_RESET"
  printf '%sAdd them to your safe-versions file and re-run, or run %snpm install <pkg>@<safe-version>%s manually.%s\n' "$C_YELLOW" "$C_BOLD" "$C_YELLOW" "$C_RESET"
fi

if [[ $REMEDIATION_ERRORS -gt 0 ]]; then
  exit 2
fi
exit 0
