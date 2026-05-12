# Hulad Detector

A read-by-default Bash script that scans a filesystem for indicators of the
[Mini Shai-Hulud npm supply-chain attack][report] and, when asked,
quarantines compromised `node_modules`/lockfiles and pins affected
dependencies in `package.json` to last-known-clean versions.

The script is local, dependency-free (only `bash`, `find`, `grep`, `awk`,
`sed`, plus `node` if you want it to edit `package.json`), and never
deletes anything — every change is a rename so you can roll it back.

[report]: https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem

---

## You still need to verify manually

This script automates the mechanical parts of detection and remediation.
It does **not** replace human judgement. Before you trust any output:

1. **Re-read the source article.** The list of compromised packages and
   their last-clean versions is what you're acting on — confirm it
   against [the StepSecurity write-up][report] yourself. The article gets
   updated as more packages are discovered.

2. **Spot-check `safe-versions.txt`.** The shipped list was extracted
   from the article with an LLM and the "last clean version" was derived
   heuristically as *"the version immediately preceding the first listed
   compromised version."* That's a reasonable rule of thumb, not a
   guarantee. The article does not always publish an explicit "recover
   to version X" column — read it carefully for each package you care
   about.

3. **Spot-check the script's findings.** The detector's package-name
   regex is intentionally broad (`@tanstack/`, `draftlab`, `draftauth`,
   `taskflow-corp`, `tolka`). Plenty of `@tanstack/*` packages
   (`react-query`, `react-table`, etc.) were **not** compromised — the
   attack hit the router + start framework family only. The script will
   list those non-compromised packages as `SKIP` during remediation,
   which is correct, but the noise can be confusing on first read.

4. **Treat any confirmed IOC as a credential-exposure event.** Even if
   you reinstall cleanly, any secret the worm could read (env vars,
   `~/.npmrc` tokens, SSH keys, cloud creds, CI tokens) should be
   rotated. The script can't do that for you.

5. **Audit CI run logs in GitHub.** Check 4 finds workflow files that
   *reference* the worm strings, but the actual *run logs* live on
   GitHub and need to be reviewed in the Actions UI.

---

## What it checks

Run with no flags, the script makes no changes and runs five independent
checks against the scan root (default `$HOME`):

| # | Check                                                              | Severity         |
|---|--------------------------------------------------------------------|------------------|
| 1 | `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock` mentions of the affected package names | Manual review |
| 2 | `router_init.js` files inside any `node_modules`                   | Confirmed IOC    |
| 3 | `@tanstack/setup` referenced in `node_modules/*/package.json`      | Confirmed IOC    |
| 4 | `.github/workflows/*.yml` referencing `@tanstack/setup`, `tanstack_runner.js`, or `router_init.js` | Confirmed IOC |
| 5 | Stray `router_init.js` / `tanstack_runner.js` outside `node_modules` | Confirmed IOC |

The scan prunes `node_modules`, `.git`, `Library`, `.Trash`, `.cache`,
`.npm`, `.pnpm-store`, `.yarn`, `Caches`, `.nvm`, and `.vscode-server`
to keep traversal time bounded.

---

## Quick start

```sh
# Read-only scan of $HOME
./hulad-detect.sh

# Scan a specific path
./hulad-detect.sh /Users/you/Dev

# Quiet mode (findings only, no progress)
./hulad-detect.sh -q
```

Exit codes:

- `0` — clean
- `1` — no confirmed IOCs but lockfile mentions found (manual review)
- `2` — confirmed IOC, invalid usage, or remediation error

---

## Remediation

The script will only modify things if you opt in. There are three modes:

### `--auto` (one-shot)

```sh
./hulad-detect.sh --auto
```

Equivalent to `--fix --yes` with the safe-versions file auto-discovered
from:

1. `$HULAD_SAFE_VERSIONS` env var, if set
2. `<script-dir>/safe-versions.txt`  ← the file shipped with this repo
3. `$HOME/.hulad-safe-versions.txt`

If no file is found, `--auto` falls back to quarantine-only with a
prominent warning. **`--auto` never runs `npm install` for you** —
it prints the install command for each affected project so you can
review and run it yourself.

### `--fix --safe-versions <file>` (explicit)

```sh
./hulad-detect.sh --fix --safe-versions ./safe-versions.txt
```

Same as `--auto` but with an explicit path and an interactive
confirmation prompt before any changes. Pass `--yes` to skip the prompt.

### `--fix --quarantine-only` (no `package.json` edits)

```sh
./hulad-detect.sh --fix --quarantine-only
```

Only renames `node_modules` and lockfiles. Use this if you'd rather
pin versions manually afterwards with `npm install <pkg>@<safe-version>`.

### What remediation actually does

For every project (= directory containing `package.json`) where at
least one check fired:

1. Copy `package.json` to `package.json.hulad-backup.<ts>`.
2. (Unless `--quarantine-only`) for each `@tanstack/*` dep across
   `dependencies`, `devDependencies`, `peerDependencies`, and
   `optionalDependencies`: if the package is listed in
   `safe-versions.txt`, write the listed version verbatim into
   `package.json`. Packages not in the file are skipped (with a
   warning) and left untouched.
3. Rename `node_modules` to `node_modules.hulad-quarantine.<ts>`.
4. Rename any lockfile to `<lockfile>.hulad-quarantine.<ts>`.
5. Print the matching `npm install` / `pnpm install` / `yarn install`
   command for you to run.

**Non-`@tanstack` affected packages** (`draftlab`, `draftauth`,
`taskflow-corp`, `tolka`) are **never** auto-modified — they were never
legitimate dependencies, so the script just warns you and you remove
them yourself with `npm uninstall <pkg>`.

---

## `safe-versions.txt` format

One entry per line. The version string is written into `package.json`
verbatim — use whatever range you want.

```
# Comments start with '#' and are ignored.
# Blank lines are ignored.

# Exact pin (recommended):
@tanstack/react-router@1.169.4

# Caret range:
@tanstack/router-core@^1.169.4

# Whitespace-separated form also works:
@tanstack/router-cli 1.166.45

# Unscoped packages work too:
safe-action@0.8.2
```

Packages not listed in the file are left alone (skipped with a warning
during remediation). To update the file when the article adds more
packages: paste the new lines, save, re-run.

---

## Rolling back

Every destructive operation is a rename. To undo a remediation run:

```sh
cd <project>
mv package.json.hulad-backup.<ts>          package.json
mv node_modules.hulad-quarantine.<ts>      node_modules
mv package-lock.json.hulad-quarantine.<ts> package-lock.json   # or pnpm-lock.yaml / yarn.lock
```

The quarantine timestamps are visible in the script's output and as the
suffix of the renamed files.

---

## Limitations

- **`--auto` does not run `npm install`** — that's intentional. Running
  arbitrary install commands across every project on your laptop is
  risky (private registries, monorepo configs, long install times,
  failure modes). You review and run the printed commands.
- **The detector's regex is broad.** It will flag every `@tanstack/*`
  package, not just the compromised ones. Lockfile hits in Check 1 are
  intentionally "manual review" rather than "confirmed."
- **The shipped `safe-versions.txt` is frozen** at the time it was
  written. Re-fetch the article if you suspect new disclosures.
- **CI logs live on GitHub** — the script finds workflow *files* that
  reference the worm but cannot inspect the run logs themselves.
- **Stray payload files outside `node_modules` are flagged, not
  deleted.** Random file deletion under `$HOME` is too dangerous to
  automate; investigate manually.
- **No Windows support.** The script is POSIX-ish bash + BSD `find` and
  has only been tested on macOS.

---

## Files in this repo

```
hulad-detector/
├── hulad-detect.sh      # the script
├── safe-versions.txt    # last-clean versions per the article
└── README.md            # this file
```

---

## After remediation

1. `cd` into each affected project and run the install command the
   script printed.
2. Re-run `./hulad-detect.sh` (no flags) to confirm the project is now
   clean.
3. Rotate any secrets the worm could have accessed.
4. Review GitHub Actions run logs for the affected period.
5. If everything looks good and you've reinstalled successfully, you
   can delete the `*.hulad-quarantine.*` and `*.hulad-backup.*` files
   to reclaim disk space.
