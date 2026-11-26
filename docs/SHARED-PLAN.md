# shani-deploy: its part of the shared architecture

The plan for all repos is `../shani-shell/docs/SHARED-ARCHITECTURE.md` (https://github.com/shani8dev/shani-shell/blob/master/docs/SHARED-ARCHITECTURE.md). Read it first; its rules apply
here. This file is only this repo's part; change the plan there, not here.

**Role:** layer 0: the OS commands, run as root through polkit.

**Do as much of this as your task allows** (never breaking a consumer), and
add a line to the plan's Status section when you finish something:

- Every `--json` mode prints JSON on every exit path, failures included (today `shani-health --storage-info --json` prints nothing when it fails).
- Keep JSON keys stable; add, never rename. Document each JSON shape (the contract other repos test against).
- Keep option parsing as plain `case` labels, which callers' contract tests read.
- Give `shani-health --verify --json` checks a readable `title` beside `name` only if the UIs cannot own the words; prefer stable names.
- Packaging note: the PKGBUILD installs every file in `scripts/` into `/usr/local/bin`, including `sign-deploy-script` and the `.asc`/`.sha256` files as executables.
- Upstream-ready (see the plan): these commands become the **ShaniOS provider** for the shared backends's updates, encryption/boot and health domains, shipped in the ShaniOS extras package; the neutral core never calls them by name.
- Install into `/usr/bin` and `/usr/lib/shani-deploy` instead of `/usr/local/bin` (other distributions' packaging rejects `/usr/local`); keep a compatibility symlink for a release.
