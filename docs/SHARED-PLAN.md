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
- **Agents may extend this repo** when the shell's portability work needs it (decided 2026-11-26), instead of working around it in the shell:
  - one `status --json` for encryption, TPM unlock, pcrlock, Secure Boot and the deploy slots (the shell's encryption page needs two root calls - two password prompts - today);
  - a polkit policy for the read-only status commands, so reading needs no password (or remembers the authorisation briefly);
  - JSON on every exit path of every `--json` mode (`shani-health --storage-info --json` prints nothing when it fails);
  - standard install paths (`/usr/bin`, `/usr/lib/shani-deploy`) with compatibility links for a release, and the signing tool and `.asc`/`.sha256` files no longer installed as executables;
  - optionally the ShaniOS providers for the shell's OS domains, next to the tools they wrap, as a subpackage of this repo's PKGBUILD, so a tool and its provider change in one commit.
  Every change keeps existing callers working (additive options, compatibility links) and is verified on a testbed boot.
