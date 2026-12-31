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
- These commands are Shani OS-only (no other distribution will have them); they become the **Shani OS provider** for the shared backends's updates, encryption/boot and health domains, shipped in the Shani OS extras package; the neutral core never calls them by name.
- **Agents may extend this repo** when the shell's portability work needs it (decided 2026-11-26), instead of working around it in the shell:
  - one `status --json` for encryption, TPM unlock, pcrlock, Secure Boot and the deploy slots (the shell's encryption page needs two root calls - two password prompts - today);
  - a polkit policy for the read-only status commands, so reading needs no password (or remembers the authorisation briefly);
  - JSON on every exit path of every `--json` mode (`shani-health --storage-info --json` prints nothing when it fails);
  - the signing tool and the `.asc`/`.sha256` files no longer installed as executables (tidiness; `/usr/local/bin` can stay - this repo is Shani OS-only and no other distribution packages it);
  - **the Shani OS providers** for the shell's (and Chronoa's) OS domains live here, next to the tools they wrap, packaged with them: they exist only where these tools do, and a tool and its provider change in one commit. The shell's core names no `shani-*` tool; on other distributions its generic providers (PackageKit, fwupd, systemd-cryptenroll, snapper) answer.
  Every change keeps existing callers working (additive options, compatibility links) and is verified on a testbed boot.
