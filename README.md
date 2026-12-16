# WhisperGen

```
__        __   _ _   _ ___ ____  ___ ____  _____
\ \      / /__| | | | |_ _|  _ \|_ _/ ___|| ____|
 \ \ /\ / / _ \ | | | || || |_) || |\___ \|  _|
  \ V  V /  __/ | |_| || ||  _ < | | ___) | |___
   \_/\_/ \___|_|\___/___|_| \_\___|____/|_____|
```

WhisperGen is a per-build variant generator for the
[WhisperLoader](https://github.com/Maldev-Academy/WhisperLoader) project template
(MalDev Academy). Given a raw x64 shellcode file, it emits a fully customized,
ready-to-build Visual Studio solution: the payload is embedded **encrypted**
(XOR or RC4, per-build random key + nonce), and flags reconfigure the loader's
behavior, heuristic and static-detection properties.

Built in the Vault 7 payload-builder tradition: every invocation produces a
*unique* build — new GUIDs, new key material, optionally randomized internal
symbol names — and a `build-manifest.json` birth certificate recording exactly
how that variant was made.

> **Authorized use only.** This is educational security tooling for use in
> authorized lab environments (e.g. an isolated VM you own). Running it against
> systems you do not have permission to test is illegal in most jurisdictions.

## How it works

```
shellcode.bin ──> whispergen.py ──> <Name>/                      (on any OS)
                                   ├── <Name>.sln / <Name>/     (patched VS project)
                                   ├── build-manifest.json      (per-build record)
                                   └── build.ps1
                                          │
                                          v  msbuild (Windows, VS2022/VS2026)
                                   x64\Release\<Name>.exe        (single file, ready to run)
```

The generator never modifies the vendored template; it copies it, then patches
the copy at content-addressed anchors:

| Patch site | What changes |
|---|---|
| `Main.c` payload array | replaced with `nonce \|\| encrypt(payload)`; per-build key split across two byte-literals |
| `Main.c` decryptor | injected `DecryptPayloadBlob()` (XOR-LCG or RC4) mirroring the Python implementation |
| `Main.c` wrap sites | wrapped-buffer sizes switch to `PAYLOAD_PLAIN_SIZE`; Writer decrypts before copying |
| `Common.h` | new CRC-32B hash defines + typed imports for `Sleep`/`CreateFileW`/`GetModuleFileNameW` when the matching flags are used |
| `<Name>.sln` / `.vcxproj` | fresh project + solution GUIDs, name, `RootNamespace`, `PlatformToolset`, `legacy_stdio_definitions.lib` |
| `DbgMacros.h` | `_DBG_FORCE` disabled with `--strip-dbg` (all `DBG()` strings vanish from Release binaries) |

## Requirements

- **Python 3.8+** — standard library only, no dependencies.
- **To compile the output:** Windows with Visual Studio 2022 (`v143`) or
  2026 (`v145`) and the *Desktop development with C++* workload (MSVC + MASM).
  The emitted `build.ps1` locates MSBuild via `vswhere` — no IDE needed.

## Quickstart

```bash
# 1. sanity-check the generator (no payload needed)
python3 whispergen.py --selftest          # -> selftest: PASS (xor, rc4)

# 2. generate a variant from raw x64 shellcode
python3 whispergen.py shellcode.bin --name Demo --encrypt rc4 \
    --sleep 3000 --self-delete --strip-dbg --randomize-hash-tokens \
    --no-rwx-reuse --slot teb-tls63

# 3. build on a Windows box (Demo/ copied or cloned there)
powershell -ExecutionPolicy Bypass -File .\build.ps1
#    or, if you run the generator itself on Windows:
python whispergen.py shellcode.bin --name Demo --build
```

Output: `Demo\x64\Release\Demo.exe`.

### What counts as a payload

`PAYLOAD` is **raw position-independent x64 shellcode** — not an `.exe`, not a
script, not text. It must resolve its own imports, contain no hard-coded
addresses, and return cleanly (the hijacked host thread survives). Typical
producers: `msfvenom -f raw`, Donut, or your own C/asm. Anything else executes
as garbage and crashes the target thread.

## CLI reference

```
python3 whispergen.py PAYLOAD [--encrypt {plain,xor,rc4}] [--name NAME] [--out DIR]
                     [--sleep MS] [--self-delete] [--strip-dbg]
                     [--randomize-hash-tokens] [--no-rwx-reuse]
                     [--no-hardened-children]
                     [--slot {peb-spare,peb-ppir,teb-tls63}]
                     [--toolset VER] [--build] [--selftest]
```

| Flag | Axis | Effect |
|---|---|---|
| `--encrypt xor` *(default)* | behavior | LCG keystream, 16-byte key + 8-byte nonce, in-memory decryptor |
| `--encrypt rc4` | behavior | standard RC4 over `key\|\|nonce`, in-memory decryptor |
| `--encrypt plain` | behavior | embed payload unencrypted |
| `--name` / `--out` | behavior | project + directory name (default `WhisperGen-<4hex>` / `./<name>`) |
| `--sleep MS` | heuristic | pre-injection delay `MS + rdtsc-jitter` (0 = off) |
| `--self-delete` | heuristic | `FILE_FLAG_DELETE_ON_CLOSE` on own image; exe removed on exit |
| `--strip-dbg` | heuristic | disable `_DBG_FORCE` so Release builds emit zero debug strings |
| `--randomize-hash-tokens` | static | rename every `CRC32B_*` symbol with a per-build 4-hex infix |
| `--no-rwx-reuse` | static | disable RWX region reuse during target scan |
| `--no-hardened-children` | static | spawn Writer/Flipper without hardened mitigation policies |
| `--slot` | static | APC scratch slot: `peb-spare` (default) / `peb-ppir` / `teb-tls63` |
| `--toolset` | build | MSVC platform toolset, default `v145` (VS2026); `v143` for VS2022 |
| `--build` | build | invoke `build.ps1` via PowerShell after generation (Windows only) |
| `--selftest` | test | full-generation verification suite, ignores PAYLOAD |

Every build also gets fresh project/solution GUIDs and a `build-manifest.json`
recording tool version, timestamp, template commit, cipher, key/nonce hex,
payload SHA-256 and all flag values — sufficient to decrypt the embedded blob
offline for analysis or verification.

## Verification

`--selftest` runs the whole pipeline twice (XOR and RC4) on a random 1 KiB
payload with all optional modules enabled, then asserts: Python-side decrypt of
the re-parsed embedded array matches the input byte-for-byte; all wrap sites
were rewritten; `_DBG_FORCE` is commented out; every `CRC32B_` token carries
the random infix; project GUIDs differ from the template and agree between
`.sln` and `.vcxproj`.

```console
$ python3 whispergen.py --selftest
selftest: PASS (xor, rc4)
```

## Repository layout

```
whispergen.py        generator (single file, stdlib only)
WhisperLoader/       vendored upstream template, stripped of .git/
                     pinned at ee48e60 — manifest records the exact commit
references.txt       technique grounding (blogs used while designing the tool)
build-manifest.json  (per generated variant, not this repo)
```

The generator reuses the template's own `Crc32bHasher.py` for CRC-32B values —
one implementation, no duplicated algorithm.

## Credits & licensing

- The generator: MIT (see `LICENSE`).
- `WhisperLoader/` is upstream code by
  [MalDev Academy](https://github.com/Maldev-Academy/WhisperLoader), Apache-2.0,
  unmodified except by the documented generation-time patches. Techniques:
  Thread Name-Calling and TP_DIRECT callback hijacking (hasherezade /
  Check Point Research), indirect syscalls, API hashing.
- Builder conventions inspired by the Vault 7 HIVE/Grasshopper disclosures
  (per-build crypto, self-deleting artifacts, build manifests).
