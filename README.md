# PEnumbra

<p align="center">
  <img src="docs/logo.svg" alt="PEnumbra logo" width="256" height="256">
</p>

> *A NativeAOT-capable manual PE loader for Windows — loaded modules live in the* ***penumbra:*** *fully real to ntdll (PEB lists, RB-trees, IFT, TLS list — all populated by ntdll's own code), fully synthetic to anyone analysing the disk image.*

> [!NOTE]
>
> This project has been partially written with AI-driven flow.

A freestanding x64 Windows manual PE loader that fully integrates loaded modules into the Windows loader's internal state — including the structures the official Windows loader uses for `GetModuleHandleExW(FROM_ADDRESS)`, exception dispatch, thread-local storage, and module enumeration.

Specifically designed to **host NativeAOT** (.NET AOT-compiled) **EXE and DLL** payloads, which require a far more complete loader integration than classic Windows binaries.

Built with MinGW-w64 GCC, fully `-nostdlib -nodefaultlibs -ffreestanding`. No CRT, no libc, no runtime dependencies beyond `ntdll.dll`.

---

## What it does

Loads a PE from a raw byte array in memory and presents it to Windows as if it were a normally-loaded module:

- ✅ Maps and protects sections, applies base relocations, resolves imports (forward chains up to depth 8, ordinals, by-name)
- ✅ Processes **delay-load imports**, **Load Config / CFG fixups**, and **TLS callbacks**
- ✅ Registers exception handlers via `RtlAddFunctionTable` (SEH / C++ EH dispatch finds our `.pdata`)
- ✅ Inserts into **all three** PEB module lists (`InLoadOrder`, `InMemoryOrder`, `InInitializationOrder`)
- ✅ Inserts into both `LdrpModuleBaseAddressIndex` and `LdrpMappingInfoIndex` **red-black trees** (the XOR-encoded ones)
- ✅ Inserts into `KiUserInvertedFunctionTable` → `GetModuleHandleExW(FROM_ADDRESS)` resolves the module
- ✅ Registers in `LdrpTlsList` → every present and future thread automatically gets TLS for the module
- ✅ Sets up `LDR_DATA_TABLE_ENTRY` with the full set of Win10+ fields (DdagNode, BaseAddressIndexNode, MappingInfoIndexNode, BaseNameHashValue, Flags, LoadTime, TimeDateStamp, CheckSum, OriginalBase, LoadReason, ReferenceCount)
- ✅ Calls `DllMain(DLL_PROCESS_ATTACH)` for DLLs, `wmain`-style entry for EXEs with the correct PEB-in-RCX+R8 / entry-in-RDX+R9 convention
- ✅ Survives the entire NativeAOT runtime bootstrap (CRT init, security cookie, `RhInitialize`, GC threads, finalizer thread)
- ✅ **Self-remap** — the loader can remap its OWN `.text` into a fresh `NtCreateSection`/`NtMapViewOfSection` mapping before doing anything else (no PEB usage; see Origins below)
- ✅ Cross-version: tested on **Windows 10 19041.x** and **Windows 11 24H2**

Process Hacker, x64dbg, and even ntdll's own internal queries see the loaded module as a OS-loaded module.

---

## Origins / Credits

This project is built on top of and extends two prior projects of mine:

- **[Manual-PE-Loader](https://github.com/arsium/Manual-PE-Loader)** — base PE mapping, import resolution, relocation, and section protection logic. Provided the freestanding GCC build scaffold.
- **[Self-Remap-Code](https://github.com/arsium/Self-Remap-Code)** — placeholder-mapping technique (Win10 1803+ `NtMapViewOfSection`), no PEB required. Applied at two layers in this project:
  - `setup()` in `POC.c` — remaps the **loader itself** (its own `.text`) into a fresh section. Run from `mainCRTStartupC` if you want the running loader to look like generic VirtualAlloc'd memory instead of a loaded PE.
  - `REMAP_IMAGE_AS_SECTIONS` flag in `LoadPE` — same technique applied to the **loaded payload**, giving each PE section its own backing section with proper protections.

What this project adds:

- **NativeAOT support** (the hard part — see [NTDLL_INTERNALS_NOTES.md](NTDLL_INTERNALS_NOTES.md) for the deep-dive on why this is hard)
- **Pattern-resolved unexported ntdll internals** — calls Microsoft's own `LdrpHandleTlsData`, `LdrpInsertModuleToIndexLockHeld`, `RtlInsertInvertedFunctionTable` instead of reimplementing them with brittle heuristics
- **Per-build randomized hashing** — custom DJB2-variant with seed/multiplier/shift/salt regenerated on every build, defeats both static yara rules and signature databases of fixed hash values
- **Comprehensive reverse-engineering notes** documenting ntdll loader internals on Win10 19041 / Win11 24H2

---

## How it works

### The core trick: call ntdll's own functions

Most manual loaders either skip the harder integrations (RB-trees, TLS list, IFT) or reimplement them with hand-written walkers. Both approaches break on newer Windows builds:
- **Skipping** → `GetModuleHandleExW(FROM_ADDRESS)` returns NULL, NativeAOT crashes during init
- **Reimplementing** → ntdll's tree nodes are XOR-encoded with the anchor address (anti-exploit hardening); any manual walk corrupts the tree

This loader **pattern-scans ntdll's executable section** for three unexported function prologues:

| Function | RVA on Win10 19041 | Pattern | What it does for us |
|---|---|---|---|
| `LdrpInsertModuleToIndexLockHeld` | `0x14744` | 28-byte prologue (1 wildcard) | Atomically inserts into both RB-trees with correct XOR encoding |
| `LdrpHandleTlsData` | `0x47C24` | 28-byte prologue (1 wildcard) | Allocates TLS index, copies template, expands every live thread's TEB, registers in LdrpTlsList |
| `RtlInsertInvertedFunctionTable` | `0x108F0` | 30-byte prologue (4 wildcards) | Inserts into the IFT (which is what `GetModuleHandleExW(FROM_ADDRESS)` actually queries) |

We then **call these resolved function pointers directly**. ntdll does all the heavy lifting — proper locking (LdrpTlsLock, LdrpInvertedFunctionTableSRWLock), MRDATA flip, anti-exploit pointer encoding, all of it — because it's the same code path ntdll uses for genuinely loaded modules.

### Per-build randomized hashing

The loader resolves every ntdll symbol it needs by **hash** (no strings like `"NtAllocateVirtualMemory"` in `.rdata`). Originally we used canonical DJB2 (`hash*33 + c`, seed 5381). Problem: the algorithm is recognizable and the resulting hash constants are stable across builds — easy to signature.

Now the hash function is parameterised:

```c
hash = HASH_SEED
for c in name:
    hash = ((hash << HASH_SHIFT) + hash * HASH_MULT) ^ (c + HASH_SALT)
```

`tools/gen_hashes.py` picks fresh random values for all four parameters on every build, computes the per-name hash constants, and writes them to `hash_table.h`. CMake runs the generator before every compile. Two builds of the same source produce binaries with **completely different** hash literals and a different recurrence.

---

## Build

### Requirements

- MinGW-w64 GCC (tested with the toolchain bundled with CLion 2025.x)
- CMake ≥ 3.29
- Python 3 (for the hash generator)
- Windows 10 19041+ or Windows 11

### Building

```bash
cmake -B cmake-build-release-op -S . -DCMAKE_BUILD_TYPE=Release
cmake --build cmake-build-release-op
```

Output: `cmake-build-release-op/penumbra.exe`

### Build options

| Option | Default | What |
|---|---|---|
| `ROTATE_HASHES` | `ON` | Regenerate `hash_table.h` with fresh random parameters before every build |

To get a reproducible build (same hash values across rebuilds):

```bash
cmake -B build -S . -DROTATE_HASHES=OFF
python tools/gen_hashes.py --seed 0xDEADBEEF  # or any fixed seed
cmake --build build
```

---

## Usage

The loader currently embeds three test payloads as `unsigned char[]` arrays in `Example.h`:

- `DelayLoad` — a tiny classic DLL (`MyModule.dll`) that prints `Hello loader from dll !` from its `DllMain`
- `TestDLLNative` — a NativeAOT DLL that prints `Hello from NativeAOT DLL` from its `[ModuleInitializer]` (via the [`[UnmanagedCallersOnly(EntryPoint="DllMain")]`](https://github.com/dotnet/runtime/issues/66546) workaround pattern)
- `TestExeNative` — a NativeAOT EXE that prints `Hello from NativeAOT EXE` from its `wmain`

### Self-remapping the loader

Uncomment the `//setup((PVOID)base);` line at the top of `mainCRTStartupC` to invoke the self-remap before any loader work. See Origins → Self-Remap-Code above for what the technique does.

### Loading your own payloads

Replace the byte arrays in `Example.h` with your own PE bytes (any standard `bin2c`-style tool works). Then in `mainCRTStartupC` (bottom of `main.c`), use:

```c
// DLL with full ntdll integration:
LPVOID lpModule = LoadPE(YourDllBytes, LINK_TO_PEB_LDR, L"yourdll.dll");

// EXE that calls its entry point:
LPVOID lpModule = LoadPE(YourExeBytes,
                         CALL_ENTRY_POINT | LINK_TO_PEB_LDR,
                         L"yourexe.exe");
```

### LoadPE flags

| Flag | Purpose |
|---|---|
| `USE_NT_CREATE_SECTION_FOR_ALLOCATION` | Use `NtCreateSection`+`NtMapViewOfSection` instead of `NtAllocateVirtualMemory` |
| `CALL_ENTRY_POINT` | EXE only — invoke `wmain` after mapping (DLLs call DllMain automatically) |
| `LINK_TO_PEB_LDR` | Register in PEB lists + RB-trees + IFT + TLS list. Required for NativeAOT modules. |
| `WIPE_HEADERS_AFTER_ENTRY` | Zero IMAGE_DOS/NT headers after entry point returns (defeats memory-scan signatures) |
| `REMAP_IMAGE_AS_SECTIONS` | Win10 1803+ placeholder-mapping for per-section memory protection |

---

## Limitations / caveats

- **NativeAOT DLLs need an `[UnmanagedCallersOnly(EntryPoint="DllMain")]` export** as a workaround. .NET runtime explicitly does NOT run `[ModuleInitializer]` from real DllMain context (deadlock-prone). See [dotnet/runtime#66546](https://github.com/dotnet/runtime/issues/66546). This loader runs the workaround DllMain export via the standard `_DllMainCRTStartup` path.
- **No graceful runtime shutdown** — NativeAOT has no public API to terminate the runtime. Loader uses `NtTerminateProcess(NtCurrentProcess(), 0)` as the official exit path (equivalent to `ExitProcess`, minus per-DLL `DLL_PROCESS_DETACH` dispatch we don't need for synthetic modules). The runtime team explicitly designed this way; see NTDLL_INTERNALS_NOTES.md → "NativeAOT runtime shutdown — by-design absence of clean teardown".
- **`LdrpHashTable` not populated** — `GetModuleHandleW(L"name.dll")` by-name lookup falls back to a linear walk of `InLoadOrderModuleList`. Slower than the hash table path but correct. (Adding hash table support is a known TODO — see notes file.)
- **Windows-only, x64-only.** No ARM64, no WOW64.
- **Pattern stability** — verified across Win10 19041.x and Win11 24H2. If Microsoft significantly rewrites `LdrpHandleTlsData`, `LdrpInsertModuleToIndexLockHeld`, or `RtlInsertInvertedFunctionTable` in a future build, the patterns may need updating. The notes file documents the design principles.

---

## Documentation

The companion file [**NTDLL_INTERNALS_NOTES.md**](NTDLL_INTERNALS_NOTES.md) is a reverse-engineering deep-dive on the ntdll internals this loader touches — anti-exploit hardening, IFT layout, `LdrpHandleTlsData` internals, NativeAOT bootstrap chain, the cross-version pattern-drift case study, hash randomization scheme, and the editorial on why NativeAOT has no runtime shutdown API.

If you're going to extend this loader, **read the notes file first**.

---

## License

MIT. See LICENSE.

---

## Acknowledgments

- The [GH-Injector-Library](https://github.com/Broihon/GH-Injector-Library) project — their PDB-based approach to resolving `LdrpHandleTlsData` and friends inspired our pattern-scan equivalent.
- Binary Ninja's PDB symbol integration — made the reverse-engineering effort tractable.
- The .NET runtime team's [docs and issue replies](https://github.com/dotnet/runtime/issues/66546) on NativeAOT DLL initialization constraints.

---

## Status

Working as of Win10 19041.4522 and Win11 24H2. If a future Windows update breaks pattern matching, the diagnostic procedure is in NTDLL_INTERNALS_NOTES.md → "Cross-version pattern drift discovered".

Issues / PRs welcome.
