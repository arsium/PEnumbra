# NTDLL Internals — Reverse Engineering Notes

Reference build: **Windows 10 19041.4522** (Win10 21H2 LTSC).
Verified working on **Windows 11**.

All addresses are RVAs from `ntdll.dll` ImageBase `0x180000000` unless noted.

---

## Symbol naming conventions (with notable exceptions)

| Prefix | Convention | Examples | Exceptions |
|---|---|---|---|
| `Rtl*`  | Usually **exported** | `RtlAddFunctionTable`, `RtlAcquireSRWLockExclusive` | `RtlInsertInvertedFunctionTable` is **NOT exported** |
| `Rtlp*` | Internal (lowercase p) | `RtlpInsertInvertedFunctionTableEntry`, `RtlpxLookupFunctionTable` | — |
| `Ldr*`  | Usually exported | `LdrLoadDll`, `LdrLockLoaderLock` | — |
| `Ldrp*` | Internal | `LdrpHandleTlsData`, `LdrpInsertModuleToIndexLockHeld` | — |
| `Ki*`   | Kernel interface or data | `KiUserCallbackDispatcher` | `KiUserInvertedFunctionTable` is just the IFT data symbol, exported for diagnostics |
| `_$filt$N` suffix | MSVC-generated SEH filter expression | `LdrpHandleTlsData$filt$0` | — |

---

## Anti-exploit hardening in ntdll

### XOR-encoded RB-tree pointers
- `LdrpModuleBaseAddressIndex` (0x16D498 RVA) and `LdrpMappingInfoIndex` (0x16D4A8 RVA) are **NOT** standard `RTL_RB_TREE` structs.
- Each is just a single 8-byte `Root` pointer.
- Pointers (root + each node's children) can be XOR-encoded with the anchor's own address.
- XOR-encoding flag bytes at:
  - `0x16D4A0` → flag for `LdrpModuleBaseAddressIndex`
  - `0x16D4B0` → flag for `LdrpMappingInfoIndex`
- **Implication**: Walking these trees from outside ntdll WILL corrupt them unless decoding logic is mirrored. Always call ntdll's own functions.

### `.mrdata` section flipping
- Special read-only data section containing anti-exploit globals (IFT, trees, function pointers).
- `LdrProtectMrdata(0)` → flip RW.
- `LdrProtectMrdata(1)` → restore RO.
- Wraps `NtProtectVirtualMemory` internally.
- Required around any write to the IFT or tree anchors.

---

## Module → ImageBase lookup (`GetModuleHandleExW(FROM_ADDRESS)`)

Three distinct lookup paths exist on Win10/11:

1. **`RtlPcToFileHeader`** → uses Inverted Function Table (FAST PATH).
   This is what `kernelbase!BasepGetModuleHandleExW(FROM_ADDRESS)` calls.
2. **`LdrpFindLoadedDllByAddress`** → walks `LdrpModuleBaseAddressIndex` RB-tree.
   Requires holding `LdrpModuleDatatableLock` (at `0x16D260` RVA, SRW lock).
3. **`RtlpGetImageBaseViaQueryVirtualMemory`** → kernel `NtQueryVirtualMemory` query.
   The fallback when IFT lookup fails.

### `kernelbase!BasepGetModuleHandleExW` flow
```
if (flags & 4):  // FROM_ADDRESS
    result = RtlPcToFileHeader(addr, &out)
else:
    result = LdrGetDllHandle(name, &out)

if (result && !(flags & 2)):  // not PIN
    LdrAddRefDll(flags & 1, result)
```

### `RtlPcToFileHeader` returns **ImageBase**, NOT ExceptionDirectory
After confusing decompiler output, the raw assembly confirms:
```asm
movaps xmm0, [IFT.Entries[0]]    ; copy 16 bytes to local buffer
movups [rsp+0x20], xmm0
mov    rax, qword [rsp+0x28]      ; offset 8 = ImageBase field
mov    [rbx], rax                 ; *phModule = ImageBase
```

---

## Inverted Function Table (IFT) layout

### Header (16 bytes) at `KiUserInvertedFunctionTable` (`0x181500` RVA)
```c
struct {
    ULONG Count;       // +0x00
    ULONG MaxCount;    // +0x04  (typically 0x200 = 512)
    ULONG Counter;     // +0x08  (atomically incremented per insert)
    UCHAR Overflow;    // +0x0C  (set when table full)
    BYTE  _pad[3];
};
```

### Entries[] start at offset +0x10 (RVA `0x181510`)
Each entry is **24 bytes**:
```c
struct {
    PRUNTIME_FUNCTION ExceptionDirectory;  // +0x00 (8)
    PVOID             ImageBase;            // +0x08 (8)  ← RtlPcToFileHeader returns this
    ULONG             ImageSize;            // +0x10 (4)
    ULONG             ExceptionDirectorySize;// +0x14 (4)
};
```
Sorted by `ImageBase` ascending. Binary search lookup with stride `idx * 3 * 8 = idx * 24`.

### Overflow behavior
When `Count == MaxCount`, `RtlpInsertInvertedFunctionTableEntry` sets byte `0x18018150C = 1` and silently fails. Future loaders need to check this for many-module scenarios.

---

## The bootstrap state machine

`LdrInitState` at `0x16D198` RVA:

| Value | Meaning |
|---|---|
| 0 | Uninitialized |
| 1 | Loader initializing |
| 2 | (transition) |
| 3 | Post-snap (fully ready) |

`RtlpxLookupFunctionTable` actively checks this — if not 3, it takes the kernel-fallback path (`RtlpGetImageBaseViaQueryVirtualMemory`) instead of trusting the IFT.

---

## TLS array layout (per-thread, in heap)

Critical discovery: `TEB->ThreadLocalStoragePointer` does NOT point to the start of the heap allocation — it points to **offset +0x10** into the allocation. The first 16 bytes are a **header** that `LdrpFreeTls` reads on thread cleanup.

```
heap allocation start  → +0x00  Count (DWORD)
                       → +0x04  reserved/padding
                       → +0x08  reserved (8 bytes)
                       → +0x10  Entries[0]  ←──  TEB->ThreadLocalStoragePointer
                       → +0x18  Entries[1]
                       → ...    Entries[Count-1]
```

### Per-slot value format
Each `Entries[i]` is a pointer to a **TLS data block**, and the block was allocated via `RtlAllocateHeap` with a small offset trick:
```
slot[-8] = original heap allocation start (the value passed to RtlFreeHeap)
slot[0..size] = actual TLS data the module reads/writes
```
This lets `LdrpFreeTls` recover the heap pointer for `RtlFreeHeap` without storing a separate allocation table.

### What `LdrpFreeTls` does on thread exit
```asm
mov rbx, [TEB + 0x58]    ; rbx = TEB->ThreadLocalStoragePointer
test rbx, rbx; jz return
cmp rbx, [TEB + 0x58]    ; if pointing at itself (sentinel), skip
je return
lea rdi, [rbx - 0x10]    ; rdi = allocation start (header)
cmp dword [rdi], 0       ;     ← CRASHES HERE if -0x10 isn't valid memory
mov esi, dword [rdi]     ; count
.loop:
  mov r8, [rbx]          ; entry value
  test r8, r8; jz skip
  mov r8, [r8 - 8]       ; recover heap pointer via slot[-8] trick
  RtlFreeHeap(ProcessHeap, 0, r8)
.skip: add rbx, 8
       sub rsi, 1; jne .loop
RtlFreeHeap(ProcessHeap, 0, rdi)  ; free the array itself
```

### Critical implication for manual loaders
- **Do NOT** set `TEB->ThreadLocalStoragePointer` to a raw `RtlAllocateHeap` / `NtAllocateVirtualMemory` block. There MUST be 16 bytes of valid memory before it where the count DWORD lives.
- **Do NOT** double-init TLS by both manually allocating and then calling `LdrpHandleTlsData` — `LdrpHandleTlsData` might leave your malformed pointer in place if it sees the index already assigned.
- The hand-rolled fallback in our loader is BROKEN — only safe to use when no thread will ever exit normally (e.g., a process that always `ExitProcess` instead of returning). Use `LdrpHandleTlsData` whenever possible.

### Where threads exit normally vs forcefully
- **Process exit via `ExitProcess`** → forceful, no per-thread cleanup, malformed TLS array doesn't matter
- **Thread exit via return from start routine OR `NtTerminateThread`** → `LdrShutdownThread` runs → `LdrpFreeTls` runs → crashes if array malformed
- **NativeAOT EXE bootstrap** → typically reaches `exit()` → ExitProcess path → no per-thread cleanup
- **NativeAOT DLL bootstrap** → creates GC worker threads → those threads eventually exit cleanly via `LdrShutdownThread` → crash if any module's TLS array is malformed in the worker's TEB

This is why our loader worked for the EXE test but crashed for the DLL test until we added the "skip InitializeTlsData when LdrpHandleTlsData will run" guard.

---

## `LdrpHandleTlsData` — more complex than expected

Internal flow (not just "alloc slot + insert"):

1. Calls `RtlpImageDirectoryEntryToDataEx(image, TRUE, IMAGE_DIRECTORY_ENTRY_TLS, ...)` to find the TLS directory.
2. Acquires `LdrpTlsLock` (custom SRW at `0x16D388` RVA).
3. Allocates per-thread heap blocks for **EVERY** live thread via `RtlAllocateHeap` with tag `NtdllBaseTag + 0xC0000`.
4. For each thread, expands the `TEB->ThreadLocalStoragePointer` array (uses `LdrpGetNewTlsVector`).
5. Atomically swaps the new vector into each thread's TEB.
6. If anything fails partway, calls `NtSetInformationProcess(ProcessClass=0x23, ...)` for some kind of TLS roll-back signaling.
7. Maintains `LdrpPotentialTlsLeaks` counter for partial-failure cases.
8. Registers entry in `LdrpTlsList` so future threads auto-get TLS via `LdrpInitializeThread`.

**Key insight**: Once you call this for your module, ALL future threads (GC, finalizer, threadpool, anything created via `NtCreateThreadEx`) automatically get TLS — no per-thread setup needed.

---

## Custom SRW lock implementation

`LdrpInvertedFunctionTableSRWLock` (at `0x16D500` RVA) does NOT use standard SRW lock primitives. Look at code around `RtlpxLookupFunctionTable+0x100`:

- **Phase 1**: Spin using `RDTSC + monitorx/mwaitx` (low-power CPU instructions). Reads `SRWLockSpinCycleCount` at `0x16AFC0` RVA to bound the spin.
- **Phase 2**: After spin budget exhausted, falls back to `NtWaitForAlertByThreadId`.
- **Deadlock detection**: Calls `RtlpWaitCouldDeadlock` → on deadlock detect, fires `NtTerminateProcess(0xC000004B)`.

Same pattern in `LdrpTlsLock` and other internal critical sections. Custom implementation is more aggressive than standard SRW for very low-contention low-latency cases.

---

## NativeAOT bootstrap path (for hosting reference)

For an x64 NativeAOT EXE produced by .NET 9 publish:

```
wmainCRTStartup
  → __security_init_cookie
  → __scrt_common_main_seh
      → _initterm_e(__xi_a, __xi_z)     [C++ static initializers, error-aware]
      → _initterm(__xc_a, __xc_z)       [C++ static initializers]
      → wmain(argc, argv)
          → RhInitialize(0)
              → PalInit
              → GetModuleHandleW("ntdll.dll")
              → atexit(OnProcessExit)
              → InitializeInterfaceDispatch
              → PalGetModuleHandleFromPointer(RhInitialize)   ← needs our module
              → RuntimeInstance::Initialize
              → AddVectoredExceptionHandler(1, RhpVectoredExceptionHandler)
              → InitializeGC
          → PalGetModuleHandleFromPointer(StartupCodeMain)    ← needs our module
          → RhRegisterOSModule(pModule, ...)                  ← if pModule==NULL, crash here
          → InitializeModules(pModule, ...)
          → StartupCodeMain(argc, argv, ...)
              → calls Program::Main
      → j_exit(_Except)   [only if __scrt_is_managed_app() == 0]
```

### Critical handles read at runtime
- **GC alloc context**: `TEB->ThreadLocalStoragePointer[_tls_index] + 0x30` — read by `RhpNewFast`.
- **VEH is registered AFTER first `PalGetModuleHandleFromPointer` call** — so during early bootstrap, no managed exception handler is active.

### EXE entry point calling convention
Windows passes EXE entry points with a non-standard register setup (probably historical):
- `RCX = PEB pointer`
- `RDX = entry point address`
- `R8  = PEB pointer` (yes, same as RCX)
- `R9  = entry point address` (yes, same as RDX)

For DLLs, the standard `DllMain(hinst, reason, reserved)` convention applies.

---

## LDR_DATA_TABLE_ENTRY filtering (in `LdrpFindLoadedDllByAddress`)

When walking the BaseAddressIndex tree for a match, ntdll skips entries where either:
1. `DdagNode->LoadCount == 0xFFFFFFFF` (module marked for unload)
2. `entry->Flags & 0x20` is set (`ProcessStaticImport` bit)

**Implication for stealth loaders**: Setting either flag on a manually loaded module makes it INVISIBLE to the FROM_ADDRESS lookup path, while still being visible to enumeration (`Module32First`, PEB list walks). Could be useful for selective visibility.

---

## LDR_DATA_TABLE_ENTRY layout (Win10 19041, x64)

Validated offsets — used by our loader:

| Offset | Field | Size |
|---|---|---|
| `0x00` | `InLoadOrderLinks` (LIST_ENTRY) | 16 |
| `0x10` | `InMemoryOrderLinks` (LIST_ENTRY) | 16 |
| `0x20` | `InInitializationOrderLinks` (LIST_ENTRY) | 16 |
| `0x30` | `DllBase` | 8 |
| `0x38` | `EntryPoint` | 8 |
| `0x40` | `SizeOfImage` | 4 |
| `0x48` | `FullDllName` (UNICODE_STRING) | 16 |
| `0x58` | `BaseDllName` (UNICODE_STRING) | 16 |
| `0x68` | `Flags` union (bitfields) | 4 |
| `0x6C` | `ObsoleteLoadCount` | 2 |
| `0x6E` | `TlsIndex` | 2 |
| `0x70` | `HashLinks` | 16 |
| `0x80` | `TimeDateStamp` | 4 |
| `0x88` | `EntryPointActivationContext` | 8 |
| `0x90` | `Lock` | 8 |
| `0x98` | `DdagNode` | 8 |
| `0xA0` | `NodeModuleLink` | 16 |
| `0xB0` | `LoadContext` | 8 |
| `0xB8` | `ParentDllBase` | 8 |
| `0xC0` | `SwitchBackContext` | 8 |
| `0xC8` | `BaseAddressIndexNode` (RTL_BALANCED_NODE) | 24 |
| `0xE0` | `MappingInfoIndexNode` (RTL_BALANCED_NODE) | 24 |
| `0xF8` | `OriginalBase` | 8 |
| `0x100` | `LoadTime` | 8 |
| `0x108` | `BaseNameHashValue` | 4 |
| `0x10C` | `LoadReason` | 4 |
| `0x110` | `ImplicitPathOptions` | 4 |
| `0x114` | `ReferenceCount` | 4 |
| `0x118` | `DependentLoadFlags` | 4 |
| `0x11C` | `SigningLevel` | 1 |
| `0x120` | `CheckSum` | 4 |
| `0x128` | `ActivePatchImageBase` | 8 |
| `0x130` | `HotPatchState` | 4 |

### Flags bitfield (low 32 bits at offset `0x68`)

| Bit | Name | Set by us? |
|---|---|---|
| 0 | PackagedBinary | no |
| 1 | MarkedForRemoval | no |
| 2 | ImageDll | yes (for DLL) |
| 3 | LoadNotificationsSent | yes |
| 4 | TelemetryEntryProcessed | no |
| 5 | ProcessStaticImport | no (filtering skip if set) |
| 6 | InLegacyLists | yes |
| 7 | InIndexes | yes (also re-set by `LdrpInsertModuleToIndexLockHeld`) |
| 8 | ShimDll | no |
| 9 | InExceptionTable | yes |
| 13 | LoadConfigProcessed | yes |
| 14 | EntryProcessed | yes |
| 18 | ProcessAttachCalled | yes |

---

## Pattern-resolved unexported functions used by our loader

| Function | RVA (build 19041) | Pattern | Wildcards |
|---|---|---|---|
| `LdrpHandleTlsData` | `0x47C24` | 28-byte prologue | 0 |
| `LdrpInsertModuleToIndexLockHeld` | `0x14744` | 28-byte prologue ending with `mov [rcx+0x80], r9d` | 4 (RIP-rel LEA) |
| `RtlInsertInvertedFunctionTable` | `0x108F0` | 30-byte prologue ending with `call RtlCaptureImageExceptionValues` | 4 (RIP-rel call) |

### Why pattern scan instead of PDB
PDB-based resolution (used by GH Injector) requires `dbghelp.dll`, network access, and PDB caching — too heavy and too noisy for a freestanding loader. The prologue patterns rely on compiler-generated register-save/stack-frame sequences that have been byte-stable across Win10 1607+ → Win11 24H2.

### Cross-version pattern drift discovered

Originally the `LdrpHandleTlsData` pattern had no wildcards in its prologue. On Win11 (24H2 build tested), the compiler emitted `push r13` instead of `push r12` for the first saved register, breaking the no-wildcard pattern. Single-byte fix: wildcard the register byte that follows the `0x41` REX.B prefix (offset 16 in the pattern).

Lesson: **callee-saved register selection can drift between Microsoft compiler versions even when the function's logic is identical**. When designing prologue patterns, treat any `push rXX` instruction's register byte as potentially variable — only the REX prefix (0x41) and the stack-frame `sub rsp` are reliable anchors.

Patterns now use:
- 3-byte home-space saves at exact stack offsets (`mov [rsp+10/18/20], rbx/rsi/rdi`) — highly distinctive prefix
- Wildcarded register bytes for callee-saves
- Fixed `sub rsp, IMM32` as the closing anchor

This combination has matched cleanly on every Win10 19041 → Win11 24H2 build tested.

---

## TODOs / Areas for future loader work

### LdrpHashTable (by-name lookup)
We never populated it. `GetModuleHandleW("Name.dll")` (by-name) walks this table. `LdrpInsertDataTableEntry` at RVA `0x14620` does the work, but it ALSO inserts into `InMemoryOrderModuleList` — would double-insert with our manual `Manual_InsertTailList`. To use it cleanly, we'd need to extract just the hash insertion portion (or skip our manual InMemoryOrder list insert and let `LdrpInsertDataTableEntry` do both).

### LdrpInsertModuleToIndex (lock-acquiring variant)
At RVA `0x7FE50` — wraps `LdrpInsertModuleToIndexLockHeld` with `LdrpModuleDatatableLock` SRW (at `0x16D260`). We currently hold loader lock when we call LockHeld directly. That's OK for the immediate insertion but races against concurrent tree queries. Switching to the lock-acquiring version is safer.

### Multi-module IFT cap
`IFT.MaxCount` is typically 512. Loading many modules will eventually overflow → silent insertion failure. A loader supporting many payloads would need to handle this case (probably abort and tell the user, or implement a side-channel).

### Selective visibility via flag manipulation
Setting `Flags.ProcessStaticImport` (bit 5) or `DdagNode.LoadCount = -1` makes our module invisible to `LdrpFindLoadedDllByAddress` while keeping it in enumeration lists. Could enable "ghost mappings" visible to some queries but not others.

### Hash table for by-name lookup (already mentioned, here's the concrete approach)
The hash bucket count is 32. Bucket index = `BaseNameHashValue & 31`. Each bucket head is a `LIST_ENTRY` at `LdrpHashTable[bucket_idx]`. We compute hash with `h = h * 0x1003F + lowercase(c)` over the wide name. To insert: `Manual_InsertTailList(bucketHead, &entry->HashLinks)`.

### Direct write to existing IFT entry vs RtlInsertInvertedFunctionTable
For modules already in the IFT, direct write is faster but needs MRDATA RW flip + the SRW lock. Currently we just call the ntdll function — clean but pays the function-call cost. Not a concern unless loading many modules in a tight loop.

---

## NativeAOT runtime shutdown — by-design absence of clean teardown

Confirmed by reverse engineering Microsoft.DotNet.ILCompiler 9.0 output (TestDLLNative.dll built with `<PublishAot>true</PublishAot>`):

### There is no public/internal "stop the runtime" API

All shutdown-adjacent symbols are partial cleanup helpers that ASSUME the OS will eventually call `ExitProcess`:

| Symbol | What it does | DLL-mode useful? |
|---|---|---|
| `OnProcessExit` (registered via `atexit()` in `RhInitialize`) | DLL mode: returns immediately (`g_safeToShutdownTracing == 0`). EXE mode: tail-jumps to `DiagnosticServer_Initialize` which in our build is `xor eax,eax; ret`. | No — no-op |
| `RuntimeThreadShutdown` (registered via `RhSetThreadExitCallback`) | Detaches the CURRENT thread from `ThreadStore` (calls `Thread::Detach` + `Thread::Destroy`). | Only for thread cleanup, not runtime teardown |
| `ThreadStore::Destroy` | Frees the `ThreadStore` object (`CrstStatic::Destroy` + `operator delete`). | No — finalizer thread holds Thread* and would AV on next iteration |
| `ThreadStore::SuspendAllThreads` | Sets `RhpTrapThreads \|= 2`, hijacks each thread's return address to a safepoint. | Designed for GC stop-the-world, not termination — threads are expected to resume |
| No `RhShutdown` / `RhpShutdown` / `RhTerminateRuntime` | — | Doesn't exist |

### The finalizer thread loop has no exit condition

The finalizer thread enters `S_P_CoreLib_System_Runtime___Finalizer__ProcessFinalizers` which is declared `noreturn`:

```c
S_P_CoreLib_System_Threading_Thread__InitializeComForFinalizerThread(...);

while (true) {
    rax = RhpWaitForFinalizerRequest();
    if (rax == 0) {
        RhpCollect(0, 2, 1);           // forced GC
        fcount = DrainQueue();         // finalize objects
        RhpSignalFinalizationComplete(fcount, ...);
    }
    // No break, no return, no escape sentinel — infinite loop
}
```

`RhpWaitForFinalizerRequest` waits on `g_FinalizerEvent` (auto-reset) + `g_lowMemoryNotification`. Return values are 0 (work signaled), 1 (low memory), `0x102` (timeout). NONE map to "exit" — every path either does work or loops again.

### Why Microsoft designed it this way

From `https://github.com/dotnet/runtime/issues/66546` and runtime team comments:
- Once initialized, the runtime is expected to live for the process's lifetime
- Clean teardown is complex (abort all managed threads safely, flush finalizers, suspend GC, free heap, unregister callbacks)
- Every additional cleanup path = new deadlock surface
- OS cleans up everything on process termination anyway

### Implications for manual loaders

When you embed a NativeAOT module (DLL or EXE) in a freestanding host:
- **Don't try to "unload" it** — the runtime objects can't be safely freed
- **Don't expect `return` from your main thread to terminate the process** — finalizer thread keeps it alive
- **Use `NtTerminateProcess(NtCurrentProcess(), 0)` for clean exit** — equivalent to `ExitProcess` minus per-DLL `DLL_PROCESS_DETACH` dispatch (which doesn't matter for synthetic loaded modules)
- **For EXE-style hosting**, the NativeAOT EXE's `wmain` eventually calls `exit()` → `ExitProcess` automatically
- **For DLL-style hosting**, you MUST terminate explicitly

### Per-thread cleanup (if you care)

If for some reason you want to cleanly detach the loader thread BEFORE process termination (e.g. to avoid a finalizer touching dangling thread-local state), you could pattern-resolve and call `RuntimeThreadShutdown` once on the loader thread. But this is cosmetic — the OS doesn't care, and `NtTerminateProcess` makes it moot.

### Editorial: why this is actually defensible (even though it feels wrong)

This shutdown story SEEMS terrible at first glance, but the design reasoning checks out:

- **CoreCLR/.NET Framework historically had `AppDomain.Unload` style APIs** — every one of them was a deadlock factory. AppDomain.Unload was such a chronic source of bugs that .NET Core removed it entirely.
- **The runtime touches everything**: GC, finalizers, threadpool, COM, native callbacks, P/Invoke marshalling shims, exception state. Cleanly stopping ANY one of them requires the others to cooperate. They don't.
- **Finalizers run arbitrary user code**. If a finalizer touches a disposed runtime, you crash. If you wait for them to drain, a single buggy finalizer (`while(true);` in user code) hangs forever.
- **The OS already does perfect, fast cleanup on process exit** — VAD teardown, handle table cleanup, kernel object refcount drops. Why reinvent that buggily?

So the runtime team took the lazy-but-correct path: **"The process IS the runtime's lifetime. Just call ExitProcess and let the OS do it."**

The end-user experience is jarring ("how do I shut down?" → "kill the process LMAO"), but the alternative would be an `RhShutdown` API that works 90% of the time and silently deadlocks the other 10% — and they decided that's worse than no API at all.

Same energy as several other Windows / runtime design choices:
- `LoadLibrary`/`FreeLibrary` refcount that almost works but races if anything threaded happens
- COM "release everything in reverse order or leak" with no enforcement
- WinAPI hot-key registration with no symmetric unregister-on-process-exit guarantee

The takeaway: **`NtTerminateProcess` for manually-loaded NativeAOT modules is not a hack, it's the documented contract**. Just dressed up in OS terminology instead of runtime terminology.

---

## Per-build randomized hash table

The loader resolves every ntdll/Rtl/Ldr import by **hash** instead of name, both to defeat static-string-scan tools and to keep the binary's `.rdata` clean of strings like `"NtAllocateVirtualMemory"`.

Originally we used canonical DJB2 (`hash = hash*33 + c`, seed `5381`). This has two problems:
1. **Recognizable algorithm** — anyone who's seen one shellcode loader has seen DJB2. yara rules look for the constants 5381, 33, and the shift-and-add recurrence.
2. **Constant hash values** — `HASH_NtAllocateVirtualMemory == 0x6793C34C` is the same in every binary built from the same source. EDR signature databases can match by hash value alone.

### Current scheme (parameterised + per-build random)

Algorithm in main.c and tools/gen_hashes.py (must match exactly):

```
hash = HASH_SEED
for c in name:
    hash = ((hash << HASH_SHIFT) + hash * HASH_MULT) ^ (c + HASH_SALT)
return hash & 0xFFFFFFFF
```

All four parameters (`HASH_SEED`, `HASH_MULT`, `HASH_SHIFT`, `HASH_SALT`) are randomised per build by `tools/gen_hashes.py` and written into `hash_table.h` together with the per-name `HASH_*` constants. The runtime `DjbHash()` in main.c reads these same macros so they stay synchronised.

### What this defeats

- **Static yara rules** that scan for canonical DJB2 constants (5381, 33, the shift-and-add pattern). Our recurrence has a per-build multiplier (small odd value in {3,5,…,59}), a per-build shift in [3,6], an XOR with a per-build salt, and a per-build seed — no two builds share a single literal.
- **Hash-value signatures** that match e.g. `0x6793C34C` for `NtAllocateVirtualMemory`. Every build produces a different value for every name. There's no static literal you can yara on.
- **Algorithm-recognition tooling** that derives DJB2 from observed `hash << 5` + `hash` patterns. Our recurrence mixes shift-and-add WITH multiplication and an XOR — doesn't match any well-known reference algorithm.

### What it does NOT defeat

- A reverse engineer who reads `DjbHash` in your binary CAN derive the algorithm and parameters (they're literal in the code). They'd then compute hashes for known symbols and identify which calls resolve what.
- Dynamic analysis tools that hook `LdrLoadDll` / `GetProcAddress` calls catch resolution at runtime regardless of hash scheme.

For better algorithmic obfuscation, see "TODOs" — could move hashing into a generated helper function with control-flow flattening, or compute hashes from XOR'd encrypted byte arrays.

### How to use

Default (random every build):
```
cmake -B cmake-build-release-op -S .
cmake --build cmake-build-release-op
```
CMake's `rotate_hashes` target runs `gen_hashes.py` before each compile.

Reproducible build (e.g. for debugging a specific hash value):
```
cmake -B build -S . -DROTATE_HASHES=OFF
python tools/gen_hashes.py --seed 0xDEADBEEF
cmake --build build
```

Manual rotation outside CMake:
```
python tools/gen_hashes.py             # random parameters
python tools/gen_hashes.py --seed 42   # deterministic
```

### File responsibilities

- `tools/gen_hashes.py` — picks parameters, computes hashes, writes header
- `hash_table.h` — auto-generated, contains all `HASH_*` macros + `HASH_SEED/MULT/SHIFT/SALT`
- `main.c` — includes hash_table.h, defines `DjbHash()` using the same parameters
- `CMakeLists.txt` — wires `rotate_hashes` custom target before `minimal_pe`

To add a new ntdll symbol to resolve by hash:
1. Add the name to `DEFAULT_NAMES` in `tools/gen_hashes.py`
2. Rebuild — CMake regenerates hash_table.h with the new symbol
3. Reference it in main.c as `GetProcedureAddressNt(cache, HASH_YourName)`

---

## Tool tips from this session

- **Binary Ninja MCP** has comprehensive instrumented tools (decompile, xrefs, disassembly, hexdump, list_exports). Indispensable for this work.
- **IDA Pro MCP** at the time of this work only exposed `list_instances` / `select_instance` — not function-level tools. Useful as a second opinion via human in IDA, but not directly scriptable through MCP.
- For ntdll symbol resolution, Binary Ninja with PDB symbol server configured was the killer feature — let me name `LdrpModuleBaseAddressIndex` (a data symbol) right away without having to find it via xrefs.
- **Verify exports the right way**: BN's `list_exports` includes PDB-resolved internal symbols. To check actual export table membership, parse the PE's export directory directly. A 30-line PowerShell script suffices.

---

## Investigation breadcrumb for future reference

Path that led to the working solution:

1. Started with `LdrpInsertBaseAddressNode` heuristic → failed silently because XOR-encoded tree pointers.
2. Found `LdrpInsertModuleToIndexLockHeld` — correct way to insert into RB-tree. Worked but `GetModuleHandleExW(FROM_ADDRESS)` still returned NULL.
3. Traced `RtlPcToFileHeader` → realized it uses the IFT, not the RB-tree.
4. Found `RtlInsertInvertedFunctionTable` — official insert function. Pattern-scanned, called directly, problem solved.

The key insight: **on Windows, address-based module lookup goes through the IFT, not the RB-tree.** The RB-tree is for handle-based and address-range queries from internal ntdll paths. Anyone implementing a manual loader for NativeAOT or similar AOT runtimes MUST register in the IFT.
