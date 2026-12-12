# pe-triage

Static triage of Windows PE files in Python. Parses the format by hand: no `pefile`, no `lief`. Prints what it found with the evidence next to it.

Most of the work went into the false-positive log below. Five rules looked fine and were wrong, and the scores are only worth reading once you know how they got there.

## What it does

```
headers     machine, PE32 vs PE32+, entry point, image base, SizeOfImage, subsystem
sections    names, virtual/raw sizes, permissions from the characteristic bits, entropy
imports     import directory walked properly: DLL names, function names, ordinals
exports     export directory. Removing it from the import side killed the worst false positive
rules       RWX, entry point outside code, overlapping sections, entropy, API combinations
```

```
python -m petriage suspicious.exe
python -m petriage --json --sections *.dll
```

Exit codes 0, 1 and 2, so it drops into a script without parsing text.

## What it isn't

Not a verdict engine. It won't say "malware" and you shouldn't let it. Import tables are weak evidence. What it can tell you is that two sections claim the same address range, which is a fact about bytes and you can check it yourself in ten seconds.

## False positives

All five turned up the same way: running it over `C:\Windows\System32` and looking at what came back.

**Scoring single imports.** The first version scored any import from a list: `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, that family. They show up in every injection writeup, so it felt like a reasonable proxy. `kernel32.dll` scored 100/100, likely hostile. Of course it did: it forwards the WinAPI, so it imports every one of them, and so does anything linked against it.

```
before   kernel32.dll   score 100  likely hostile
         [HIGH] imports VirtualAllocEx
         [HIGH] imports WriteProcessMemory
         [HIGH] imports CreateRemoteThread
         ... 20 more

after    kernel32.dll   score 0    nothing found
```

Switched to combinations. `VirtualAllocEx` alone means nothing; `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` together is a technique. Still only a hint, since an import is what a binary *could* call.

Combinations still flagged `kernel32`, because it exports `VirtualAllocEx` and imports it too. A forwarder re-exports the function from somewhere else, so the import is the forwarding, not the calling. Subtracting the export table from the import table before any rule runs fixed it. That one line is the difference between a tool that flags Windows and one that doesn't. It costs a false negative, which is noted in the TODO in `_check_imports`.

**VirtualAlloc + VirtualProtect.** Fired on six of eighteen system binaries. Those two together are a JIT or any allocator. Demoted to `low`.

**Reads near the end of a file returned empty.** `_read(data, offset, 256)` returned `None` when fewer than 256 bytes remained, so import names in the tail of the file parsed as `""` and got dropped. Imports came back empty for every file, and the tool reported "no import directory entries at all" on binaries with a thousand imports. The synthetic tests caught it; real-file tests would have caught it sooner. Fixed with a clamped C-string reader.

**A bad test.** My "clean binary" test used two imports and tripped the "few imports for an executable" rule. The rule was right, the test was wrong. Changed the test.

## Calibration

Nineteen binaries from `C:\Windows\System32`, scored as-is.

| file | score |
|---|---|
| shell32.dll | 25 |
| bcrypt.dll, comctl32.dll, ole32.dll, rpcrt4.dll, msvcrt.dll | 5 |
| kernel32.dll, ntdll.dll, user32.dll, advapi32.dll, gdi32.dll, wininet.dll, winhttp.dll, ws2_32.dll, setupapi.dll, notepad.exe, calc.exe, cmd.exe, svchost.exe | 0 |

Thirteen of nineteen come back clean. `shell32.dll` at 25 is 15 for the hollowing shape, 5 for `VirtualAlloc`/`VirtualProtect` and 5 for `VirtualAlloc`/`WriteProcessMemory`, all three imported because it wraps them for other callers.

The 5-point ones on `bcrypt.dll` and `rpcrt4.dll` I haven't chased. Both allocate executable memory somewhere. I didn't add an exclusion I can't explain.

A test asserts nothing in that list goes above 25, so a rule that starts firing on system libraries fails the suite and names the file and rule.

## Performance

400 DLLs from System32, 456 MB.

```
stage      p50      p95      p99     total
read        0.27ms   0.85ms   4.67ms    201ms
parse       0.25ms   0.81ms   3.28ms    170ms
analyse     4.45ms  47.11ms 395.29ms  10052ms
39 files/sec, 44.7 MB/s
```

Parsing 400 files takes 170 ms, analysis takes ten seconds. Section entropy is 99% of the analysis.

Tried sampling 64 KB per section instead of reading all of it. On a 272 KB `.rsrc` it was off by up to 1.58 bits: mostly empty section with one dense block samples as dense. 16% of sections moved by more than 0.1 bits. Rejected.

Tried `collections.Counter` for the histogram, assuming C would be faster than the byte loop. It isn't:

```
1 MB, 256 distinct byte values
per-byte loop   17.2 ms
Counter         18.3 ms
same answer
```

Reverted. The number is in the docstring so I don't try it again in six months.

What did help was caching entropy per section, since the rule and the CLI table were computing it twice.

## Limitations

**No disassembly.** An import table tells you what a binary could call, not what it calls or whether that code is reachable. Every import rule here is a hint. Getting past that needs a disassembler, which is a different project.

**Packed binaries.** A packed sample gets one finding (high entropy) and then there's nothing to look at: imports gone, entry point a stub, section names scrambled. That's what a packer is for. If that's what you have, this tool has told you the one thing it can and you need a sandbox.

**`.rsrc` entropy is one number for the whole section.** Resource sections are mostly padding with a few dense blocks, so the average hides the dense block. There's an `xfail` test for this and it isn't fixed. Per-region entropy would take a few hours.

**Delay-load imports and TLS callbacks aren't parsed.** Delay-load is data directory 13, TLS callbacks are directory 9 (they run before the entry point and are a standard hook point). Both marked TODO.

**No Authenticode.** No signature checks, no publisher, no hash lookups, no known-bad list.

**`SizeOfImage`** is compared against the raw section end instead of the aligned one, so a legitimate image can look wrong and trip the rule as `medium`. Didn't happen on System32, but I don't trust that it holds elsewhere.

**Calibration is 19 files on one machine and one Windows build,** picked by typing names I recognised. Treat 25 as "roughly this".

## Tests

```
python -m pytest tests -q
49 passed, 1 skipped, 2 xfailed
```

Each test builds its own PE in memory and changes one field, so a failure names the rule. The two xfails are the `.rsrc` entropy case and delay-load. The skipped test needs a specific system binary that isn't on every machine.

Packed-binary detection has no test because I don't have a packed sample. If you have one, `high_entropy_section` is the rule that wants it.

## Running

```
python -m pytest tests -q
python -m petriage C:\Windows\System32\kernel32.dll
python bench/run.py C:\Windows\System32 --limit 400
```

Python 3.11 or newer. No third-party dependencies; pytest for the tests.

MIT.
