# pe-triage

Static triage of Windows PE files. Parses the format by hand — no `pefile`, no `lief`, no struct
libraries — and reports what it finds with evidence.

The interesting part isn't the tool. It's the false-positive log below: every rule that fires on a
system library, what caused it, and what I changed. That's the part nobody publishes.

## What it does

```
headers     machine, PE32 vs PE32+, entry point, image base, SizeOfImage, subsystem
sections    names, virtual/raw sizes, permissions from the characteristic bits, shellcode entropy
imports     the import directory walked properly: DLL names, function names, ordinals
exports     the export directory, which is what kills the worst false positive
rules       RWX, entry point outside code, overlapping sections, entropy, API combinations
```

Output is text or JSON, and the exit code is 0/1/2 so it can be used in a script.

```
python -m petriage suspicious.exe
python -m petriage --json --sections *.dll
```

## What it is not

A verdict engine. It does not say "malware" and it should not be trusted to. Import tables and
section flags are weak evidence on their own; what it can say is "this file has two sections claiming
the same address range", which is a fact about bytes and can be checked.

## The false-positive log

Four rules looked reasonable and were wrong. All four were found by running the tool against
`C:\Windows\System32`, which is the cheapest test set in the world and I should have started there.

**1. One suspicious API = suspicious. Wrong.**

The first version scored any import from a list of injection APIs. `kernel32.dll` scored **100/100,
"likely hostile"**, because it forwards the entire WinAPI and therefore imports every one of them.

```
before   score 100  likely hostile
         [HIGH] imports VirtualAllocEx
         [HIGH] imports WriteProcessMemory
         [HIGH] imports CreateRemoteThread
         ... 20 more
after    score 0    nothing found
```

Fixed by switching from single APIs to **combinations**. `VirtualAllocEx + WriteProcessMemory +
CreateRemoteThread` together is a technique. Any one of them alone is a function that exists.

**2. Combinations were still wrong, because forwarders import what they export.**

With combinations, `kernel32` still scored 100 — it exports `VirtualAllocEx` *and* imports it,
because that is what a forwarder does. Any library that wraps an API trips the rule for wrapping it.

Fixed by subtracting the export table from the import table before any rule runs. An API you export
is not evidence that you call it.

**3. `VirtualAlloc + VirtualProtect` is not suspicious.**

It fired on six of eighteen system binaries. Those two together are just a JIT or an allocator.

Demoted to `low`. It stays in because in combination with nothing else it is still worth one point,
but it should never be the thing that makes a file "worth a look".

**4. Reads near the end of a file returned empty.**

`_read(data, offset, 256)` returned `None` if fewer than 256 bytes remained, so every import name in
the last region of a file parsed as `""` and was silently dropped. Imports came back empty for every
file, which the synthetic tests caught immediately and the real-file tests would have caught if I had
written them first.

Fixed with a clamped C-string reader. Both of those — the last region and the clamped read — are
normal cases, not edge cases.

## Calibration

Nineteen binaries from `C:\Windows\System32`, scored by this tool. A heuristic has a noise floor and
this is mine.

| file | score | band |
|---|---|---|
| shell32.dll | 25 | worth a look |
| bcrypt.dll | 5 | noteworthy |
| comctl32.dll | 5 | noteworthy |
| ole32.dll | 5 | noteworthy |
| rpcrt4.dll | 5 | noteworthy |
| msvcrt.dll | 5 | noteworthy |
| kernel32.dll, ntdll.dll, user32.dll, advapi32.dll, gdi32.dll, wininet.dll, winhttp.dll, ws2_32.dll, setupapi.dll, notepad.exe, calc.exe, cmd.exe, svchost.exe | 0 | nothing found |

`shell32.dll` at 25 is the honest worst case: it imports `NtUnmapViewOfSection` and
`WriteProcessMemory`, which is the process-hollowing shape, because it wraps those functions for
other people to call. The rule is `medium`, not `high`, for exactly that reason.

`tests/test_heuristics.py` asserts every one of these stays at or below 25. If a rule starts firing
on system libraries, that test fails and names the file and the rule.

## Performance

400 DLLs from System32, 456 MB, one machine.

```
stage      p50      p95      p99     total
read        0.27ms   0.85ms   4.67ms    201ms
parse       0.25ms   0.81ms   3.28ms    170ms
analyse     4.45ms  47.11ms 395.29ms  10052ms
39 files/sec, 44.7 MB/s
```

Reading the format is 60x cheaper than running the rules over it. Parsing 400 files takes 170 ms and
the analysis takes 10 seconds, and profiling shows one function is 99% of that: section entropy.

Two things I tried and one of them was wrong.

**Sampling the section instead of reading all of it.** 64 KB strided gave an answer up to **1.58 bits
out** on a 272 KB `.rsrc` — a mostly-empty section with a small dense block samples as almost entirely
dense. 16% of sections moved by more than 0.1 bits. Rejected: it changes the answer, and the answer is
the whole point.

**Swapping the histogram loop for `collections.Counter`.** This made it *slower*. On 1 MB of 256
distinct byte values: `Counter` 18.3 ms, plain list increment 17.2 ms, identical result. Counter only
wins on sparse data. Reverted, and the number is in the docstring so nobody does it again.

What did help: caching the entropy on the section. It is read by the rule and by the CLI table, so it
was being computed twice per section.

```
python bench/run.py C:\Windows\System32 --limit 400
```

```


## Limitations

- **No disassembly.** An import table says what a binary *could* call, not what it does. Every
  import rule is a hint.
- **Packed binaries defeat it by design.** High entropy is reported, and then there is nothing else
  to look at. This is a triage tool, not an unpacker.
- **No signature checks.** No Authenticode, no hashes, no known-bad list.
- **No resources, no TLS callbacks, no relocations, no delay-load imports.** All of them are real
  signals and none are implemented.
- **The noise floor is 25 on system libraries.** That's in the table above rather than hidden.

## Tests

```
python -m pytest tests -q
49 passed, 1 skipped
```

Every test builds its own PE in memory, so a test changes exactly one field and the rule under test
is the only thing that can move. The skipped one is a system binary that isn't on every machine.

## Running

```
git clone ...
python -m pytest tests -q
python -m petriage C:\Windows\System32\kernel32.dll
```

Python 3.11+, no third-party dependencies. `pytest` only for the tests.

MIT.

