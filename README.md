# pe-triage

Static triage of Windows PE files. Parses the format by hand. No `pefile`, no `lief`. Reports what it finds
with evidence attached.

The rules are not the interesting part. The false-positive log is: every rule that fired on a system
library, what I got wrong, and what changed. Five of them. That's the section to read if you're
deciding whether to trust the scores.

## What it does

```
headers     machine, PE32 vs PE32+, entry point, image base, SizeOfImage, subsystem
sections    names, virtual/raw sizes, permissions from the characteristic bits, entropy
imports     the import directory walked properly: DLL names, function names, ordinals
exports     the export directory, which turns out to be what kills the worst false positive
rules       RWX, entry point outside code, overlapping sections, entropy, API combinations
```

```
python -m petriage suspicious.exe
python -m petriage --json --sections *.dll
```

Exit code is 0, 1 or 2, so it drops into a script without parsing text.

## What it isn't

Not a verdict engine. It won't say "malware" and you shouldn't let it. Import tables are weak
evidence. What it can tell you is that two sections claim the same address range, which is a fact
about bytes and you can check it yourself in ten seconds.

## The false-positive log

Five rules looked reasonable and were wrong. Every one of them was found the same way, which is
embarrassing in retrospect because it's the cheapest test set in the world: run it on
`C:\Windows\System32` and see what comes back.

**One suspicious API meant suspicious.** The first version scored any import from a list. 
`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, that family, because those are the
functions you see in an injection writeup and it felt like a reasonable proxy for "does injection".
`kernel32.dll` scored 100/100, likely hostile. Of course it did. It forwards the WinAPI, so it imports
every single one of them, and so does anything that links against it, which is everything.

```
before   kernel32.dll   score 100  likely hostile
         [HIGH] imports VirtualAllocEx
         [HIGH] imports WriteProcessMemory
         [HIGH] imports CreateRemoteThread
         ... 20 more

after    kernel32.dll   score 0    nothing found
```

The fix was combinations instead of single names. `VirtualAllocEx` on its own means nothing.
`VirtualAllocEx` and `WriteProcessMemory` and `CreateRemoteThread` together is a technique, and it's
worth saying out loud that this is still only a hint. An import is what a binary *could* call.

Combinations were still wrong, for a reason I should have seen coming. With combinations in place
`kernel32` still scored 100, because it exports `VirtualAllocEx` *and* imports it. That's what a
forwarder does: it doesn't implement the function, it re-exports it from somewhere else, and the thing
it re-exports from is an import. So the rule was firing on the wrapping, not the calling. Subtracting
the export table from the import table before any rule runs fixed it, and that one line is the
difference between a tool that flags Windows and a tool that doesn't.

It costs a false negative, which I've traded knowingly (see the TODO in `_check_imports`).

**VirtualAlloc plus VirtualProtect is not suspicious and never was.** It fired on six of eighteen
system binaries. Those two together are a JIT. Any allocator. Demoted to `low`, where it stays,
because on its own it's still one point of signal and one point of signal is what `low` means.

**Reads near the end of a file returned empty.** `_read(data, offset, 256)` returned `None` when
fewer than 256 bytes remained, so every import name in the last region of a file parsed as `""` and
was quietly dropped. Imports came back empty for *every file* and the tool reported "no import
directory entries at all" on binaries with a thousand imports. The synthetic tests caught it
immediately; the real-file tests would have caught it first if I'd written them first, which is the
lesson I keep re-learning. Fixed with a clamped C-string reader.

And one that isn't a rule at all. My test for a clean binary used two imports, which tripped the
"few imports for an executable" rule, which was correct behaviour and a wrong test. I changed the
test, not the rule, but I'm writing it down because "I fixed the test" is the sentence you should be
suspicious of.

## Calibration

Nineteen binaries from `C:\Windows\System32`. A heuristic has a noise floor. This is mine, measured
rather than estimated.

| file | score |
|---|---|
| shell32.dll | 25 |
| bcrypt.dll, comctl32.dll, ole32.dll, rpcrt4.dll, msvcrt.dll | 5 |
| kernel32.dll, ntdll.dll, user32.dll, advapi32.dll, gdi32.dll, wininet.dll, winhttp.dll, ws2_32.dll, setupapi.dll, notepad.exe, calc.exe, cmd.exe, svchost.exe | 0 |

Thirteen of nineteen come back clean. `shell32.dll` at 25 breaks down as 15 for the hollowing shape
plus 5 for `VirtualAlloc`/`VirtualProtect` plus 5 for `VirtualAlloc`/`WriteProcessMemory`, and it
imports all three pairs because it wraps them for other people to call.

The five-point ones I don't fully understand and haven't chased. `bcrypt.dll` is a crypto library.
Why does a crypto library need to allocate executable memory? Nothing in it
obviously allocates executable memory, and it does, and I've looked twice and left it alone rather
than add an exclusion for a reason I can't explain. Same for `rpcrt4.dll`. If you know why, tell me.

The test suite asserts nothing here goes above 25. If a rule starts firing on system libraries, that
test fails and names the file and the rule.

## Performance

400 DLLs from System32, 456 MB.

```
stage      p50      p95      p99     total
read        0.27ms   0.85ms   4.67ms    201ms
parse       0.25ms   0.81ms   3.28ms    170ms
analyse     4.45ms  47.11ms 395.29ms  10052ms
39 files/sec, 44.7 MB/s
```

Parsing 400 files takes 170 ms. Analysing them takes ten seconds. So reading the format is not the
cost. And if you'd asked me before I profiled it I'd have guessed the opposite, because binary
parsing feels like the expensive part and it turns out to be 1.7% of the work.

One function is 99% of the analysis: section entropy. Which brings me to two things I tried.

I tried sampling 64 KB of each section instead of reading all of it, on the theory that a statistical
measure doesn't need every byte. It gave an answer up to **1.58 bits out** on a 272 KB `.rsrc`: a
mostly-empty section with a small dense block samples as almost entirely dense. 16% of sections
moved by more than 0.1 bits. That's not measurement noise, that's a different answer, and the answer is
the entire product. Rejected.

Then I swapped the histogram loop for `collections.Counter`, because Counter is implemented in C and
that has to be faster. It isn't:

```
1 MB, 256 distinct byte values
per-byte loop   17.2 ms
Counter         18.3 ms
same answer
```

Dict operations cost more than incrementing a list slot, and dense byte data is the worst case for a
dict. Reverted. The number is in the docstring so I don't do it again in six months.

What did help was caching the entropy per section, because the rule and the CLI table were each
computing it separately.

## Limitations

This is the honest section and it's the longest one, because the gaps are more useful to a reader than
the feature list.

**No disassembly, and that's the ceiling.** An import table tells you what a binary could call. It
does not tell you what it calls, or how, or whether the call is reachable. Every import rule here is a
hint dressed up as a finding. The only way past that is a disassembler, and a disassembler is a
different project.

Packed binaries defeat it by design. A perfectly packed sample gets one finding, high entropy,
and then there is nothing left to look at, because imports are gone, the entry point is a stub, and
the sections have been renamed. That's not a bug in the rules, it's the whole point of a packer. If
that's what you're dealing with, this tool has told you the one useful thing it can and you need a
sandbox.

**`.rsrc` entropy is one number for the whole section and it should be several.** A resource section
is mostly padding with a few dense blocks in it, so averaging them hides the dense block entirely. I
have a test for this, marked `xfail`, and I have not fixed it. If you want to hide a payload from this
tool, put it in a resource. Per-region entropy is the fix and it's maybe four hours.

Delay-load imports and TLS callbacks aren't parsed. Delay-load is data directory 13. A binary can
hide an API there and it never appears in the normal import table, so none of the combination rules
can see it. TLS callbacks are directory 9, they run before the entry point, and they're a standard
hook point. Both are marked TODO. Neither is hard.

**No Authenticode.** No signature checks, no publisher names, no hash lookups, no known-bad list. Every
one of those is a real signal I don't have.

`SizeOfImage` is compared against the raw section end rather than the aligned one. Section alignment
rounds up, so a legitimate image can appear to disagree with its own `SizeOfImage` and trip the rule
as `medium`. I've seen it pass on everything in System32 and I don't trust that it holds elsewhere.

And the calibration is nineteen files, on one machine, on one Windows build. It's the most
important number in this README and it's from a sample I chose by typing file names I recognised.
Treat the 25 as "roughly this" and not as a measured property of the tool.

## Tests

```
python -m pytest tests -q
49 passed, 1 skipped, 2 xfailed
```

Every test builds its own PE in memory. One test changes one field, so a failure names the rule that
moved. The two xfails are the real gaps: the `.rsrc` entropy case and delay-load. They're marked
rather than skipped so they show up in the summary instead of disappearing.

The skipped one is a system binary that isn't on every machine. And the question I keep not
answering: how do you write a test for packed-binary detection when you don't have a packed sample?
I don't have one. If you do, the `high_entropy_section` rule is the one that wants it.

## Running

```
python -m pytest tests -q
python -m petriage C:\Windows\System32\kernel32.dll
python bench/run.py C:\Windows\System32 --limit 400
```

Python 3.11 or newer. No third-party dependencies; `pytest` if you want the tests.

MIT.

