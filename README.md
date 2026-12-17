# PS4X

Tools for analysing PS4 homebrew modules.

- `tools/ps4elf.py` - converts a decrypted PS4 module into a plain ELF: resolves NID names, applies relocations, recovers function boundaries.
- `tools/analyze.sh` - imports that ELF into Ghidra and decompiles every function, with an index.

```
tools/ps4elf.py in.elf out.elf --lib <OpenOrbis>/PS4Toolchain/lib --json symbols.json
tools/analyze.sh out.elf decomp/
```

Needs Python 3, `nm`, Ghidra 12.2 and Java 25 (`GHIDRA` and `JAVA_HOME` override the defaults).
Third-party binaries and decompiler output stay in `private/`, which git ignores.
