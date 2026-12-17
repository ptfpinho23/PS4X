#!/usr/bin/env python3
"""Turn a decrypted PS4 module (.prx/.elf) into a plain x86-64 ELF that Ghidra/objdump can read.

  ps4elf.py IN.elf OUT.elf [--lib DIR ...] [--json OUT.json]

- resolves NID-hashed symbols against the names found in the given library folders;
- applies relocations at a fixed base and gives every import its own named stub;
- recovers function boundaries from .eh_frame_hdr.
"""
import argparse, base64, hashlib, json, pathlib, re, struct, subprocess

BASE = 0x1000000
SUFFIX = bytes.fromhex("518D64A635DED8C1E6B039B1C3E55230")


def nid(name: str) -> str:
    h = hashlib.sha1(name.encode() + SUFFIX).digest()[:8][::-1]
    return base64.b64encode(h, b"+-").decode().rstrip("=")


def known_names(dirs):
    names = set()
    for d in dirs:
        for p in sorted(pathlib.Path(d).rglob("*")):
            if p.suffix not in (".so", ".a", ".o") or not p.is_file():
                continue
            for flag in ([], ["-D"]):
                out = subprocess.run(["nm", "-j", *flag, str(p)], capture_output=True, text=True, errors="replace").stdout
                names.update(l.strip() for l in out.splitlines() if l.strip() and " " not in l and not l.endswith(":"))
    return {nid(n): n for n in names}


class Module:
    def __init__(self, data: bytes):
        self.d = data
        pho, = struct.unpack_from("<Q", data, 32)
        n, = struct.unpack_from("<H", data, 56)
        self.ph = [struct.unpack_from("<IIQQQQQQ", data, pho + i * 56) for i in range(n)]
        self.loads = [p for p in self.ph if p[0] in (1, 0x61000010)]
        seg = lambda t: next((p for p in self.ph if p[0] == t), None)
        self.dl, dyn = seg(0x61000000)[2], seg(2)
        self.tags, self.mods, self.libs = {}, {}, {}
        raw = []
        for o in range(dyn[2], dyn[2] + dyn[5], 16):
            t, v = struct.unpack_from("<QQ", data, o)
            if t == 0:
                break
            raw.append((t, v)); self.tags.setdefault(t, v)
        for t, v in raw:
            if t in (0x6100000D, 0x6100000F): self.mods[v >> 48] = self.s(v & 0xFFFFFFFF)
            if t in (0x61000013, 0x61000015): self.libs[v >> 48] = self.s(v & 0xFFFFFFFF)
        self.eh = seg(0x6474E550)

    def s(self, off):
        a = self.dl + self.tags[0x61000035] + off
        return self.d[a:self.d.index(b"\0", a)].decode("latin1")

    def symbols(self, names):
        out, a = [], self.dl + self.tags[0x61000039]
        for i in range(self.tags[0x6100003F] // 24):
            st, info, _, shndx, val, size = struct.unpack_from("<IBBHQQ", self.d, a + i * 24)
            raw = self.s(st); parts = raw.split("#")
            lib = ""
            if len(parts) == 3:
                ab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-"
                k = 0
                for c in parts[1]: k = k * 64 + ab.index(c)
                lib = self.libs.get(k, "")
            out.append(dict(i=i, nid=parts[0], lib=lib, name=names.get(parts[0], ""), type=info & 15, defined=val != 0, value=val, size=size))
        return out

    def relocs(self):
        for off, size in ((0x6100002F, 0x61000031), (0x61000029, 0x6100002D)):
            a = self.dl + self.tags[off]
            for o in range(a, a + self.tags[size], 24):
                r, info, add = struct.unpack_from("<QQq", self.d, o)
                yield r, info & 0xFFFFFFFF, info >> 32, add

    def fo(self, va):
        for p in self.loads:
            if p[3] <= va < p[3] + p[5]: return va - p[3] + p[2]

    def functions(self):
        """(start, size) from the binary search table of .eh_frame_hdr."""
        hdr, va = self.eh[2], self.eh[3]
        _, pe, ce, te = self.d[hdr:hdr + 4]
        assert (pe & 15, ce, te) == (11, 3, 0x3B), "unexpected eh_frame_hdr encoding"
        n, = struct.unpack_from("<I", self.d, hdr + 8)
        for i in range(n):
            f, fde = struct.unpack_from("<ii", self.d, hdr + 12 + i * 8)
            rng, = struct.unpack_from("<I", self.d, self.fo(va + fde) + 12)
            yield va + f, rng


def convert(m: Module, syms, out):
    blob, segs = bytearray(), []
    top = max(p[3] + p[6] for p in m.loads)
    imp_va = (top + 0xFFFF) & ~0xFFFF
    imports = [s for s in syms if not s["defined"] and s["i"]]
    slot = {s["i"]: imp_va + 16 * k for k, s in enumerate(imports)}
    mem = {p[3]: bytearray(m.d[p[2]:p[2] + p[5]]) for p in m.loads}

    def put(va, v):
        for base, b in mem.items():
            if base <= va and va + 8 <= base + len(b):
                struct.pack_into("<Q", b, va - base, v & (2**64 - 1)); return True
        return False
    kinds, missed = {}, 0
    for r, t, si, add in m.relocs():
        kinds[t] = kinds.get(t, 0) + 1
        s = syms[si]
        tgt = s["value"] if s["defined"] else slot.get(si, 0)
        if t == 8: v = BASE + add
        elif t in (1, 6, 7): v = BASE + tgt + (add if t == 1 else 0)
        else: continue
        missed += not put(r, v)
    segs = [(p[1], p[3], bytes(mem[p[3]]), p[6]) for p in m.loads] + [(5, imp_va, b"\xc3" + b"\xcc" * 15, 0)]
    segs[-1] = (5, imp_va, (b"\xc3" + b"\xcc" * 15) * len(imports), 16 * len(imports))
    # sections: null, one per segment (+bss), symtab, strtab, shstrtab
    shstr, strtab = bytearray(b"\0"), bytearray(b"\0")
    def add_str(t, n): o = len(t); t.extend(n.encode() + b"\0"); return o
    off, phs, shs = 0x1000, [], [(0,) * 10]
    body, ranges = bytearray(), []
    for fl, va, data, msz in segs:
        pad = (-len(body)) % 0x1000; body += b"\0" * pad
        fo = off + len(body); body += data
        phs.append(struct.pack("<IIQQQQQQ", 1, fl, fo, BASE + va, BASE + va, len(data), msz, 0x1000))
        nm = ".imports" if va == imp_va else {5: ".text", 4: ".relro", 6: ".data"}.get(fl, f".seg{len(phs)}")
        shs.append((add_str(shstr, nm), 1, 2 | (4 if fl & 1 else 0) | (1 if fl & 2 else 0), BASE + va, fo, len(data), 0, 0, 16, 0)); ranges.append((va, va + len(data), len(shs) - 1))
        if msz > len(data):
            shs.append((add_str(shstr, ".bss"), 8, 3, BASE + va + len(data), fo + len(data), msz - len(data), 0, 0, 16, 0)); ranges.append((va + len(data), va + msz, len(shs) - 1))
    def sec(va): return next((i for a, b, i in ranges if a <= va < b), 0xFFF1)
    table, used, named = [], set(), {}
    def sym(name, va, size, typ):
        if name in used: name += f"_{va:x}"
        used.add(name); table.append(struct.pack("<IBBHQQ", add_str(strtab, name), 0x10 | typ, 0, sec(va), BASE + va, size))
    for s in imports: sym(s["name"] or f"nid_{s['lib']}_{s['nid']}", slot[s["i"]], 1, 2)
    for s in syms:
        if s["defined"] and s["type"] in (0, 1, 2):
            named[s["value"]] = 1
            sym(s["name"] or f"exp_{s['nid']}", s["value"], s["size"], 1 if s["type"] == 1 else 2)
    funcs = list(m.functions())
    for va, size in funcs:
        if va not in named: sym(f"sub_{va:x}", va, size, 2)
    def blobsec(data, *rest):
        nonlocal body
        body += b"\0" * ((-len(body)) % 16); o = off + len(body); body += data; return o
    so = blobsec(struct.pack("<24x") + b"".join(table)); sl = 24 * (len(table) + 1)
    n1, n2, n3 = (add_str(shstr, x) for x in (".symtab", ".strtab", ".shstrtab"))
    to = blobsec(strtab); ho = blobsec(shstr); k = len(shs)
    shs += [(n1, 2, 0, 0, so, sl, k + 1, 1, 8, 24), (n2, 3, 0, 0, to, len(strtab), 0, 0, 1, 0), (n3, 3, 0, 0, ho, len(shstr), 0, 0, 1, 0)]
    sh = blobsec(b"".join(struct.pack("<IIQQQQIIQQ", *s) for s in shs))
    eh = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, BASE, 64, sh, 0, 64, 56, len(phs), 64, len(shs), k + 2)
    head = (eh + b"".join(phs)).ljust(off, b"\0")
    pathlib.Path(out).write_bytes(head + body)
    return dict(imports=len(imports), functions=len(funcs), relocs=kinds, unapplied=missed)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input"); ap.add_argument("output"); ap.add_argument("--lib", action="append", default=[]); ap.add_argument("--json")
    a = ap.parse_args()
    assert nid("sceKernelUsleep") == "1jfXLRVzisc", "NID hash self-check failed"
    m = Module(pathlib.Path(a.input).read_bytes()); syms = m.symbols(known_names(a.lib))
    info = convert(m, syms, a.output)
    d = [s for s in syms if s["defined"]]; u = [s for s in syms if not s["defined"] and s["i"]]
    print("modules:", ", ".join(m.mods.values())); print(info)
    print(f"imports named {sum(bool(s['name']) for s in u)}/{len(u)}, exports named {sum(bool(s['name']) for s in d)}/{len(d)}")
    if a.json: pathlib.Path(a.json).write_text(json.dumps(dict(modules=m.mods, symbols=syms, functions=list(m.functions())), indent=1))
