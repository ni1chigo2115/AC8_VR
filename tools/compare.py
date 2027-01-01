"""Compare published binaries with ones rebuilt from source. Reads files only."""
import collections
import hashlib
import sys
from pathlib import Path

import capstone
import pefile

release, rebuilt = map(Path, sys.argv[1:3])


def text(data):
    return data.replace(b"\r\n", b"\n").removeprefix(b"\xef\xbb\xbf").rstrip()


print("== files")
names = {p.name for d in (release, rebuilt) for p in d.iterdir()}
for name in sorted(names):
    a, b = release / name, rebuilt / name
    if not (a.exists() and b.exists()):
        print(f"{name}: only in {'release' if a.exists() else 'rebuild'}")
        continue
    x, y = a.read_bytes(), b.read_bytes()
    state = "identical" if x == y else "same text" if text(x) == text(y) and name[-4:] not in (".dll", ".exe") else "differs"
    print(f"{name}: {state} ({len(x)} / {len(y)} bytes) rebuilt sha256 {hashlib.sha256(y).hexdigest()}")

print("== launcher byte differences")
x, y = ((d / "AC8 Launcher.exe").read_bytes() for d in (release, rebuilt))
if len(x) == len(y):
    diff = [i for i in range(len(x)) if x[i] != y[i]]
    runs = []
    for i in diff:
        if runs and i - runs[-1][1] <= 4:
            runs[-1][1] = i
        else:
            runs.append([i, i])
    print(len(diff), "bytes in", len(runs), "runs:", [(hex(a), b - a + 1) for a, b in runs[:40]])
    pe = pefile.PE(data=x)
    print("PE timestamp at", hex(pe.FILE_HEADER.get_file_offset() + 4))

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def normalise(code):
    """Instruction bytes with addresses that the linker fills in blanked out."""
    out, end = bytearray(), 0
    for ins in md.disasm(code, 0):
        raw = bytearray(ins.bytes)
        enc = ins.encoding
        rip = any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP for o in ins.operands)
        if rip and enc.disp_size:
            raw[enc.disp_offset:enc.disp_offset + enc.disp_size] = bytes(enc.disp_size)
        if (ins.group(capstone.CS_GRP_CALL) or ins.group(capstone.CS_GRP_JUMP)) and enc.imm_size == 4:
            raw[enc.imm_offset:enc.imm_offset + 4] = bytes(4)
        out += raw
        end = ins.address + ins.size
    return bytes(out) + code[end:]


def load(path):
    pe = pefile.PE(str(path))
    functions = {}
    for e in pe.DIRECTORY_ENTRY_EXCEPTION:
        s = e.struct
        functions[s.BeginAddress] = normalise(pe.get_data(s.BeginAddress, s.EndAddress - s.BeginAddress))
    imports = {(d.dll.lower(), i.name) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
    rich = pe.parse_rich_header()["values"]
    builds = sorted({rich[i] & 0xFFFF for i in range(0, len(rich), 2)})
    return pe, functions, imports, builds


print("== dinput8.dll")
(pa, fa, ia, ba), (pb, fb, ib, bb) = (load(d / "dinput8.dll") for d in (release, rebuilt))
print("linker", [f"{p.OPTIONAL_HEADER.MajorLinkerVersion}.{p.OPTIONAL_HEADER.MinorLinkerVersion}" for p in (pa, pb)], "tool builds", ba, bb)
print("imports only in release:", sorted(ia - ib), "only in rebuild:", sorted(ib - ia))
ca, cb = collections.Counter(fa.values()), collections.Counter(fb.values())
only_a, only_b = ca - cb, cb - ca
total = sum(map(len, fa.values()))
print(f"functions: release {len(fa)}, rebuild {len(fb)}, release functions matched {len(fa) - sum(only_a.values())}")
print(f"unmatched release code: {sum(len(k) * n for k, n in only_a.items())} of {total} bytes")
print("unmatched release:", [(hex(r), len(c)) for r, c in fa.items() if c in only_a][:400])
print("unmatched rebuild:", [(hex(r), len(c)) for r, c in fb.items() if c in only_b][:400])
for name in (b".text", b".rdata", b".data", b".rsrc"):
    sa, sb = (next(s for s in p.sections if s.Name.rstrip(b"\0") == name) for p in (pa, pb))
    print(name.decode(), sa.Misc_VirtualSize, sb.Misc_VirtualSize, "identical" if sa.get_data() == sb.get_data() else "differs")
