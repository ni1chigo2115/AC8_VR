"""Match every function of one DLL to the closest function of another. Reads files only."""
import collections
import difflib
import re
import sys

import capstone
import pefile

X = capstone.x86
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def tokens(code, image_size):
    """Instructions as text, with link-time addresses replaced by a placeholder."""
    out = []
    for i in md.disasm(code, 0):
        parts = []
        for o in i.operands:
            if o.type == X.X86_OP_REG:
                parts.append(i.reg_name(o.reg))
            elif o.type == X.X86_OP_IMM:
                branch = i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)
                parts.append("target" if branch else hex(o.imm))
            else:
                m = o.mem
                rva = m.base == X.X86_REG_RIP or (m.base and 0x1000 <= m.disp < image_size and i.encoding.disp_size == 4 and m.disp > 0x8000)
                parts.append(f"[{i.reg_name(m.base) if m.base else ''}+{i.reg_name(m.index) if m.index else ''}*{m.scale}+{'addr' if rva else hex(m.disp)}]")
        out.append(i.mnemonic + " " + ",".join(parts))
    return tuple(out)


def load(path):
    pe = pefile.PE(path)
    size = pe.OPTIONAL_HEADER.SizeOfImage
    # Jump tables sit behind the last instruction of a function; stop at the last return, jump or trap.
    funcs = []
    for e in pe.DIRECTORY_ENTRY_EXCEPTION:
        s = e.struct
        funcs.append((s.BeginAddress, s.EndAddress - s.BeginAddress, tokens(pe.get_data(s.BeginAddress, s.EndAddress - s.BeginAddress), size)))
    return pe, sorted(funcs)


(pa, a), (pb, b) = load(sys.argv[1]), load(sys.argv[2])
cb = collections.Counter(t for _, _, t in b)
left = []
for rva, size, t in a:
    if cb[t]:
        cb[t] -= 1
    else:
        left.append((rva, size, t))
pool = []
for rva, size, t in b:
    if cb[t]:
        cb[t] -= 1
        pool.append((rva, size, t))
total = sum(s for _, s, _ in a)
print(f"functions {len(a)} / {len(b)}; exact after address masking: {len(a) - len(left)}; rest {len(left)} ({sum(s for _, s, _ in left)} of {total} bytes)")

bands = collections.Counter()
poor = []
for rva, size, t in left:
    best, where = 0.0, None
    counts = collections.Counter(t)
    near = sorted(pool, key=lambda p: -sum((counts & collections.Counter(p[2])).values()) / max(len(t), len(p[2]), 1))[:3]
    for r, s, u in near:
        q = difflib.SequenceMatcher(None, t, u, autojunk=False).ratio()
        if q > best:
            best, where = q, (r, s)
    bands["95%+" if best >= .95 else "85-95%" if best >= .85 else "70-85%" if best >= .7 else "<70%"] += 1
    if best < .85:
        poor.append((hex(rva), size, round(best, 2), where and (hex(where[0]), where[1])))
print("closest match of the rest:", dict(bands))
print("below 85%:", sorted(poor, key=lambda p: -p[1]))


def strings(pe):
    data = b"".join(s.get_data() for s in pe.sections if s.Name.startswith((b".rdata", b".data")))
    found = {m.decode() for m in re.findall(rb"[\x20-\x7e]{6,}", data)}
    return found | {m.decode("utf-16le") for m in re.findall(rb"(?:[\x20-\x7e]\0){5,}", data)}


sa, sb = strings(pa), strings(pb)
print(f"strings {len(sa)} / {len(sb)}; only in release:", sorted(sa - sb))
print("only in rebuild:", sorted(sb - sa))
