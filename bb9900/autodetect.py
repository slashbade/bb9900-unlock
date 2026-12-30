"""Read-only derivation of BBOS security layouts from code and RAM invariants."""

from dataclasses import dataclass
import re
import struct


@dataclass(frozen=True)
class CodeImage:
    base: int
    data: bytes
    mode: str = "arm"


@dataclass(frozen=True)
class SecureCandidate:
    code_address: int
    pointer_address: int
    context: int
    offset: int
    address: int
    baseline: int
    score: int


@dataclass(frozen=True)
class GateCandidate:
    code_address: int
    pointer_address: int
    context: int
    offset: int
    address: int
    baseline: int
    score: int


@dataclass(frozen=True)
class CacheCandidate:
    context: int
    length: int
    positive: int
    negative: int
    score: int


def _instructions(image):
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
    except ImportError:
        raise RuntimeError(
            "automatic derivation requires capstone; install requirements-derive.txt")
    mode = CS_MODE_ARM if image.mode == "arm" else CS_MODE_THUMB
    engine = Cs(CS_ARCH_ARM, mode)
    engine.skipdata = True
    return list(engine.disasm(image.data, image.base))


def _reg_value(insn):
    match = re.fullmatch(r"(r\d+|sb|sl|fp|ip|sp|lr),#([0-9a-fx]+)",
                         insn.op_str.replace(" ", ""))
    if not match:
        return None
    return match.group(1), int(match.group(2), 0)


def _constant_before(insns, index, register, distance=20):
    for upper_index in range(index - 1, max(-1, index - distance), -1):
        upper = insns[upper_index]
        if upper.mnemonic != "movt":
            continue
        upper_value = _reg_value(upper)
        if not upper_value or upper_value[0] != register:
            continue
        for lower_index in range(upper_index - 1,
                                 max(-1, upper_index - distance), -1):
            lower = insns[lower_index]
            if lower.mnemonic != "movw":
                continue
            lower_value = _reg_value(lower)
            if lower_value and lower_value[0] == register:
                return ((upper_value[1] << 16) | lower_value[1],
                        insns[lower_index].address)
    return None


def _dereference_before(insns, index, register, distance=8):
    pattern = re.compile(r"%s,\[%s\]" % (register, register))
    for previous in range(index - 1, max(-1, index - distance), -1):
        if insns[previous].mnemonic == "ldr" and pattern.fullmatch(
                insns[previous].op_str.replace(" ", "")):
            return previous
    return None


def _byte_load(insn):
    if insn.mnemonic != "ldrb":
        return None
    match = re.fullmatch(
        r"(?:r\d+|sb|sl|fp|ip), \[(r\d+|sb|sl|fp|ip)(?:, #(0x[0-9a-f]+|[0-9]+))?\]",
        insn.op_str)
    if not match:
        return None
    return match.group(1), int(match.group(2), 0) if match.group(2) else 0


def _word_load_offset(insn):
    if insn.mnemonic != "ldr":
        return None
    match = re.fullmatch(
        r"(?:r\d+|sb|sl|fp|ip), \[(r\d+|sb|sl|fp|ip), #(0x[0-9a-f]+|[0-9]+)\]",
        insn.op_str)
    if not match:
        return None
    return match.group(1), int(match.group(2), 0)


def _base_delta(insns, start, end, register):
    delta = 0
    for insn in insns[start:end]:
        match = re.fullmatch(
            r"%s, %s, #(0x[0-9a-f]+|[0-9]+)" % (register, register), insn.op_str)
        if not match:
            continue
        value = int(match.group(1), 0)
        if insn.mnemonic == "add":
            delta += value
        elif insn.mnemonic == "sub":
            delta -= value
    return delta


def _read_u32(reader, address):
    if address is None or address & 3:
        return None
    try:
        return reader(address)
    except (RuntimeError, ValueError, KeyError):
        return None


def _read_u8(reader, address):
    word = _read_u32(reader, address & ~3)
    if word is None:
        return None
    return (word >> (8 * (address & 3))) & 0xFF


def _is_data_pointer(value):
    return value is not None and (
        0x47000000 <= value < 0x4C000000
        or 0x40C00000 <= value < 0x41000000)


def find_secure_candidates(image, reader):
    insns = _instructions(image)
    candidates = []
    for index, insn in enumerate(insns):
        byte_load = _byte_load(insn)
        if not byte_load:
            continue
        register, offset = byte_load
        dereference = _dereference_before(insns, index, register)
        if dereference is None:
            continue
        constant = _constant_before(insns, dereference, register)
        if not constant:
            continue
        pointer_address, code_address = constant
        context = _read_u32(reader, pointer_address)
        if not _is_data_pointer(context):
            continue
        delta = _base_delta(insns, dereference + 1, index, register)
        address = context + delta + offset
        baseline = _read_u8(reader, address)
        if baseline not in (0, 1):
            continue
        following = " ".join(item.mnemonic for item in insns[index + 1:index + 4])
        score = 4
        if baseline == 1:
            score += 2
        if "cmp" in following or "bx" in following or "pop" in following:
            score += 2
        candidates.append(SecureCandidate(
            code_address=code_address,
            pointer_address=pointer_address,
            context=context,
            offset=offset,
            address=address,
            baseline=baseline,
            score=score,
        ))
    return sorted(candidates, key=lambda item: (-item.score, item.code_address))


def _has_bit14_test(insns, index):
    for insn in insns[index:index + 4]:
        compact = insn.op_str.replace(" ", "")
        if insn.mnemonic == "ubfx" and re.search(
                r",#0xe,#1$", compact):
            return True
        if insn.mnemonic == "tst" and compact.endswith(",#0x4000"):
            return True
        if insn.mnemonic in ("lsl", "lsrs", "lsls") and compact.endswith("#0x11"):
            return True
    return False


def find_gate_candidates(image, reader):
    insns = _instructions(image)
    candidates = []
    for index, insn in enumerate(insns):
        word_load = _word_load_offset(insn)
        if not word_load or not _has_bit14_test(insns, index + 1):
            continue
        register, offset = word_load
        dereference = _dereference_before(insns, index, register)
        if dereference is None:
            continue
        constant = _constant_before(insns, dereference, register)
        if not constant:
            continue
        pointer_address, code_address = constant
        context = _read_u32(reader, pointer_address)
        if not _is_data_pointer(context):
            continue
        delta = _base_delta(insns, dereference + 1, index, register)
        address = context + delta + offset
        baseline = _read_u32(reader, address)
        if baseline is None:
            continue
        score = 4
        if baseline & 0x4000:
            score += 2
        if offset == 0x1F4:
            score += 1
        candidates.append(GateCandidate(
            code_address=code_address,
            pointer_address=pointer_address,
            context=context,
            offset=offset,
            address=address,
            baseline=baseline,
            score=score,
        ))
    return sorted(candidates, key=lambda item: (-item.score, item.code_address))


def find_cache_candidates(reader, start, length, expected_slots=(0x2FFF,)):
    candidates = []
    for length_address in range(start, start + length, 4):
        slots = _read_u32(reader, length_address)
        if slots not in expected_slots:
            continue
        positive = _read_u32(reader, length_address + 4)
        negative = _read_u32(reader, length_address + 8)
        if not (_is_data_pointer(positive) and _is_data_pointer(negative)):
            continue
        if positive & 3 or negative & 3:
            continue
        if _read_u32(reader, positive) is None or _read_u32(reader, negative) is None:
            continue
        candidates.append(CacheCandidate(
            context=length_address - 0x104,
            length=slots,
            positive=positive,
            negative=negative,
            score=6,
        ))
    return candidates


def pack_words(words):
    return b"".join(struct.pack("<I", word) for word in words)


class PwrdbReader:
    def __init__(self, pwrdb):
        self.pwrdb = pwrdb
        self.words = {}

    def __call__(self, address):
        if address not in self.words:
            self.read_block(address, 4)
        return self.words[address]

    def read_block(self, start, length):
        if start & 3 or length & 3:
            raise ValueError("read_block requires u32-aligned start and length")
        from .cacheflush import _fast_peek

        addresses = [address for address in range(start, start + length, 4)
                     if address not in self.words]
        for offset in range(0, len(addresses), 8):
            batch = addresses[offset:offset + 8]
            got = {}
            for _attempt in range(5):
                try:
                    got = _fast_peek(self.pwrdb, batch, settle=0.1)
                except RuntimeError:
                    continue
                if all(got.get(address) is not None for address in batch):
                    break
            for address in batch:
                if got.get(address) is not None:
                    continue
                for _attempt in range(3):
                    single = _fast_peek(self.pwrdb, [address], settle=0.1)
                    if single.get(address) is not None:
                        got[address] = single[address]
                        break
            missing = [address for address in batch if got.get(address) is None]
            if missing:
                raise RuntimeError("memory read failed at 0x%08x" % missing[0])
            self.words.update(got)
        return b"".join(struct.pack("<I", self.words[address])
                        for address in range(start, start + length, 4))


def best_candidate(candidates, minimum_score):
    if not candidates or candidates[0].score < minimum_score:
        return None
    best = candidates[0]
    for other in candidates[1:]:
        if other.score == best.score and other.address != best.address:
            return None
    return best


CMM_VERIFY_PROLOGUE = bytes.fromhex("ff4f2de95ddf4de201b0a0e1571b04e3")


def find_verifier_calls(image):
    """Return BL targets from plausible cmm_verify_signature bodies."""
    targets = set()
    for offset in range(0, len(image.data) - len(CMM_VERIFY_PROLOGUE) + 1, 4):
        if image.data[offset:offset + len(CMM_VERIFY_PROLOGUE)] != CMM_VERIFY_PROLOGUE:
            continue
        start = image.base + offset
        insns = [insn for insn in _instructions(image)
                 if start <= insn.address < start + 0x600]
        operands = " ".join(insn.op_str for insn in insns)
        if "#0x108" not in operands or "#0x10c" not in operands:
            continue
        for insn in insns:
            if insn.mnemonic == "bl" and insn.op_str.startswith("#0x"):
                targets.add(int(insn.op_str[1:], 16))
    return targets


def find_verifier_secure_candidates(image, reader, call_targets=None):
    """Accept secure fields only when reached from cmm_verify_signature."""
    if call_targets is None:
        call_targets = find_verifier_calls(image)
    if not call_targets:
        return []
    return [candidate for candidate in find_secure_candidates(image, reader)
            if any(target <= candidate.code_address < target + 0x40
                   for target in call_targets)]


def find_runtime_candidates(image, reader, secure_entry):
    """Find byte readers that call the derived secure getter in the same function."""
    candidates = []
    insns = _instructions(image)
    for candidate in find_secure_candidates(image, reader):
        if not secure_entry < candidate.code_address < secure_entry + 0x100:
            continue
        for insn in insns:
            if (secure_entry <= insn.address < candidate.code_address
                    and insn.mnemonic == "bl"
                    and insn.op_str == "#0x%x" % secure_entry):
                candidates.append(candidate)
                break
    return candidates
