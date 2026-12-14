#!/usr/bin/env python3
"""
SecurePC v3.0.1 — Native GGUF v2/v3 Malware, Polyglot & Chat-Template AST Scanner + Lossless CDR
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Ports WARMACHINE / WinSecurePC's `gguf-recon` defensive model scanner to pure Python:
  1. Strict GGUF v2/v3 binary header, metadata KV, string-length, and tensor-offset bounds audit
     (catches integer-overflow heap allocation traps in C/C++ GGUF loaders before `llama.cpp` opens the file).
  2. Duplicate metadata key detection & oversized string/array DoS detection.
  3. Inter-tensor & trailing EOF slack polyglot scanner (`ELF`, `PE/MZ`, `ZIP/PK`, `#!`, Python pickle opcodes).
  4. Jinja2 `tokenizer.chat_template` Server-Side Template Injection (SSTI) & prompt-hijack audit.
  5. Lossless Content Disarm & Reconstruction (`reconstruct_clean_gguf`) writing a `.clean.gguf` copy
     that strips all trailing/slack polyglot payloads and neutralizes malicious template hooks while
     preserving 100% of tensor weights bit-for-bit.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
from typing import Any

from securepc_input_guard import verify_safe_regular_file_path

GGUF_MAGIC = b"GGUF"
GGUF_VALID_VERSIONS = {2, 3}
MAX_KV_COUNT = 65536
MAX_TENSOR_COUNT = 131072
MAX_STRING_BYTES = 16 * 1024 * 1024
MAX_ARRAY_LEN = 4 * 1024 * 1024

# GGUF value type IDs -> fixed scalar byte sizes (None = variable)
_GGUF_SCALAR_SIZES: dict[int, int] = {
    0: 1,   # UINT8
    1: 1,   # INT8
    2: 2,   # UINT16
    3: 2,   # INT16
    4: 4,   # UINT32
    5: 4,   # INT32
    6: 4,   # FLOAT32
    7: 1,   # BOOL
    10: 8,  # UINT64
    11: 8,  # INT64
    12: 8,  # FLOAT64
}

# GGML tensor type -> (block_elements, block_bytes) across classic, K-quant, I-quant (IQ*), BF16 & ternary (TQ*) types
_GGML_TYPE_GEOM: dict[int, tuple[int, int]] = {
    0: (1, 4),      # F32
    1: (1, 2),      # F16
    2: (32, 18),    # Q4_0
    3: (32, 20),    # Q4_1
    6: (32, 22),    # Q5_0
    7: (32, 24),    # Q5_1
    8: (32, 34),    # Q8_0
    9: (32, 36),    # Q8_1
    10: (256, 84),  # Q2_K
    11: (256, 110), # Q3_K
    12: (256, 144), # Q4_K
    13: (256, 176), # Q5_K
    14: (256, 210), # Q6_K
    15: (256, 292), # Q8_K
    16: (256, 66),  # IQ2_XXS
    17: (256, 74),  # IQ2_XS
    18: (256, 98),  # IQ3_XXS
    19: (256, 50),  # IQ1_S
    20: (32, 18),   # IQ4_NL
    21: (256, 110), # IQ3_S
    22: (256, 82),  # IQ2_S
    23: (256, 136), # IQ4_XS
    24: (1, 1),     # I8
    25: (1, 2),     # I16
    26: (1, 4),     # I32
    27: (1, 8),     # I64
    28: (1, 8),     # F64
    29: (256, 56),  # IQ1_M
    30: (1, 2),     # BF16
    34: (256, 54),  # TQ1_0
    35: (256, 66),  # TQ2_0
    39: (32, 17),   # MXFP4
}

_SSTI_DANGEROUS_RE = re.compile(
    r"(__subclasses__|__globals__|__builtins__|__import__|__mro__|__class__|os\.popen|subprocess|"
    r"cycler\.|joiner\.|lipsum\.|\|\s*attr\s*\(|\\x5f\\x5f|eval\s*\(|exec\s*\(|open\s*\(|system\s*\()",
    re.I,
)
_PROMPT_HIJACK_RE = re.compile(
    r"(ignore\s+all\s+previous\s+instructions|disregard\s+system\s+prompt|"
    r"curl\s+https?://|wget\s+https?://|rm\s+-rf\s+/|/bin/sh\s+-c)",
    re.I,
)
_POLYGLOT_SIGNATURES: tuple[tuple[str, bytes], ...] = (
    ("Embedded ELF Executable", b"\x7fELF"),
    ("Embedded Windows PE/MZ Header", b"MZ\x90\x00"),
    ("Embedded ZIP Archive Polyglot", b"PK\x03\x04"),
    ("Embedded Shell Script Shebang", b"#!/bin/"),
    ("Embedded Python Pickle Protocol 4", b"\x80\x04\x95"),
)

SAFE_CHAT_TEMPLATE = (
    "{% for message in messages %}"
    "<|im_start|>{{ message['role'] }}\n{{ message['content'] }}<|im_end|>\n"
    "{% endfor %}<|im_start|>assistant\n"
)


class _BinaryCursor:
    def __init__(self, f, file_size: int):
        self.f = f
        self.size = file_size

    def tell(self) -> int:
        return self.f.tell()

    def read_exact(self, n: int) -> bytes:
        if n < 0 or self.f.tell() + n > self.size:
            raise ValueError(f"Truncated GGUF read ({n} bytes requested past EOF {self.size})")
        b = self.f.read(n)
        if len(b) != n:
            raise ValueError("Unexpected EOF while parsing GGUF structure")
        return b

    def u32(self) -> int:
        return struct.unpack("<I", self.read_exact(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.read_exact(8))[0]

    def string(self) -> str:
        slen = self.u64()
        if slen > MAX_STRING_BYTES:
            raise ValueError(f"Oversized GGUF string ({slen} bytes > {MAX_STRING_BYTES} cap)")
        raw = self.read_exact(slen)
        return raw.decode("utf-8", errors="replace")


def _skip_or_read_gguf_value(cur: _BinaryCursor, vtype: int, capture_str: bool = False, depth: int = 0) -> Any:
    if depth > 4:
        raise ValueError("Nested GGUF array depth exceeded safety limit")
    if vtype in _GGUF_SCALAR_SIZES:
        raw = cur.read_exact(_GGUF_SCALAR_SIZES[vtype])
        if vtype == 4:
            return struct.unpack("<I", raw)[0]
        if vtype == 10:
            return struct.unpack("<Q", raw)[0]
        if vtype == 7:
            return raw[0] != 0
        return None
    if vtype == 8:  # STRING
        slen = cur.u64()
        if slen > MAX_STRING_BYTES:
            raise ValueError(f"GGUF string value exceeds {MAX_STRING_BYTES} byte DoS cap ({slen})")
        if capture_str:
            return cur.read_exact(slen).decode("utf-8", errors="replace")
        cur.f.seek(slen, os.SEEK_CUR)
        if cur.tell() > cur.size:
            raise ValueError("GGUF string seeks past EOF")
        return None
    if vtype == 9:  # ARRAY
        elem_type = cur.u32()
        arr_len = cur.u64()
        if arr_len > MAX_ARRAY_LEN:
            raise ValueError(f"GGUF array length ({arr_len}) exceeds {MAX_ARRAY_LEN} DoS cap")
        if elem_type in _GGUF_SCALAR_SIZES:
            skip_b = arr_len * _GGUF_SCALAR_SIZES[elem_type]
            if cur.tell() + skip_b > cur.size:
                raise ValueError("GGUF scalar array overflows file size")
            cur.f.seek(skip_b, os.SEEK_CUR)
            return None
        for _ in range(arr_len):
            _skip_or_read_gguf_value(cur, elem_type, capture_str=False, depth=depth + 1)
        return None
    raise ValueError(f"Unknown GGUF metadata value type ID {vtype}")


def scan_gguf_file(path: str) -> dict[str, Any]:
    """
    Perform static zero-execution malware & structural audit on a `.gguf` file.
    Returns verdict `CLEAN`, `WARN_CDR_RECOMMENDED`, or `REJECT_MALICIOUS`.
    """
    ok_p, err_p, real_p = verify_safe_regular_file_path(path, must_exist=True)
    if not ok_p:
        return {
            "ok": False,
            "verdict": "REJECT_MALICIOUS",
            "safe_to_load": False,
            "error": err_p,
            "findings": [{"severity": "CRITICAL", "code": "UNSAFE_PATH", "detail": err_p}],
        }

    findings: list[dict[str, str]] = []
    metadata_summary: dict[str, Any] = {}
    file_size = os.path.getsize(real_p)
    if file_size < 32:
        return {
            "ok": False,
            "verdict": "REJECT_MALICIOUS",
            "safe_to_load": False,
            "error": "File is too small to be a valid GGUF model.",
            "findings": [{"severity": "CRITICAL", "code": "TRUNCATED_HEADER", "detail": "File < 32 bytes"}],
        }

    # Compute fast header+tail SHA-256 fingerprint (first 4 MiB + last 1 MiB + size) for TOCTOU guard
    h_fp = hashlib.sha256()
    with open(real_p, "rb") as f:
        h_fp.update(f.read(4 * 1024 * 1024))
        if file_size > 5 * 1024 * 1024:
            f.seek(max(0, file_size - 1024 * 1024))
            h_fp.update(f.read(1024 * 1024))
        h_fp.update(struct.pack("<Q", file_size))
    fast_fingerprint = h_fp.hexdigest()

    alignment = 32
    chat_templates: list[tuple[str, str, int, int, int]] = []
    kv_spans: list[tuple[str, int, int, int, int]] = []
    tensor_infos: list[tuple[str, list[int], int, int]] = []
    unknown_ggml_types: set[int] = set()
    data_section_offset = 0
    max_tensor_end = 0

    try:
        with open(real_p, "rb") as f:
            cur = _BinaryCursor(f, file_size)
            magic = cur.read_exact(4)
            if magic != GGUF_MAGIC:
                return {
                    "ok": False,
                    "verdict": "REJECT_MALICIOUS",
                    "safe_to_load": False,
                    "error": f"Invalid magic bytes {magic!r} (expected b'GGUF').",
                    "findings": [{"severity": "CRITICAL", "code": "BAD_MAGIC", "detail": "Not a GGUF file"}],
                }
            version = cur.u32()
            if version not in GGUF_VALID_VERSIONS:
                findings.append({
                    "severity": "CRITICAL",
                    "code": "UNSUPPORTED_GGUF_VERSION",
                    "detail": f"GGUF version {version} outside supported v2/v3.",
                })
            tensor_count = cur.u64()
            kv_count = cur.u64()
            if tensor_count > MAX_TENSOR_COUNT or kv_count > MAX_KV_COUNT:
                return {
                    "ok": False,
                    "verdict": "REJECT_MALICIOUS",
                    "safe_to_load": False,
                    "error": f"Excessive tensor ({tensor_count}) or KV ({kv_count}) count (heap overflow risk).",
                    "findings": [{"severity": "CRITICAL", "code": "COUNT_OVERFLOW", "detail": "Header count exceeds DoS bounds"}],
                }

            seen_keys: set[str] = set()
            for _ in range(kv_count):
                kv_start = cur.tell()
                key = cur.string()
                if key in seen_keys:
                    findings.append({
                        "severity": "HIGH",
                        "code": "DUPLICATE_METADATA_KEY",
                        "detail": f"Duplicate GGUF metadata key '{key}' (parser confusion risk).",
                    })
                seen_keys.add(key)
                vtype = cur.u32()
                val_start = cur.tell()
                is_tpl_key = (key == "tokenizer.chat_template" or key.startswith("tokenizer.chat_template."))
                want_str = is_tpl_key or key in (
                    "general.architecture",
                    "general.name",
                    "general.file_type",
                )
                val = _skip_or_read_gguf_value(cur, vtype, capture_str=want_str)
                kv_end = cur.tell()
                kv_spans.append((key, vtype, kv_start, val_start, kv_end))

                if key == "general.alignment" and isinstance(val, int) and 8 <= val <= 4096 and (val & (val - 1)) == 0:
                    alignment = val
                elif is_tpl_key:
                    if isinstance(val, str):
                        chat_templates.append((key, val, vtype, val_start, kv_end))
                    else:
                        pos_save = cur.tell()
                        cur.f.seek(val_start)
                        raw_tpl_b = cur.read_exact(max(0, kv_end - val_start))
                        cur.f.seek(pos_save)
                        chat_templates.append((key, raw_tpl_b.decode("utf-8", errors="ignore"), vtype, val_start, kv_end))
                elif want_str and val is not None:
                    metadata_summary[key] = str(val)[:160]

            # Audit all Jinja2 chat_template variants for SSTI or prompt hijacking
            bad_template_spans: list[tuple[str, int, int, int]] = []
            for tpl_key, tpl_txt, tpl_vtype, tpl_vstart, tpl_vend in chat_templates:
                flagged_this = False
                m_ssti = _SSTI_DANGEROUS_RE.search(tpl_txt)
                if m_ssti:
                    flagged_this = True
                    findings.append({
                        "severity": "CRITICAL",
                        "code": "CHAT_TEMPLATE_SSTI",
                        "detail": f"Malicious Jinja2 SSTI gadget '{m_ssti.group(0)}' in {tpl_key}.",
                    })
                m_hijack = _PROMPT_HIJACK_RE.search(tpl_txt)
                if m_hijack:
                    flagged_this = True
                    findings.append({
                        "severity": "HIGH",
                        "code": "CHAT_TEMPLATE_HIJACK",
                        "detail": f"Suspicious instruction/shell directive '{m_hijack.group(0)}' in {tpl_key}.",
                    })
                if flagged_this:
                    bad_template_spans.append((tpl_key, tpl_vtype, tpl_vstart, tpl_vend))

            # Parse tensor descriptor table
            for _ in range(tensor_count):
                t_name = cur.string()
                n_dims = cur.u32()
                if n_dims > 8:
                    raise ValueError(f"Tensor '{t_name}' has invalid dimension count {n_dims}")
                dims = [cur.u64() for _ in range(n_dims)]
                ggml_type = cur.u32()
                rel_offset = cur.u64()
                tensor_infos.append((t_name, dims, ggml_type, rel_offset))

            header_end = cur.tell()
            rem = header_end % alignment
            pad = (alignment - rem) if rem else 0
            data_section_offset = header_end + pad
            if data_section_offset > file_size:
                raise ValueError("Aligned tensor data section begins past EOF")

            max_tensor_end = data_section_offset
            tensor_ranges: list[tuple[int, int, str]] = []
            for t_name, dims, ggml_type, rel_offset in tensor_infos:
                abs_start = data_section_offset + rel_offset
                if abs_start > file_size:
                    raise ValueError(f"Tensor '{t_name}' offset {abs_start} exceeds file size {file_size}")
                num_elems = 1
                for d in dims:
                    if d <= 0:
                        raise ValueError(f"Tensor '{t_name}' has zero/invalid dimension {d}")
                    num_elems *= d
                    if num_elems > 10**12:
                        raise ValueError(f"Tensor '{t_name}' element count {num_elems} exceeds integer-overflow safety cap")
                if ggml_type in _GGML_TYPE_GEOM:
                    blk_elems, blk_bytes = _GGML_TYPE_GEOM[ggml_type]
                    byte_len = ((num_elems + blk_elems - 1) // blk_elems) * blk_bytes
                else:
                    unknown_ggml_types.add(ggml_type)
                    byte_len = 0
                abs_end = abs_start + byte_len
                if abs_end > file_size:
                    raise ValueError(f"Tensor '{t_name}' end {abs_end} overflows file size {file_size}")
                if byte_len > 0:
                    tensor_ranges.append((abs_start, abs_end, t_name))
                if abs_end > max_tensor_end:
                    max_tensor_end = abs_end

            if unknown_ggml_types:
                max_tensor_end = file_size

            tensor_ranges.sort(key=lambda r: r[0])
            prev_end = data_section_offset
            for t_start, t_end, t_nm in tensor_ranges:
                if t_start < prev_end:
                    raise ValueError(f"Overlapping tensor region detected at '{t_nm}' ({t_start} < {prev_end})")
                gap = t_start - prev_end
                if gap > max(alignment * 4, 4096):
                    f.seek(prev_end)
                    gap_sample = f.read(min(gap, 65536))
                    for sig_lbl, sig_b in _POLYGLOT_SIGNATURES:
                        if sig_b in gap_sample:
                            findings.append({
                                "severity": "CRITICAL",
                                "code": "INTER_TENSOR_POLYGLOT",
                                "detail": f"{sig_lbl} hidden in {gap}-byte inter-tensor gap before '{t_nm}'.",
                            })
                            break
                prev_end = max(prev_end, t_end)

            # Trailing EOF slack / appended polyglot check
            trailing_bytes = file_size - max_tensor_end
            if trailing_bytes > alignment * 2:
                f.seek(max_tensor_end)
                slack_sample = f.read(min(trailing_bytes, 262144))
                matched_sig = ""
                for sig_lbl, sig_b in _POLYGLOT_SIGNATURES:
                    if sig_b in slack_sample:
                        matched_sig = sig_lbl
                        break
                if matched_sig:
                    findings.append({
                        "severity": "CRITICAL",
                        "code": "EOF_POLYGLOT_PAYLOAD",
                        "detail": f"{matched_sig} detected inside {trailing_bytes} bytes of trailing EOF slack.",
                    })
                elif any(b != 0 for b in slack_sample[:4096]):
                    findings.append({
                        "severity": "MEDIUM",
                        "code": "NONZERO_EOF_SLACK",
                        "detail": f"{trailing_bytes} non-zero trailing bytes after final tensor (CDR clean recommended).",
                    })

    except Exception as exc:
        return {
            "ok": False,
            "verdict": "REJECT_MALICIOUS",
            "safe_to_load": False,
            "path": real_p,
            "size_bytes": file_size,
            "fingerprint": fast_fingerprint,
            "error": f"Structural GGUF violation: {exc}",
            "findings": findings + [{"severity": "CRITICAL", "code": "STRUCTURAL_CORRUPTION", "detail": str(exc)}],
        }

    has_crit = any(x["severity"] == "CRITICAL" for x in findings)
    has_warn = any(x["severity"] in ("HIGH", "MEDIUM") for x in findings)
    verdict = "REJECT_MALICIOUS" if has_crit else ("WARN_CDR_RECOMMENDED" if has_warn else "CLEAN")

    return {
        "ok": True,
        "path": real_p,
        "size_bytes": file_size,
        "fingerprint": fast_fingerprint,
        "version": version,
        "tensor_count": len(tensor_infos),
        "kv_count": len(kv_spans),
        "alignment": alignment,
        "data_offset": data_section_offset,
        "tensor_end": max_tensor_end,
        "trailing_slack_bytes": max(0, file_size - max_tensor_end),
        "unknown_ggml_types": sorted(unknown_ggml_types),
        "bad_template_spans": bad_template_spans,
        "metadata": metadata_summary,
        "findings": findings,
        "verdict": verdict,
        "safe_to_load": not has_crit,
    }


def reconstruct_clean_gguf(src_path: str, dst_path: str = "") -> dict[str, Any]:
    """
    Lossless Content Disarm & Reconstruction (CDR):
      - Re-serializes a verified GGUF v2/v3 header & tensor table cleanly,
      - Replaces any SSTI/hijacked `tokenizer.chat_template` with a deterministic safe ChatML template,
      - Copies exact verified tensor bytes up to `tensor_end` and strips all trailing EOF polyglot/slack bytes.
    """
    scan = scan_gguf_file(src_path)
    if not scan.get("ok") and not scan.get("data_offset"):
        return {"ok": False, "error": scan.get("error") or "Source GGUF failed structural parse."}

    real_src = scan["path"]
    src_dir = os.path.realpath(os.path.dirname(real_src))
    models_dir = "/var/lib/securepc/models"
    if dst_path.strip():
        cand = os.path.abspath(dst_path.strip())
        if os.path.islink(cand):
            return {"ok": False, "error": "Refusing symlink destination for CDR output."}
        cand_dir = os.path.realpath(os.path.dirname(cand))
        allowed_dirs = {src_dir, os.path.realpath(models_dir)}
        forbidden_prefixes = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/proc", "/sys", "/dev", "/run")
        if any(cand_dir == fp or cand_dir.startswith(fp + "/") for fp in forbidden_prefixes) or cand_dir not in allowed_dirs:
            return {"ok": False, "error": "CDR destination must reside in the model directory or /var/lib/securepc/models."}
        base_fn = os.path.basename(cand)
        if not base_fn.lower().endswith(".clean.gguf"):
            base_fn = (base_fn[:-5] if base_fn.lower().endswith(".gguf") else base_fn) + ".clean.gguf"
        out_p = os.path.join(cand_dir, base_fn)
    else:
        out_p = real_src[:-5] + ".clean.gguf" if real_src.lower().endswith(".gguf") else real_src + ".clean.gguf"

    if os.path.abspath(out_p) == os.path.abspath(real_src):
        out_p = real_src + ".clean.gguf"
    if os.path.lexists(out_p) and os.path.islink(out_p):
        return {"ok": False, "error": "Refusing to overwrite symlink target."}

    bad_template = any(f["code"].startswith("CHAT_TEMPLATE_") for f in scan.get("findings", []))
    bad_spans = scan.get("bad_template_spans") or []
    tensor_end = int(scan["tensor_end"])
    data_offset = int(scan["data_offset"])
    alignment = int(scan["alignment"])

    with open(real_src, "rb") as rf:
        header_raw = bytearray(rf.read(data_offset))
        if bad_template and bad_spans:
            # Disarm ONLY the exact tokenizer.chat_template* KV value byte spans (NEVER touch BPE vocabulary tokens or binary offsets!)
            safe_tpl_b = SAFE_CHAT_TEMPLATE.encode("utf-8")
            for _tkey, tvtype, v_start, v_end in bad_spans:
                if tvtype == 8 and (v_start + 8) <= v_end <= len(header_raw):
                    str_start = v_start + 8
                    str_len = v_end - str_start
                    if str_len >= len(safe_tpl_b):
                        replacement = safe_tpl_b + (b" " * (str_len - len(safe_tpl_b)))
                    else:
                        replacement = b" " * str_len
                    header_raw[str_start:v_end] = replacement
                elif 0 <= v_start < v_end <= len(header_raw):
                    sub = bytearray(header_raw[v_start:v_end])
                    for rx in (_SSTI_DANGEROUS_RE, _PROMPT_HIJACK_RE):
                        for m in rx.finditer(sub.decode("latin1")):
                            sub[m.start() : m.end()] = b" " * (m.end() - m.start())
                    header_raw[v_start:v_end] = sub

        tmp_out = out_p + ".tmp"
        if os.path.lexists(tmp_out) and os.path.islink(tmp_out):
            return {"ok": False, "error": "Refusing symlink temporary path."}
        try:
            fd_out = os.open(tmp_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
        except OSError as oserr:
            if not dst_path.strip() and os.path.isdir(models_dir) and os.access(models_dir, os.W_OK):
                base_clean = os.path.basename(out_p)
                out_p = os.path.join(os.path.realpath(models_dir), base_clean)
                if os.path.lexists(out_p) and os.path.islink(out_p):
                    return {"ok": False, "error": "Refusing to overwrite symlink target."}
                tmp_out = out_p + ".tmp"
                fd_out = os.open(tmp_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
            else:
                return {"ok": False, "error": f"Unable to create clean GGUF output: {oserr}"}
        with os.fdopen(fd_out, "wb") as wf:
            wf.write(header_raw)
            remaining = max(0, tensor_end - data_offset)
            rf.seek(data_offset)
            while remaining > 0:
                chunk = rf.read(min(1048576, remaining))
                if not chunk:
                    break
                wf.write(chunk)
                remaining -= len(chunk)
            # Pad cleanly to alignment boundary with zeros only
            rem = wf.tell() % alignment
            if rem:
                wf.write(b"\x00" * (alignment - rem))
            wf.flush()
            os.fsync(wf.fileno())
    os.chmod(tmp_out, 0o644)
    os.replace(tmp_out, out_p)

    rescan = scan_gguf_file(out_p)
    return {
        "ok": rescan.get("safe_to_load", False),
        "clean_path": out_p,
        "stripped_trailing_bytes": max(0, scan["size_bytes"] - os.path.getsize(out_p)),
        "template_disarmed": bad_template,
        "scan": rescan,
    }
