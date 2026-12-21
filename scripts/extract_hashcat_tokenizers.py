#!/usr/bin/env python3
"""Extract the tokenizer config of every hashcat module.

hashcat validates a hash with `input_tokenizer` and a `hc_token_t` table in each
module's `module_hash_decode`: the number of fields, the separator after each field,
each field's length or length range, its character set and its fixed signature.
This script reads those tables out of a hashcat checkout and prints them as a TSV,
one row per module:

  mode  status  token_cnt  tokens

`tokens` is a JSON list with one entry per field: `[sep, len, min, max, attrs, signatures, decoded_len]`.
`sep` is the ASCII code of the character after the field (0 for the last field), `len` the
fixed length (0 when the field has a length range instead), `min`/`max` the range,
`attrs` the TOKEN_ATTR_* names, `signatures` the fixed prefixes, and `decoded_len` the
length the field's base64 must decode to (0 when the module does not check it).

`status` is `ok` when the table was read, or why it was not:

  no-tokenizer  the module does not call input_tokenizer (binary modules, custom parsers)
  custom        the token table is built somewhere other than module_hash_decode
  multi         module_hash_decode calls input_tokenizer more than once
  error         a statement could not be evaluated (the reason follows)

Usage: python3 scripts/extract_hashcat_tokenizers.py /path/to/hashcat
"""

import argparse
import glob
import json
import os
import re
import sys

ATTRS = [
    "TOKEN_ATTR_FIXED_LENGTH",
    "TOKEN_ATTR_SEPARATOR_FARTHEST",
    "TOKEN_ATTR_OPTIONAL_ROUNDS",
    "TOKEN_ATTR_VERIFY_SIGNATURE",
    "TOKEN_ATTR_VERIFY_LENGTH",
    "TOKEN_ATTR_VERIFY_DIGIT",
    "TOKEN_ATTR_VERIFY_FLOAT",
    "TOKEN_ATTR_VERIFY_HEX",
    "TOKEN_ATTR_VERIFY_BASE64A",
    "TOKEN_ATTR_VERIFY_BASE64B",
    "TOKEN_ATTR_VERIFY_BASE64C",
    "TOKEN_ATTR_VERIFY_BASE58",
    "TOKEN_ATTR_VERIFY_BECH32",
    "TOKEN_ATTR_VERIFY_BASE16",
    "TOKEN_ATTR_VERIFY_BASE32A",
]


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    return text


def load_defines(hc):
    """#define NAME VALUE and enum NAME = VALUE from the hashcat headers."""
    env = {}
    for path in glob.glob(os.path.join(hc, "include", "*.h")) + glob.glob(
        os.path.join(hc, "src", "*.h")
    ):
        text = strip_comments(open(path, errors="replace").read())
        for m in re.finditer(r"#define\s+([A-Za-z_]\w*)\s+([^\n]+)", text):
            name, value = m.group(1), m.group(2).strip()
            if name in env:
                continue
            try:
                env[name] = eval_int(value, env)
            except Exception:
                pass
        for m in re.finditer(r"\b([A-Z][A-Z0-9_]*)\s*=\s*\(?\s*1(?:ULL)?\s*<<\s*(\d+)\s*\)?", text):
            env[m.group(1)] = 1 << int(m.group(2))
        for m in re.finditer(r"\b([A-Z][A-Z0-9_]*)\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*,", text):
            env.setdefault(m.group(1), int(m.group(2), 0))
    return env


def c_strings(text):
    """static const char *NAME = "value"; in a module."""
    out = {}
    for m in re.finditer(r'static\s+const\s+char\s*\*\s*([A-Za-z_]\w*)\s*=\s*"((?:[^"\\]|\\.)*)"\s*;', text):
        out[m.group(1)] = c_unescape(m.group(2))
    return out


def c_unescape(s):
    return (
        s.replace("\\\\", "\x00")
        .replace('\\"', '"')
        .replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace("\x00", "\\")
    )


def char_literal_to_int(expr):
    """'x' -> ord(x), handling the escapes C allows."""
    def repl(m):
        body = m.group(1)
        if body.startswith("\\"):
            esc = body[1:]
            table = {"n": 10, "t": 9, "r": 13, "0": 0, "\\": 92, "'": 39, '"': 34}
            if esc in table:
                return str(table[esc])
            if esc.startswith("x"):
                return str(int(esc[1:], 16))
            return str(ord(esc[0]))
        return str(ord(body))

    return re.sub(r"'((?:\\.|[^'\\])+)'", repl, expr)


def strip_casts(expr):
    return re.sub(r"\(\s*(?:unsigned\s+)?(?:int|u8|u16|u32|u64|size_t)\s*\)", "", expr)


def ternary_to_python(expr):
    """a ? b : c -> ((b) if (a) else (c)), innermost first."""
    m = re.search(r"\(([^()?]+)\)\s*\?\s*([^():?]+)\s*:\s*([^():?]+)", expr)
    while m:
        expr = expr[: m.start()] + f"(({m.group(2)}) if ({m.group(1)}) else ({m.group(3)}))" + expr[m.end() :]
        m = re.search(r"\(([^()?]+)\)\s*\?\s*([^():?]+)\s*:\s*([^():?]+)", expr)
    return expr


def eval_int(expr, env):
    """Evaluate a small C integer expression."""
    expr = " ".join(expr.split())
    expr = ternary_to_python(expr)
    for key in ("hashconfig->opts_type", "hashconfig->opti_type", "hashconfig->separator"):
        if key in env:
            expr = expr.replace(key, str(env[key]))
    expr = strip_casts(expr)
    expr = re.sub(
        r"strlen\s*\(\s*(?:\"((?:[^\"\\]|\\.)*)\"|([A-Za-z_]\w*))\s*\)",
        lambda m: str(
            len(c_unescape(m.group(1)))
            if m.group(1) is not None
            else env.get("strlen:" + m.group(2), -999)
        ),
        expr,
    )
    expr = char_literal_to_int(expr)
    expr = re.sub(
        r"\b([A-Za-z_]\w*)\b",
        lambda m: m.group(1) if m.group(1) in ("if", "else") else str(env[m.group(1)]),
        expr,
    )
    expr = expr.replace("ULL", "").replace("UL", "").replace("U", "")
    if not re.fullmatch(r"[0-9a-zA-Z\s()+\-*/%&|^~<>!=?:]+", expr):
        raise ValueError(f"cannot evaluate {expr!r}")
    return int(eval(expr, {"__builtins__": {}}))


def eval_cond(cond, env):
    cond = " ".join(cond.split())
    for key in ("hashconfig->opts_type", "hashconfig->opti_type", "hashconfig->separator"):
        if key in env:
            cond = cond.replace(key, str(env[key]))
    cond = strip_casts(cond)
    cond = char_literal_to_int(cond)
    cond = re.sub(r"\b([A-Za-z_]\w*)\b", lambda m: str(env[m.group(1)]), cond)
    cond = cond.replace("&&", " and ").replace("||", " or ")
    cond = re.sub(r"!(?!=)", " not ", cond)
    cond = cond.replace("ULL", "").replace("UL", "").replace("U", "")
    if not re.fullmatch(r"[0-9xXa-fA-F\s()+\-*/%&|^~<>!=a-z]+", cond):
        raise ValueError(f"cannot evaluate condition {cond!r}")
    return bool(eval(cond, {"__builtins__": {}}))


def find_block(text, start):
    """The {...} block starting at or after `start`; returns (body, end)."""
    i = text.index("{", start)
    depth = 0
    j = i
    while j < len(text):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[i + 1 : j], j + 1
        j += 1
    raise ValueError("unbalanced braces")


def split_statements(body):
    """Split a C block body into statements and if/else blocks, flattened in order.

    Returns a list of ("stmt", text) and ("if", cond, then_body, else_body).
    """
    out = []
    i = 0
    n = len(body)
    while i < n:
        while i < n and body[i] in " \t\r\n;":
            i += 1
        if i >= n:
            break
        m = re.match(r"if\s*\(", body[i:])
        if m:
            # find the matching paren
            depth = 0
            j = i + m.end() - 1
            while j < n:
                if body[j] == "(":
                    depth += 1
                elif body[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            cond = body[i + m.end() : j]
            k = j + 1
            while k < n and body[k] in " \t\r\n":
                k += 1
            if k < n and body[k] == "{":
                then_body, k2 = find_block(body, k)
            else:
                end = body.index(";", k)
                then_body, k2 = body[k : end + 1], end + 1
            else_body = ""
            k3 = k2
            while k3 < n and body[k3] in " \t\r\n":
                k3 += 1
            if body[k3 : k3 + 4] == "else":
                k4 = k3 + 4
                while k4 < n and body[k4] in " \t\r\n":
                    k4 += 1
                if body[k4] == "{":
                    else_body, k3 = find_block(body, k4)
                else:
                    end = body.index(";", k4)
                    else_body, k3 = body[k4 : end + 1], end + 1
                k2 = k3
            out.append(("if", cond, then_body, else_body))
            i = k2
            continue
        # plain statement up to ';'
        end = body.find(";", i)
        if end == -1:
            break
        out.append(("stmt", body[i:end]))
        i = end + 1
    return out


def extract_module(path, env):
    text = strip_comments(open(path, errors="replace").read())
    local = dict(env)
    for m in re.finditer(r"static\s+const\s+(?:u32|u64|int|size_t)\s+([A-Za-z_]\w*)\s*=\s*([^;]+);", text):
        try:
            local[m.group(1)] = eval_int(m.group(2), local)
        except Exception:
            pass
    for m in re.finditer(r"\b([A-Z][A-Z0-9_]*)\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*,", text):
        local.setdefault(m.group(1), int(m.group(2), 0))
    for m in re.finditer(r"#define\s+([A-Za-z_]\w*)\s+([^\n]+)", text):
        try:
            local[m.group(1)] = eval_int(m.group(2), local)
        except Exception:
            pass
    strings = c_strings(text)
    for name, value in strings.items():
        local["strlen:" + name] = len(value)

    # OPTS_TYPE as the module declares it
    opts_type = 0
    m = re.search(r"static\s+const\s+u64\s+OPTS_TYPE\s*=\s*([^;]+);", text)
    if m:
        try:
            opts_type = eval_int(m.group(1), local)
        except Exception:
            pass
    local["hashconfig->opts_type"] = opts_type
    local["hashconfig->opti_type"] = 0
    local["hashconfig->separator"] = ord(":")

    calls = [m.start() for m in re.finditer(r"\binput_tokenizer\s*\(", text)]
    if not calls:
        return "no-tokenizer", 0, ""
    if len(calls) > 1:
        return "multi", 0, ""
    call = calls[0]
    # the token table is built in the same function, before the call
    decl = text.rfind("hc_token_t token", 0, call)
    if decl == -1:
        return "custom", 0, ""
    # ...and after the opening brace of that function
    brace = text.rfind("{", 0, decl)
    fn_start = text.rfind("\n", 0, brace)
    block = text[decl:call]

    state = {
        "token_cnt": 0,
        "sep": {},
        "len": {},
        "len_min": {},
        "len_max": {},
        "attr": {},
        "signatures": [],
    }

    def assign(target, op, value):
        m = re.fullmatch(r"token\.(sep|len|len_min|len_max|attr)\[(\d+)\]", target)
        if m:
            key, idx = m.group(1), int(m.group(2))
            v = eval_int(value, local)
            if op == "=":
                state[key][idx] = v
            elif op == "|=":
                state[key][idx] = state[key].get(idx, 0) | v
            elif op == "*=":
                state[key][idx] = state[key].get(idx, 0) * v
            elif op == "+=":
                state[key][idx] = state[key].get(idx, 0) + v
            else:
                raise ValueError(f"operator {op}")
            return True
        if target == "token.token_cnt":
            state["token_cnt"] = eval_int(value, local)
            return True
        if target == "token.signatures_cnt":
            return True
        m = re.fullmatch(r"token\.signatures_buf\[(\d+)\]", target)
        if m:
            name = value.strip()
            if name.startswith('"') and name.endswith('"'):
                state["signatures"].append(c_unescape(name[1:-1]))
                return True
            if name not in strings:
                raise ValueError(f"unknown signature {name}")
            state["signatures"].append(strings[name])
            return True
        return False

    def run(body):
        for stmt in split_statements(body):
            if stmt[0] == "stmt":
                text_ = stmt[1].strip()
                m = re.fullmatch(r"([A-Za-z_][\w.\[\]]*)\s*(\|=|\*=|\+=|=)\s*(.+)", text_, flags=re.S)
                if not m:
                    continue
                assign(m.group(1), m.group(2), m.group(3))
            else:
                _, cond, then_body, else_body = stmt
                try:
                    taken = eval_cond(cond, local)
                except Exception as e:
                    raise ValueError(f"condition {cond.strip()!r}: {e}")
                run(then_body if taken else else_body)

    try:
        run(block)
    except Exception as e:
        return f"error", 0, str(e).replace("\t", " ").replace("\n", " ")

    cnt = state["token_cnt"]
    if cnt == 0:
        return "error", 0, "no token_cnt"
    decoded = decoded_lengths(text, cnt)
    tokens = []
    for i in range(cnt):
        sep = state["sep"].get(i, 0)
        length = state["len"].get(i, 0)
        len_min = state["len_min"].get(i, 0)
        len_max = state["len_max"].get(i, 0)
        attrs = [a for a in ATTRS if state["attr"].get(i, 0) & local.get(a, 0)]
        sigs = (
            state["signatures"]
            if state["attr"].get(i, 0) & local.get("TOKEN_ATTR_VERIFY_SIGNATURE", 0)
            else []
        )
        tokens.append([sep, length, len_min, len_max, attrs, sigs, decoded.get(i, 0)])
    return "ok", cnt, json.dumps(tokens)


def decoded_lengths(text, cnt):
    """token index -> the length its base64 must decode to, from `base64_decode` checks."""
    var_token = {}
    for m in re.finditer(r"(?:const\s+)?u8\s*\*\s*(\w+)\s*=\s*token\.buf\[(\d+)\]", text):
        var_token[m.group(1)] = int(m.group(2))
    out = {}
    for m in re.finditer(
        r"(?:const\s+)?(?:int|size_t)\s+(\w+)\s*=\s*base64_decode\s*\(\s*base64_to_int\s*,\s*([^,]+),\s*[^,]+,\s*[^)]*\)\s*;\s*(?://[^\n]*\n\s*)*if\s*\(\s*\1\s*!=\s*(\d+)\s*\)",
        text,
    ):
        arg = m.group(2).strip()
        idx = None
        if arg in var_token:
            idx = var_token[arg]
        else:
            mm = re.fullmatch(r"token\.buf\[(\d+)\]", arg)
            if mm:
                idx = int(mm.group(1))
        if idx is not None and idx < cnt:
            out[idx] = int(m.group(3))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("hashcat", help="hashcat checkout")
    args = ap.parse_args()
    env = load_defines(args.hashcat)
    print("# mode\tstatus\ttoken_cnt\ttokens")
    for path in sorted(glob.glob(os.path.join(args.hashcat, "src", "modules", "module_*.c"))):
        mode = int(re.search(r"module_(\d+)\.c$", path).group(1))
        status, cnt, tokens = extract_module(path, env)
        print(f"{mode}\t{status}\t{cnt}\t{tokens}")


if __name__ == "__main__":
    main()
