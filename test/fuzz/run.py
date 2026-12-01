#!/usr/bin/env python3
"""Differential fuzzer for install/anthropic-intercept.lua's body walk.

The walk is a hand-written, bounded JSON scanner: it decides which reach-out rules a request
body trips without parsing it into memory. This drives it (test/fuzz/harness.lua) with generated
and mutated bodies and checks each answer against a reference: Python's strict JSON parser and
the same rules applied to the parsed tree, which is what an API server would see.

A finding is:
  MISS    the reference sees a rule the walk didn't trip, and the walk didn't refuse the body
          as unreadable (a request that would pass the check and reach out)
  EXTRA   the walk tripped a rule the reference doesn't see (a false refusal; less severe)
  SLOW    a body under 1 MiB took longer than the budget
  CRASH   the harness died
Each finding is written once (deduplicated by kind and rule set) with its body, to --out.

Usage: python3 -I test/fuzz/run.py [--iterations N] [--seed S] [--out DIR] [--seconds T]
Exit 1 if any MISS or CRASH was found.
"""
import argparse
import json
import os
import random
import subprocess
import sys
import time

WS = b" \t\n\r\x0b\x0c"  # Lua's %s (the walk trims a type value with it)


# ---- the reference --------------------------------------------------------------------------

def strip_lua(b):
    """The walk looks at the first 64 bytes after leading white space, trimmed."""
    i = 0
    while i < len(b) and b[i] in WS:
        i += 1
    if i == len(b):
        return None, False
    t = b[i:i + 64].lower()
    t = t.rstrip(WS)
    whole = len(b) - i <= 64 or all(c in WS for c in b[i + 64:])
    return t, whole


def verdicts(v, parent):
    # the walk's bytes: UTF-8, but a lone surrogate the way it encodes one (3 bytes)
    b = v.encode("utf-8", "surrogatepass")
    t, whole = strip_lua(b)
    out = set()
    if t is None:
        return out
    if parent == "source" and whole and t == b"url":
        out.add("url-source")
    if parent == "networking" and not (whole and t == b"limited"):
        out.add("sandbox-egress")
    if (t.startswith(b"web_search") or t.startswith(b"web_fetch")) and not (whole and (b"_result" in t or b"_error" in t)):
        out.add("server-web-tool")
    elif t.startswith(b"mcp"):
        out.add("mcp")
    elif t.startswith(b"agent_toolset"):
        out.add("agent-toolset")
    elif whole and t == b"github_repository":
        out.add("remote-resource")
    return out


def ref_rules(tree, parent=None):
    out = set()
    if isinstance(tree, Obj):
        for key, val in tree.pairs:
            k = key.lower() if key.isascii() else key
            if k == "mcp_servers":
                out.add("mcp")
            if k == "packages" and parent == "config":
                out.add("sandbox-egress")
            if key == "type" and isinstance(val, str):
                out |= verdicts(val, parent)
            else:
                out |= ref_rules(val, k)
    elif isinstance(tree, list):
        for v in tree:
            out |= ref_rules(v, parent)
    return out


class Obj:
    """An object with its pairs in order, duplicates kept (a server may use any of them)."""
    def __init__(self, pairs):
        self.pairs = pairs


def reject_constant(c):
    raise ValueError("not JSON: " + c)


def reference(body):
    """The rules an API server would see, or None if strict JSON rejects the body."""
    try:
        text = body.decode("utf-8")
        tree = json.loads(text, object_pairs_hook=Obj, parse_constant=reject_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if not isinstance(tree, Obj):
        return None
    return ref_rules(tree)


# ---- the generator --------------------------------------------------------------------------

KEYS = ["type", "mcp_servers", "MCP_Servers", "packages", "config", "source", "networking",
        "tools", "model", "stream", "messages", "content", "input_schema", "params",
        "requests", "resources", "environment", "name", "url", "Type", "tool_choice"]
TYPES = ["web_search_20250305", "web_fetch_20250910", "web_search", "WEB_SEARCH_x", "mcp_toolset",
         "mcp", "Mcp_unrestricted", "agent_toolset_20260401", "github_repository", "url", "URL",
         "limited", "unrestricted", "web_search_tool_result", "web_fetch_result", "text", "image",
         "document", "tool_use", "custom", " web_search_x", "web_search\u000b", "\tmcp",
         "github_repository ", "x" * 70 + "web_search", "web_search" + "x" * 70,
         "web_search_tool_result" + " " * 60 + "x", "url", "l\u0131mited", "web\u200bsearch"]


def gen_value(r, depth):
    c = r.random()
    if depth > 6 or c < 0.25:
        return r.choice([r.choice(TYPES), r.randint(-5, 5), True, None, 1.5, "plain", ""])
    if c < 0.45:
        return [gen_value(r, depth + 1) for _ in range(r.randint(0, 4))]
    pairs = []
    for _ in range(r.randint(0, 5)):
        k = r.choice(KEYS)
        if k in ("type", "Type") and r.random() < 0.7:
            pairs.append((k, r.choice(TYPES)))
        else:
            pairs.append((k, gen_value(r, depth + 1)))
    return Obj(pairs)


def esc_char(r, ch):
    o = ord(ch)
    if o > 0xFFFF:
        o -= 0x10000
        hi, lo = 0xD800 + (o >> 10), 0xDC00 + (o & 0x3FF)
        return "\\u%04x\\u%04x" % (hi, lo)
    f = "\\u%04X" if r.random() < 0.5 else "\\u%04x"
    return f % o


def enc_str(r, s, escape_p):
    out = []
    for ch in s:
        if ch in '"\\':
            out.append("\\" + ch)
        elif ord(ch) < 0x20:
            out.append(esc_char(r, ch) if r.random() < 0.8 else {"\n": "\\n", "\t": "\\t", "\r": "\\r", "\b": "\\b", "\f": "\\f"}.get(ch, esc_char(r, ch)))
        elif ch == "/" and r.random() < 0.3:
            out.append("\\/")
        elif r.random() < escape_p:
            out.append(esc_char(r, ch))
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def ws(r):
    return "".join(r.choice(" \t\n\r") for _ in range(r.choice([0, 0, 0, 1, 2])))


def ser(r, v, escape_p):
    if isinstance(v, Obj):
        parts = [ws(r) + enc_str(r, k, escape_p) + ws(r) + ":" + ws(r) + ser(r, x, escape_p) + ws(r) for k, x in v.pairs]
        return "{" + ",".join(parts) + "}" if parts else "{" + ws(r) + "}"
    if isinstance(v, list):
        return "[" + ",".join(ws(r) + ser(r, x, escape_p) + ws(r) for x in v) + "]"
    if isinstance(v, str):
        return enc_str(r, v, escape_p)
    if v is True:
        return "true"
    if v is None:
        return "null"
    return json.dumps(v)


def gen_big(r):
    """Bodies near and past the walk's caps (depth, values, escapes, size): it must refuse
    them as unreadable or answer, and in time, never hang or let a trailing rule slip by."""
    tail = r.choice(['"mcp_servers":[]', '"tools":[{"type":"web_search_x"}]', '"x":1'])
    kind = r.random()
    if kind < 0.25:
        d = r.choice([200, 255, 256, 257, 400])
        return ('{"a":' + "[" * d + "]" * d + "," + tail + "}").encode()
    if kind < 0.5:
        n = r.choice([1000, 70000, 149990, 150010, 300000])
        return ('{"a":[' + ",".join("0" for _ in range(n)) + "]," + tail + "}").encode()
    if kind < 0.75:
        n = r.choice([100, 16000, 16384, 16385, 40000])
        return ('{"' + "\\u0061" * 0 + '":0,"k":"' + "\\n" * n + '",' + tail + "}").encode().replace(b"\\\\", b"\\")
    n = r.choice([1 << 20, 8 << 20])
    return ('{"pad":"' + "x" * n + '",' + tail + "}").encode()


def gen_body(r):
    if r.random() < 0.01:
        return gen_big(r)
    v = gen_value(r, 0)
    while not isinstance(v, Obj):
        v = gen_value(r, 0)
    top = Obj(([("model", "m")] if r.random() < 0.9 else []) + v.pairs)
    if r.random() < 0.3:
        top.pairs.insert(r.randint(0, len(top.pairs)), ("tools", [gen_value(r, 2) for _ in range(r.randint(1, 3))]))
    s = ws(r) + ser(r, top, r.choice([0, 0, 0.1, 0.5, 1.0])) + ws(r)
    body = s.encode("utf-8", "surrogatepass")
    if r.random() < 0.25:
        body = mutate(r, body)
    return body


def mutate(r, b):
    b = bytearray(b)
    for _ in range(r.randint(1, 4)):
        op = r.random()
        if not b:
            break
        i = r.randrange(len(b))
        if op < 0.3:
            b[i] = r.randrange(256)
        elif op < 0.5:
            del b[i]
        elif op < 0.7:
            b[i:i] = r.choice([b'"', b"\\", b"{", b"}", b"[", b"]", b",", b":", b"\\u", b"\x00", b"\xef\xbb\xbf", b" "])
        else:
            j = r.randrange(len(b))
            b[i:i] = b[min(i, j):max(i, j)][:64]
    return bytes(b)


# ---- the driver -----------------------------------------------------------------------------

class Harness:
    def __init__(self, root):
        self.root = root
        self.start()

    def start(self):
        self.p = subprocess.Popen(["luajit", "test/fuzz/harness.lua"], cwd=self.root,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def run(self, body):
        try:
            self.p.stdin.write(b"%d\n" % len(body) + body)
            self.p.stdin.flush()
            line = self.p.stdout.readline().decode()
        except BrokenPipeError:
            line = ""
        if not line:
            self.start()
            return None
        kind, rest = line.rstrip("\n").split(" ", 1)
        rules, us = rest.rsplit(" ", 1)
        return kind, (set(rules.split(",")) - {""} if kind == "ok" else rules), int(us)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=20000)
    ap.add_argument("--seconds", type=float, default=0)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--out", default="fuzz-findings")
    ap.add_argument("--slow-ms", type=float, default=250)
    a = ap.parse_args()
    seed = a.seed if a.seed is not None else int.from_bytes(os.urandom(4), "big")
    r = random.Random(seed)
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    h = Harness(root)
    os.makedirs(a.out, exist_ok=True)
    seen, counts = set(), {"MISS": 0, "EXTRA": 0, "SLOW": 0, "CRASH": 0}
    n, valid, t0 = 0, 0, time.monotonic()
    while (a.seconds and time.monotonic() - t0 < a.seconds) or (not a.seconds and n < a.iterations):
        n += 1
        body = gen_body(r)
        ref = reference(body)
        got = h.run(body)
        finding = None
        if got is None:
            finding = ("CRASH", "")
        else:
            kind, rules, us = got
            if len(body) < 1 << 20 and us > a.slow_ms * 1000:
                finding = ("SLOW", "%d" % (us // 1000))
            elif ref is not None:
                valid += 1
                if kind == "ok" and not ref <= rules:
                    finding = ("MISS", ",".join(sorted(ref - rules)))
                elif kind == "ok" and not rules <= ref:
                    finding = ("EXTRA", ",".join(sorted(rules - ref)))
        if finding:
            counts[finding[0]] += 1
            key = finding
            if key not in seen:
                seen.add(key)
                name = "%s-%s-%d.json" % (finding[0], finding[1].replace(",", "+") or "x", n)
                with open(os.path.join(a.out, name), "wb") as f:
                    f.write(body)
                print("%-5s %s (iteration %d, %d bytes): %s" % (finding[0], finding[1], n, len(body), name), flush=True)
    print("seed %d: %d bodies, %d valid JSON, findings %s" % (seed, n, valid, counts))
    sys.exit(1 if counts["MISS"] or counts["CRASH"] else 0)


if __name__ == "__main__":
    main()
