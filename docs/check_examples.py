"""Compare the docs with the source of the package.

Run from the repository root: python3 docs/check_examples.py
It reads the source as text and AST, and never imports the package.
It exits with 1 when a table, a quoted message or a command differs.
"""
import ast
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "hivemind_bus_client"
DOCS = ROOT / "docs"
PAGES = {p.name: p.read_text() for p in sorted(DOCS.glob("*.md"))}
PAGES["README.md"] = (ROOT / "README.md").read_text()
SOURCE = {p.name: p.read_text() for p in PKG.glob("*.py")}
TREES = {name: ast.parse(text) for name, text in SOURCE.items()}
FAILURES = []
COUNT = 0


def check(ok, message):
    global COUNT
    COUNT += 1
    if not ok:
        FAILURES.append(message)


def table(page, header):
    """The rows of the table whose header row starts with `header`."""
    lines = PAGES[page].splitlines()
    for i, line in enumerate(lines):
        if line.startswith(header):
            rows = []
            for row in lines[i + 2:]:
                if not row.lstrip().startswith("|"):
                    break
                rows.append([c.strip() for c in row.strip().strip("|").split("|")])
            return rows
    check(False, f"{page}: no table '{header}'")
    return []


def code(cell):
    return re.findall(r"`([^`]*)`", cell)


def klass(module, name):
    return next(n for n in TREES[module].body
                if isinstance(n, ast.ClassDef) and n.name == name)


def signature(module, cls, method="__init__"):
    """{argument: default source text} of a method."""
    func = next(n for n in klass(module, cls).body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                and n.name == method)
    args = func.args.args[1:]
    defaults = [None] * (len(args) - len(func.args.defaults)) + func.args.defaults
    return {a.arg: None if d is None else ast.unparse(d)
            for a, d in zip(args, defaults)}


def fields(module, cls):
    return {n.target.id: None if n.value is None else ast.unparse(n.value)
            for n in klass(module, cls).body if isinstance(n, ast.AnnAssign)}


def constants(module):
    out = {}
    for node in TREES[module].body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            try:
                out[node.targets[0].id] = ast.literal_eval(node.value)
            except ValueError:
                pass
    return out


def enum_values(module, cls):
    return {n.targets[0].id: ast.literal_eval(n.value)
            for n in klass(module, cls).body if isinstance(n, ast.Assign)}


# README and index link every page
for page in (p for p in PAGES if p not in ("README.md", "index.md")):
    check(f"(docs/{page})" in PAGES["README.md"], f"README.md: no link to {page}")
    check(f"({page})" in PAGES["index.md"], f"index.md: no link to {page}")

# the figure numbers
sizes = json.loads((DOCS / "img/encoding-sizes-results.json").read_text())["bytes"]
for page in ("index.md", "messages.md"):
    found = re.findall(r"(\d+) bytes", PAGES[page].split("<img alt=")[1].split("src=")[0])
    expected = [str(sizes[k]) for k in
                ("binary frame, compressed", "JSON text", "legacy AES-GCM, JSON-HEX")]
    check(found == expected, f"{page}: figure text {found} != {expected}")

# constructor table of the sync client
sync = signature("client.py", "HiveMessageBusClient")
client_consts = constants("client.py")
documented = {}
for row in table("install-and-connect.md", "| Argument |"):
    documented[code(row[0])[0]] = code(row[1])[0]
check(set(documented) == set(sync),
      f"install: arguments differ: {set(documented) ^ set(sync)}")
for name, default in documented.items():
    actual = sync.get(name)
    actual = str(client_consts.get(actual, actual))
    check(default.replace('"', "'") == actual.replace('"', "'"),
          f"install: {name} default {default} != {actual}")

# the async and HTTP clients
asynchronous = signature("async_client.py", "AsyncHiveMessageBusClient")
check(set(sync) - set(asynchronous) == {"websocket_connect_timeout"},
      "install: async arguments differ by more than websocket_connect_timeout")
http = signature("http_client.py", "HiveMindHTTPClient")
http_consts = constants("http_client.py")
for row in table("polling-client.md", "| Argument |"):
    for name in code(row[0]):
        check(name in http, f"polling: no argument {name}")
    if len(code(row[0])) == 1 and code(row[1]):
        name = code(row[0])[0]
        actual = http[name]
        actual = str(http_consts.get(actual, actual))
        check(code(row[1])[0].replace('"', "'") == actual.replace('"', "'"),
              f"polling: {name} default {code(row[1])[0]} != {actual}")
retries = signature("http_client.py", "HiveMindHTTPClient", "connect")["handshake_max_retries"]
retries = str(http_consts.get(retries, retries))
check(f"handshake_max_retries={retries})" in PAGES["polling-client.md"],
      f"polling: handshake_max_retries default is {retries}")
for row in table("polling-client.md", "| Endpoint |"):
    check(code(row[0])[0] in SOURCE["http_client.py"], f"polling: no endpoint {row[0]}")

# identity keys
for row in table("identity.md", "| Key | Set by |"):
    for key in code(row[0]):
        check(f'"{key}"' in SOURCE["identity.py"], f"identity: no key {key}")

# CLI commands and options
scripts = TREES["scripts.py"]
commands, group = {}, set()
for func in (n for n in scripts.body if isinstance(n, ast.FunctionDef)):
    options, name = set(), None
    for deco in (d for d in func.decorator_list if isinstance(d, ast.Call)):
        attr = getattr(deco.func, "attr", "")
        if attr == "option":
            options.add(deco.args[0].value)
        elif attr == "command":
            name = next(k.value.value for k in deco.keywords if k.arg == "name")
        elif attr == "group":
            group_func = func.name
    if name:
        commands[name] = options
    elif func.name == "hmclient_cmds":
        group = options
listed = [code(r[0])[0] for r in table("cli.md", "| Command |")]
check(sorted(listed) == sorted(commands), f"cli: commands {listed} != {sorted(commands)}")
check(group == {"--app", "--shared"}, f"cli: group options are {group}")

sections = dict(re.findall(r"^## (.+?)\n(.*?)(?=^## |\Z)", PAGES["cli.md"],
                           re.M | re.S))
shared = {r[0].strip("`") for r in table("cli.md", "| Option | Default |")}
for name in ("terminal", "send-mycroft", "escalate", "propagate", "ping"):
    check(shared <= commands[name], f"cli: {name} lacks {shared - commands[name]}")
check(commands["terminal"] == shared, "cli: terminal has more than the shared options")
for name in ("set-identity", "test-identity", "forget-server", "ping"):
    rows = re.findall(r"^\| `(--[a-z-]+)` \|", sections.get(name, ""), re.M)
    own = commands[name] - (shared if name == "ping" else set())
    check(set(rows) == own, f"cli: {name} options {rows} != {sorted(own)}")

# every hivemind-client command line in a bash block
for page, text in PAGES.items():
    for block in re.findall(r"```bash\n(.*?)```", text, re.S):
        for line in block.replace("\\\n", " ").splitlines():
            words = line.strip().split()
            if not words or words[0] != "hivemind-client":
                continue
            words = words[1:]
            while words and words[0] in group:
                words = words[2 if words[0] == "--app" else 1:]
            check(bool(words) and words[0] in commands, f"{page}: bad command: {line}")
            if words and words[0] in commands:
                for word in words[1:]:
                    if word.startswith("--"):
                        check(word in commands[words[0]],
                              f"{page}: {words[0]} has no {word}")

# imports and constructor keywords in python blocks
modules = {name[:-3]: {n.name for n in tree.body
                       if isinstance(n, (ast.ClassDef, ast.FunctionDef))}
           for name, tree in TREES.items()}
exported = set().union(*modules.values())
for page, text in PAGES.items():
    for block in re.findall(r"^ *```python\n(.*?)^ *```", text, re.S | re.M):
        indent = len(block) - len(block.lstrip(" "))
        tree = ast.parse("\n".join(line[indent:] for line in block.splitlines()))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module.startswith("hivemind_bus_client"):
                part = node.module.partition(".")[2]
                names = modules.get(part, set()) if part else exported
                for alias in node.names:
                    check(alias.name in names, f"{page}: no {node.module}.{alias.name}")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                accepted = {"HiveMessageBusClient": sync,
                            "AsyncHiveMessageBusClient": asynchronous,
                            "HiveMindHTTPClient": http}.get(node.func.id)
                if accepted:
                    for kw in node.keywords:
                        check(kw.arg in accepted, f"{page}: {node.func.id} has no {kw.arg}")

# message types, codes and binary subtypes
types = enum_values("message.py", "HiveMessageType")
int2type = next(n.value for n in TREES["serialization.py"].body
                if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "_INT2TYPE")
codes = {v.attr: ast.literal_eval(k) for k, v in zip(int2type.keys, int2type.values)}
rows = table("messages.md", "| Type | Value |")
check({code(r[0])[0] for r in rows} == set(types), "messages: type names differ")
for row in rows:
    name = code(row[0])[0]
    check(code(row[1])[0] == types.get(name), f"messages: value of {name}")
    expected = str(codes[name]) if name in codes else "none"
    check(row[2] == expected, f"messages: code of {name} is {expected}")
wire = {code(r[1])[0]: int(r[0]) for r in table("wire-format.md", "| Code | Type |")}
check(wire == codes, f"wire-format: type codes differ: {wire} != {codes}")
subtypes = enum_values("message.py", "HiveMindBinaryPayloadType")
documented = {code(r[0])[0]: int(r[1]) for r in table("messages.md", "| Name | Value |")}
check(documented == subtypes, f"messages: binary subtypes differ: {documented}")

# the frame example: the bit table gives the hex bytes
bits = ""
for row in table("wire-format.md", "| Bits | Value |"):
    bits += "".join(code(row[0])).replace(" ", "")
frame = re.search(r"The frame is the 7 bytes `([0-9a-f]+)`", PAGES["wire-format.md"]).group(1)
check(len(bits) == 56 and f"{int(bits, 2):014x}" == frame,
      f"wire-format: bit table does not give {frame}")
check(int(bits[6:11], 2) == codes["BINARY"], "wire-format: type code of the example")
limit = constants("serialization.py")["MAX_METADATA_BYTES"]
check(f"maximum is {limit} " in PAGES["wire-format.md"], f"wire-format: metadata limit {limit}")

# decorators
decorators = {n.name for n in TREES["decorators.py"].body
              if isinstance(n, ast.FunctionDef)}
named = set(re.findall(r"`(on_[a-z_]+)`", PAGES["messages.md"].split("## Decorators")[1]))
check(named == decorators, f"messages: decorators differ: {named ^ decorators}")

# NodeInfo, trusted keys and protocol defaults
documented = [code(r[0])[0] for r in table("routing-and-peers.md", "| Field | Content |")]
check(documented == list(fields("hive_map.py", "NodeInfo")), "routing: NodeInfo fields")
identity_methods = {n.name for n in klass("identity.py", "NodeIdentity").body
                    if isinstance(n, ast.FunctionDef)}
for row in table("routing-and-peers.md", "| Call | Result |"):
    name = code(row[0])[0].split("(")[0]
    check(name in identity_methods, f"routing: no NodeIdentity.{name}")
protocol = fields("protocol.py", "HiveMindSlaveProtocol")
for name in ("cascade_timeout", "query_timeout"):
    default = f"{float(protocol[name]):g}"
    check(re.search(rf"{name}` seconds \(default {default}\)", PAGES["routing-and-peers.md"]),
          f"routing: {name} default is {default}")

# Noise constants
noise = constants("noise.py")
for value in (noise["NOISE_PATTERN_XX"], noise["NOISE_PATTERN_KK"],
              noise["NOISE_SUITE_CHACHA"], noise["NOISE_SUITE_AESGCM"],
              noise["NOISE_PSK_CACHE_SUFFIX"], f"at most {noise['_MAX_CACHE_ENTRIES']} entries"):
    check(value in PAGES["security.md"], f"security: missing {value}")
for name in ("CHUNK_SIZE", "FIRST_CHUNK_SIZE"):
    check(re.search(rf"\b{noise[name]} bytes \(`{name}`\)", PAGES["messages.md"]),
          f"messages: {name} is {noise[name]}")
check("time_cost=3, memory_cost=64 MiB" in SOURCE["noise.py"]
      and "`time_cost=3` and `memory_cost=64 MiB`" in PAGES["security.md"],
      "security: argon2id cost")


# quoted messages come from string literals of the source
def templates():
    """Each line of each string literal, with a wildcard for each field."""
    out = []
    for tree in TREES.values():
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                parts = [p.value if isinstance(p, ast.Constant) else "\0"
                         for p in node.values]
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                parts = [node.value]
            else:
                continue
            for line in "".join(parts).split("\n"):
                if len(line.replace("\0", "").strip()) >= 12:
                    out.append(line)
    return out


TEMPLATES = templates()
# reasons that hivemind-core sends, so they are not literals of this package
SERVER_REASONS = {"invalid api key", "too many failed handshakes",
                  "client Noise static key contradicts the pinned key"}


def quoted(line):
    line = line.removeprefix("ERROR - ")  # the level of a log line
    line = re.sub(r"^(Error|ValueError|RuntimeError|ImportError|ConnectionRefusedError): ",
                  "", line)
    if line in SERVER_REASONS:
        return True
    # the repair command that the client builds in a pinned-key refusal
    if re.fullmatch(r"hivemind-client( --app \S+)? forget-server( --pinned-key \S+)?", line):
        return "forget-server" in commands
    for template in TEMPLATES:
        pattern = "(.*?)".join(re.escape(p) for p in template.split("\0"))
        match = re.fullmatch(pattern, line)
        if match and all(" " not in g or quoted(g) or g.startswith("Noise_")
                         for g in match.groups()):
            return True
    return False


for page, text in PAGES.items():
    for block in re.findall(r"^ *```text\n(.*?)^ *```", text, re.S | re.M):
        if block.startswith(("[padding", "~/.config")):
            continue
        for line in block.splitlines():
            check(quoted(line.strip()), f"{page}: not a message of the source: {line.strip()}")

# extras
project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
extras = {k: {re.split(r"[<>=!\[; ]", d)[0] for d in v}
          for k, v in project["optional-dependencies"].items()}
documented = {code(r[0])[0]: set(code(r[1])) for r in table("contributing.md", "| Extra |")}
check(documented == extras, f"contributing: extras differ: {documented} != {extras}")

for failure in FAILURES:
    print("FAIL", failure)
print(f"check_examples: {COUNT} comparisons of {len(PAGES)} pages, {len(FAILURES)} differences")
sys.exit(1 if FAILURES else 0)
