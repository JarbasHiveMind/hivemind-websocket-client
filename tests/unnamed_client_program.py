"""Programs that build a client without ``identity=``, run as real processes.

The name of a program comes from how it was started, so these tests need a
real ``__main__``: a script, ``python -m``, ``python -c`` and a command that
is installed in a virtual environment.
"""
import json
import os
import subprocess
import sys
import textwrap
import venv
from pathlib import Path

import hivemind_bus_client

#: Builds the client named by argv, reports, connects, and reports again.
BODY = textwrap.dedent('''
    import asyncio, json, os, sys
    from pathlib import Path

    def run():
        kind, host, port = sys.argv[1:4]
        creds = dict(key="k", password="correct-horse-battery-staple-92",
                     host=host, port=int(port), self_signed=False)
        home = Path(os.environ["HOME"])
        if kind == "http":
            from hivemind_bus_client.http_client import HiveMindHTTPClient as Client
        elif kind == "async":
            from hivemind_bus_client.async_client import AsyncHiveMessageBusClient as Client
        else:
            from hivemind_bus_client.client import HiveMessageBusClient as Client
        client = Client(**creds)
        report = {"app_name": client.identity.app_name,
                  "path": client.identity.IDENTITY_FILE.path,
                  # ovos_config makes an empty ~/.config/mycroft on import
                  "before_connect": [str(p) for p in home.rglob("*")
                                     if p.is_file() or "hivemind" in p.name]}

        async def go():
            await client.connect(handshake_max_retries=2)
            report["pattern"] = client.protocol._noise_pattern
            await client.close()
        try:
            if kind == "async":
                asyncio.run(go())
            else:
                client.connect(handshake_max_retries=2)
                report["pattern"] = client.protocol._noise_pattern
            report["error"] = None
        except Exception as e:
            report["error"] = [type(e).__name__, str(e)]
        if report["error"] is None:
            report["pins"] = client.identity.pinned_noise_keys
            if kind == "sync":
                client.close()
        print("REPORT" + json.dumps(report), flush=True)
        os._exit(0)
''')
SCRIPT = BODY + "\nrun()\n"


def run(home, argv, kind="http", host="http://127.0.0.1", port=1, cwd=None,
        stdin=None):
    """Run a program with ``home`` as its HOME; return (report, output)."""
    home.mkdir(exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("XDG_")}
    env.update(HOME=str(home), PYTHONDONTWRITEBYTECODE="1",
               PYTHONPATH=str(Path(hivemind_bus_client.__file__).parent.parent))
    done = subprocess.run([*map(str, argv), kind, host, str(port)], env=env,
                          cwd=cwd or home.parent, capture_output=True,
                          input=stdin,
                          text=True, timeout=120)
    output = done.stdout + done.stderr
    lines = [li for li in done.stdout.splitlines() if li.startswith("REPORT")]
    assert lines, output
    return json.loads(lines[-1][len("REPORT"):]), output


def write(path, text=SCRIPT):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def install(folder):
    """A virtual environment with two installed packages; return its bin folder.

    ``docsat`` is an application with the command ``docsat-cmd``. ``dochost``
    has the command ``dochost-cmd``, which runs a script that it is given, as
    a test runner or an ASGI server does.
    """
    venv.create(folder, with_pip=False, symlinks=True)
    bin_folder = folder / "bin"
    packages = Path(subprocess.check_output(
        [bin_folder / "python", "-c",
         "import sysconfig; print(sysconfig.get_path('purelib'))"],
        text=True).strip())
    # the dependencies come from the environment that runs the tests
    parents = [p for p in sys.path if p.endswith(("site-packages", "dist-packages"))]
    write(packages / "parent.pth",
          "".join(f"import site; site.addsitedir({p!r})\n" for p in parents))

    write(packages / "docsat/__init__.py", "")
    write(packages / "docsat/app.py", BODY)
    write(packages / "docsat/__main__.py", "from docsat.app import run\nrun()\n")
    write(packages / "dochost/__init__.py", "")
    write(packages / "dochost/app.py",
          "import importlib, sys\n\ndef run():\n    sys.path.insert(0, '')\n"
          "    importlib.import_module(sys.argv.pop(1))\n")
    write(packages / "dochost/__main__.py", "from dochost.app import run\nrun()\n")
    for name in ("docsat", "dochost"):
        info = packages / f"{name}-1.0.dist-info"
        write(info / "METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
        write(info / "entry_points.txt",
              f"[console_scripts]\n{name}-cmd = {name}.app:run\n")
        # the wrapper that an installer writes for a console script
        write(bin_folder / f"{name}-cmd",
              f"#!{bin_folder}/python\nimport sys\nfrom {name}.app import run\n"
              f"if __name__ == '__main__':\n    sys.exit(run())\n").chmod(0o755)
    return bin_folder
