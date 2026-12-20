"""Generate human-reviewable diagnostics from the workspace's fixture cases."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import difflib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
CARGO_PROGRESS = re.compile(r"^\s+(Checking|Compiling|Finished|Locking|Blocking) ")
# rustc names a lint's level once per lint; sniff-test's own lints are tool-scoped.
RUSTC_LINT = re.compile(r"`#\[(?:warn|deny|forbid)\(([a-z_]+)\)\]`|`-[WDF] ([a-z-]+)`")
SNIFF_TEST_RUSTC_LINTS = {"unfulfilled_lint_expectations"}


def fixture_cases(source, default_name):
    """Read directives from a fenced bless block in the leading crate docs."""
    cases = {}
    current = None
    fence = None
    active_bless = False
    start = None
    for number, line in enumerate(source.read_text().splitlines(), 1):
        line = line.lstrip()
        if not line:
            continue
        if not line.startswith("//!"):
            break
        directive = line[3:].strip()
        location = f"{source}:{number}"
        if fence is not None and directive == fence:
            fence = None
            continue
        if fence is None:
            opening = re.fullmatch(r"(`{3,})([^`]*)", directive)
            if opening:
                fence = opening[1]
                active_bless = opening[2].strip() == "bless"
                if active_bless:
                    if start is not None:
                        raise ValueError(f"{location}: duplicate bless block")
                    start = number
            continue
        if not active_bless or not directive:
            continue
        try:
            words = shlex.split(directive)
            key, values = words[0], words[1:]
            if key == "case":
                if len(values) != 1 or not re.fullmatch(r"[\w-]+", values[0]):
                    raise ValueError("expected case NAME")
                current = values[0]
                if current in cases:
                    raise ValueError(f"duplicate case {current!r}")
                cases[current] = (number, {})
                continue
            if current is None:
                current = default_name
                cases[current] = (number, {})
            options = cases[current][1]
            if key in options:
                raise ValueError(f"duplicate {key!r} option")
            if key == "args" and values:
                options[key] = values
            elif key == "cwd" and len(values) == 1 and not Path(values[0]).is_absolute():
                options[key] = values[0]
            elif key == "rustflags" and values:
                options[key] = " ".join(values)
            else:
                raise ValueError(f"invalid bless directive {directive!r}")
        except ValueError as error:
            raise ValueError(f"{location}: {error}") from error
    if fence and active_bless:
        raise ValueError(f"{source}:{start}: unterminated bless block")
    return cases or {default_name: (start or 1, {})}


def discover_cases(fixtures):
    """Every crate is a fixture except those under dep/ or target/."""
    cases = {}
    origins = {}
    for directory, dirs, files in os.walk(fixtures):
        dirs[:] = sorted(name for name in dirs if name not in {"dep", "target"})
        if "Cargo.toml" not in files:
            continue
        fixture = Path(directory)
        source = fixture / "src/lib.rs"
        if not source.is_file():
            source = fixture / "src/main.rs"
        relative = fixture.relative_to(fixtures)
        default_name = "_".join(relative.parts)
        for name, (line, options) in fixture_cases(source, default_name).items():
            location = f"{source}:{line}"
            if name in origins:
                raise ValueError(f"{location}: case {name!r} already defined at {origins[name]}")
            origins[name] = location
            cases[name] = dict(options, fixture=relative.as_posix())
    return cases


def run(binary, cwd, case, root, sysroot):
    env = os.environ.copy()
    for key in ("CARGO_MANIFEST_PATH", "CARGO_PRIMARY_PACKAGE", "CARGO_PKG_NAME",
                "CARGO_PKG_VERSION", "CARGO_TARGET_DIR", "SNIFF_TEST_MANIFEST"):
        env.pop(key, None)
    if "rustflags" in case:
        env["RUSTFLAGS"] = case["rustflags"]
    process = subprocess.run([binary, "--color", "never", "--message-format", "json", *case.get("args", [])],
                             cwd=cwd, env=env, capture_output=True, text=True)
    reports = [json.loads(line) for line in process.stdout.splitlines() if line.strip()]
    denied = any(f["level"] == "deny" for r in reports for f in r["findings"])
    # Compilation can fail before analysis produces a report. Review those
    # diagnostics through the same stderr snapshots as analysis findings.
    compile_error = process.returncode > 0 and "error: could not compile" in process.stderr
    if not compile_error and (not reports or process.returncode < 0 or (process.returncode and not denied)):
        raise ValueError(f"analysis failed (exit {process.returncode})\n{process.stderr}")

    stderr = "\n".join(line for line in process.stderr.splitlines() if not CARGO_PROGRESS.match(line))
    lints = {name.replace("-", "_") for match in RUSTC_LINT.finditer(stderr) for name in match.groups() if name}
    lints -= SNIFF_TEST_RUSTC_LINTS
    if lints:
        raise ValueError(f"rustc lints leaked into fixture output: {', '.join(sorted(lints))}; "
                         "allow them in the fixture")
    for path, replacement in [(root, "[FIXTURE]"), (root.parent, "[TEMP]"), (sysroot, "[SYSROOT]")]:
        stderr = stderr.replace(str(path.resolve()), replacement).replace(str(path), replacement)
    cargo_home = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    stderr = stderr.replace(str(cargo_home), "[CARGO_HOME]")
    stderr = re.sub(r"\[CARGO_HOME\]/registry/src/[^/]+/", "[CARGO_REGISTRY]/", stderr)
    stderr = re.sub(r"\[[a-f0-9]{10}\]", "[TRACE-ID]", stderr)
    stderr = stderr.strip("\n")
    return stderr + "\n" if stderr.strip() else ""


def ignore_artifacts(fixture, directory, names):
    parent = Path(directory)
    in_dep = "dep" in parent.relative_to(fixture).parts
    return [name for name in names if name.endswith((".stderr", ".justified"))
            or (name == "target" and (parent / "Cargo.toml").is_file())
            or (not in_dep and name != "dep" and (parent / name / "Cargo.toml").is_file())]


# A standalone //~ introduces a justification comment in the applied run.
# The baseline blanks it so diagnostics keep the checked-in line numbers.
JUSTIFICATION = re.compile(rb"^([ \t]*)//~([^\r\n]*)(\r?\n|$)", re.MULTILINE)


def review_case(fixture, case, binary, sysroot, *, apply):
    # Mirror tests/fixtures under tests/ so relative paths to workspace crates still resolve.
    with tempfile.TemporaryDirectory(prefix="sniff-bless-", dir=TESTS) as temporary:
        root = Path(temporary) / fixture.relative_to(TESTS / "fixtures")
        shutil.copytree(fixture, root, ignore=lambda d, names: ignore_artifacts(fixture, d, names))
        annotated = False
        for source in root.rglob("*.rs"):
            contents = source.read_bytes()
            replacement = rb"\1//\2\3" if apply else rb"\3"
            rewritten, count = JUSTIFICATION.subn(replacement, contents)
            if count:
                source.write_bytes(rewritten)
                annotated = True
        cwd = root / case.get("cwd", "")
        return run(binary, cwd, case, root, sysroot), annotated


def write_review(output, review):
    if review is None:
        output.unlink(missing_ok=True)
        return
    data = review.encode()
    if output.exists() and output.read_bytes() == data:
        return
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as staged:
        staged.write(data)
    os.replace(staged.name, output)


def compare_review(output, review):
    issue = ""
    try:
        saved = output.read_bytes()
    except FileNotFoundError:
        if review is None:
            return None
        issue = f"missing snapshot: {output}\n"
        saved = b""
    if review is None:
        issue = f"unexpected snapshot: {output}\n"
        review = ""
    if not issue and saved == review.encode():
        return None
    diff = difflib.unified_diff(
        saved.decode(errors="backslashreplace").splitlines(keepends=True),
        review.splitlines(keepends=True),
        fromfile=f"{output} (saved)", tofile=f"{output} (generated)",
    )
    return issue + "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
                   for line in diff)


def case_reviews(name, case, binary, sysroot):
    fixture = TESTS / "fixtures" / case["fixture"]
    baseline, annotated = review_case(fixture, case, binary, sysroot, apply=False)
    justified = None
    if annotated:
        justified, _ = review_case(fixture, case, binary, sysroot, apply=True)
    return {fixture / f"{name}.stderr": baseline or None,
            fixture / f"{name}.justified": justified}


def main():
    parser = argparse.ArgumentParser(description=__doc__, usage="%(prog)s [test] [case]")
    parser.add_argument("action_or_case", nargs="?", metavar="test",
                        help="compare saved diagnostics (default: update snapshots)")
    parser.add_argument("case", nargs="?")
    args = parser.parse_args()
    check = args.action_or_case == "test"
    if args.case and not check:
        parser.error("expected a single fixture case, or test [case]")
    name = args.case if check else args.action_or_case
    try:
        cases = discover_cases(TESTS / "fixtures")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if name and name not in cases:
        parser.error(f"unknown fixture case {name!r}")
    build = subprocess.run(["cargo", "build", "-p", "sniff-test", "--bins", "--message-format=json-render-diagnostics"],
                           cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True)
    artifacts = [json.loads(line) for line in build.stdout.splitlines()]
    binary = next(a["executable"] for a in artifacts if a.get("executable") and a["target"]["name"] == "cargo-sniff-test")
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], cwd=ROOT, text=True).strip())

    def status(symbol, color, stream):
        if stream.isatty() and not os.environ.get("NO_COLOR"):
            return f"\033[{color}m{symbol}\033[0m"
        return symbol

    passed = status("✓", 32, sys.stdout)
    failed = status("✗", 31, sys.stderr)

    def generate(key):
        try:
            reviews = case_reviews(key, cases[key], binary, sysroot)
            if check:
                differences = [compare_review(path, review) for path, review in reviews.items()]
                if any(differences):
                    details = "\n".join(d.rstrip("\n") for d in differences if d)
                    print(f"{failed} {key}\n{details}", file=sys.stderr, flush=True)
                    return False
                print(f"{passed} {key}", flush=True)
            else:
                for path, review in reviews.items():
                    write_review(path, review)
                print(f"blessed {key}", flush=True)
            return True
        except (OSError, ValueError) as error:
            print(f"{failed} {key}\n{error}", file=sys.stderr, flush=True)
            return False

    with ThreadPoolExecutor(max_workers=3) as pool:
        return all(list(pool.map(generate, [name] if name else cases)))


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
