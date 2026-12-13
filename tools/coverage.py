#!/usr/bin/env python3
"""Compare Ephyra and conventional tests over the same instrumented Rust binaries."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "test", "--locked", "--workspace", "--lib", "--tests"]


def output(*command):
    return subprocess.check_output(command, text=True)


def llvm_tools():
    if "LLVM_TOOLS" in os.environ:
        return Path(os.environ["LLVM_TOOLS"])
    lib = Path(output("rustc", "--print", "target-libdir").strip())
    return lib.parent / "bin"


def production_lines():
    # This workspace places in-file unit tests after the production code.
    for path in ROOT.glob("nebula-*/src/**/*.rs"):
        if path.name != "model_tests.rs":
            yield path, len(path.read_text().split("#[cfg(test)]", 1)[0].splitlines())


def measure(directory, objects, limits, test_args, go=False):
    directory.mkdir()
    os.environ["LLVM_PROFILE_FILE"] = str(directory / "%m-%p.profraw")
    subprocess.run([*CARGO, "--quiet", "--", *test_args], check=True)
    if go:
        subprocess.run(["nebula-protocol/tests/interop/release.sh", "--properties-only"], check=True)

    llvm = llvm_tools()
    merged = directory / "tests.profdata"
    subprocess.run([llvm / "llvm-profdata", "merge", "-sparse", *directory.glob("*.profraw"),
                    "-o", merged], check=True)
    report = output(llvm / "llvm-cov", "export", "-format=lcov", "-skip-functions",
                    f"-instr-profile={merged}", *objects, "-ignore-filename-regex=(/.cargo/|/target/|/rustc/|/tests/)")
    lines, covered = set(), set()
    for line in report.splitlines():
        if line.startswith("SF:"):
            path = Path(line[3:])
        elif line.startswith("DA:"):
            number, hits = map(int, line[3:].split(",")[:2])
            if number <= limits.get(path, 0):
                lines.add((path, number))
                if hits:
                    covered.add((path, number))
    return lines, covered


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--with-go", action="store_true", help="include pinned Go property tests")
    args = parser.parse_args()
    os.chdir(ROOT)
    if not (llvm_tools() / "llvm-cov").exists():
        parser.error("install matching LLVM tools with rustup component add llvm-tools-preview")
    os.environ.setdefault("EPHYRA_SEED", "1120")
    os.environ["RUSTFLAGS"] = "-C instrument-coverage"
    os.environ["CARGO_TARGET_DIR"] = str(ROOT / "target/coverage")
    with tempfile.TemporaryDirectory() as scratch:
        tmp = Path(scratch)
        os.environ["LLVM_PROFILE_FILE"] = str(tmp / "build-%m.profraw")
        artifacts = output(*CARGO, "--no-run", "--message-format=json-render-diagnostics")
        objects = []
        for line in artifacts.splitlines():
            artifact = json.loads(line)
            if artifact.get("executable") and artifact["profile"]["test"]:
                objects.extend(["-object", artifact["executable"]])
        limits = dict(production_lines())
        lines, base = measure(tmp / "base", objects, limits, ["--skip", "ephyra_"])
        other, properties = measure(tmp / "ephyra", objects, limits, ["ephyra_"], args.with_go)
        if not base or not properties or lines != other:
            raise RuntimeError("empty coverage or mismatched executable lines")

    print(f"{'Scope':20} {'Lines':>7} {'Other':>9} {'Ephyra':>9} {'Combined':>9} {'Added':>7}")
    for name in ["workspace", *sorted({p.relative_to(ROOT).parts[0] for p, _ in lines})]:
        scope = lines if name == "workspace" else {k for k in lines if k[0].is_relative_to(ROOT / name)}
        row = [len(s & scope) / len(scope) for s in (base, properties, base | properties)]
        print(f"{name:20} {len(scope):7} {row[0]:9.2%} {row[1]:9.2%} {row[2]:9.2%}"
              f" {len((properties - base) & scope):7}")


if __name__ == "__main__":
    main()
