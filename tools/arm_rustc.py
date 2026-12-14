#!/usr/bin/env python3
"""Cargo RUSTC_WRAPPER for reproducible Cortex-M builds. See docs/RELEASING.md."""

import hashlib
import os
from pathlib import Path
import sys

TARGET = "thumbv7em-none-eabihf"


def source_paths(project, cargo_home, sysroot):
    """Give source locations embedded in app panic messages stable names."""
    roots = [(project, "/catcard"), (cargo_home, "/cargo"), (sysroot, "/rust")]
    # rustc uses the last matching prefix. A project can live inside CARGO_HOME.
    return [
        f"--remap-path-prefix={root}={label}"
        for root, label in sorted(roots, key=lambda item: len(item[0].parts))
    ]


def arguments(args, env):
    """Stabilize crate identifiers and embedded source paths on ARM.

    Build scripts and proc macros run on the host and retain their original
    identities. Cargo still controls artifact filenames and dependency paths.
    """
    def values(flag):
        return [value for opt, value in zip(args, args[1:]) if opt == flag]

    if values("--target") != [TARGET] or not values("--crate-name") or "CARGO_PKG_NAME" not in env:
        return args

    # Use the package and target identities in the locked dependency graph.
    # Sort features because their order in the command line is immaterial.
    identity = [
        env["CARGO_PKG_NAME"], env["CARGO_PKG_VERSION"],
        *values("--crate-name"), *values("--crate-type"),
        *sorted(cfg for cfg in values("--cfg") if cfg.startswith("feature=")),
    ]
    key = hashlib.sha256("\0".join(identity).encode()).hexdigest()[:16]
    result = args.copy()
    for i, arg in enumerate(args):
        if i and args[i - 1] == "-C" and arg.startswith("metadata="):
            result[i] = "metadata=" + key
        elif arg.startswith("-Cmetadata="):
            result[i] = "-Cmetadata=" + key
    # Cargo supplies its own toolchain binary path to rustc. On our pinned
    # rustup toolchain this is <sysroot>/bin/cargo, even for host wrappers.
    if "CARGO" in env:
        result.extend(
            source_paths(
                Path(__file__).resolve().parents[1],
                Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve(),
                Path(env["CARGO"]).resolve().parents[1],
            )
        )
    return result


if __name__ == "__main__":
    compiler, *args = sys.argv[1:]
    os.execvp(compiler, [compiler, *arguments(args, os.environ)])
