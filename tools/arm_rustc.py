#!/usr/bin/env python3
"""Cargo RUSTC_WRAPPER for reproducible Cortex-M builds. See docs/RELEASING.md."""

import hashlib
import os
import sys

TARGET = "thumbv7em-none-eabihf"


def arguments(args, env):
    """Replace only Cargo's host-dependent crate disambiguator on ARM.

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
    return result


if __name__ == "__main__":
    compiler, *args = sys.argv[1:]
    os.execvp(compiler, [compiler, *arguments(args, os.environ)])
