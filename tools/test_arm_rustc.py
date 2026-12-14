"""Check which arguments the Cortex-M reproducibility wrapper may change."""

import unittest

from arm_rustc import TARGET, arguments


class ArmRustc(unittest.TestCase):
    env = {"CARGO_PKG_NAME": "example", "CARGO_PKG_VERSION": "1.0.0"}
    target = ["--target", TARGET, "--crate-name", "example", "--crate-type", "lib"]

    def test_host_builds_and_cargo_probes_are_unchanged(self):
        for args in [
            ["-vV"],
            ["--target", TARGET, "--print=cfg"],
            ["--crate-name", "build_script_build", "-C", "metadata=host"],
            ["--crate-name", "macros", "--crate-type", "proc-macro", "-Cmetadata=host"],
            ["--target", "x86_64-unknown-linux-gnu", "--crate-name", "example", "-Cmetadata=host"],
        ]:
            self.assertEqual(arguments(args, self.env), args)
        probe = self.target + ["-Cmetadata=probe"]
        self.assertEqual(arguments(probe, {}), probe)

    def test_only_the_crate_disambiguator_changes(self):
        args = self.target + [
            "--emit=dep-info,metadata,link", "-C", "metadata=linux",
            "-C", "extra-filename=-123", "--extern", "dep=/tmp/libdep-123.rlib",
        ]
        actual = arguments(args, self.env)
        i = args.index("metadata=linux")
        self.assertRegex(actual[i], "^metadata=[0-9a-f]{16}$")
        self.assertEqual(actual[:i] + actual[i+1:], args[:i] + args[i+1:])
        mac = self.target + ["-Cmetadata=mac"]
        self.assertEqual(arguments(mac, self.env)[-1], "-C" + actual[i])

    def test_package_target_and_feature_identity(self):
        def key(args, **env):
            return arguments(args + ["-Cmetadata=test"], {**self.env, **env})[-1]

        a, b = ["--cfg", 'feature="a"'], ["--cfg", 'feature="b"']
        self.assertEqual(key(self.target + a + b), key(self.target + b + a))
        self.assertEqual(key(self.target), key(self.target + ["--cfg", "catcard_repro_v2"]))
        keys = {
            key(self.target), key(self.target + a), key(self.target + b),
            key(self.target, CARGO_PKG_NAME="other"),
            key(self.target, CARGO_PKG_VERSION="2.0.0"),
            key(self.target[:-1] + ["bin"]),
            key(["other" if arg == "example" else arg for arg in self.target]),
        }
        self.assertEqual(len(keys), 7)

    def test_target_source_paths_use_stable_names(self):
        env = dict(self.env, CARGO="/local/rust-host/bin/cargo", CARGO_HOME="/local/cache")
        args = self.target + ["-Cmetadata=host"]
        result = arguments(args, env)
        self.assertIn("--remap-path-prefix=/local/rust-host=/rust", result)
        self.assertIn("--remap-path-prefix=/local/cache=/cargo", result)
        self.assertTrue(any(arg.endswith("=/catcard") for arg in result))
        self.assertEqual(arguments(["-vV"], env), ["-vV"])


if __name__ == "__main__":
    unittest.main()
