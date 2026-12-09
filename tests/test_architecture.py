from __future__ import annotations

import builtins
import dis
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CORE_PATH = ROOT / "ConnectU.py"


def load_core():
    spec = importlib.util.spec_from_file_location(
        "connectu_architecture_test_core",
        CORE_PATH,
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load ConnectU.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ArchitectureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.core = load_core()

    def test_school_configs_use_directories(self) -> None:
        profiles = self.core.list_school_profiles(ROOT / "schools")
        self.assertEqual(
            {"cqu", "hitsz", "nju", "scu", "thu"},
            {school_id for school_id, _, _ in profiles},
        )
        for school_id, _, path in profiles:
            self.assertEqual("config.toml", path.name)
            self.assertEqual(school_id.casefold(), path.parent.name.casefold())

    def test_all_builtin_profiles_load(self) -> None:
        for school_id in ("cqu", "hitsz", "nju", "scu", "thu"):
            profile = self.core.load_school_profile(
                school_id,
                ROOT / "schools",
            )
            self.assertEqual(school_id, profile["id"])
            self.assertFalse(profile.get("requires_external", False))
            upper_profile = self.core.load_school_profile(
                school_id.upper(),
                ROOT / "schools",
            )
            self.assertEqual(school_id, upper_profile["id"])

    def test_builtin_driver_contracts(self) -> None:
        required = {
            "validate",
            "describe",
            "needs_username",
            "supports_qr",
            "precheck",
            "login",
            "report_result",
        }
        for name in ("srun", "drcom", "ruijie", "external"):
            driver = self.core.load_driver(name)
            self.assertTrue(
                required.issubset(vars(driver)),
                f"{name} driver is missing its public interface",
            )
            missing_globals: set[str] = set()
            for value in vars(driver).values():
                code = getattr(value, "__code__", None)
                if code is None:
                    continue
                for instruction in dis.get_instructions(code):
                    if instruction.opname != "LOAD_GLOBAL":
                        continue
                    if (
                        instruction.argval not in vars(driver)
                        and not hasattr(builtins, instruction.argval)
                    ):
                        missing_globals.add(instruction.argval)
            self.assertFalse(
                missing_globals,
                f"{name} driver has unresolved globals: {missing_globals}",
            )

    def test_core_driver_delegation(self) -> None:
        hidden = self.core.read_hidden_input(
            '<input id="token" value="abc123">',
            "token",
        )
        self.assertEqual("abc123", hidden)

    def test_add_school_renders_external_flag(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "connectu_add_school_test",
            ROOT / "add_school.py",
        )
        if spec is None or spec.loader is None:
            self.fail("cannot load add_school.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        profile = self.core.load_school_profile(
            "cqu",
            ROOT / "schools",
        )
        rendered = module.render_school_toml(profile)
        self.assertIn("requires_external = false", rendered)

    def test_ruijie_known_vector(self) -> None:
        profile = self.core.load_school_profile(
            "scu",
            ROOT / "schools",
        )
        driver = self.core.load_driver("ruijie")
        actual = driver.ruijie_encrypt_password(
            "password9977",
            "eef900330a8987f0957c14c756513384",
            profile["ruijie"]["rsa_modulus"],
        )
        expected = (
            "0f8c069affb97231446dce90164fd7d5"
            "32b6e1a9fbe1d57e3d9f0794cc66b38e"
            "7161ba998541202189626c132989e3ba"
            "ab7f27f361ad5b4aca9589d42af9046a"
            "31a1ced0f46687f37175917d6563962a"
            "95937b283b725ab218d90b43777db40b"
            "0325baa07447a21baa892d9606324198"
            "5df2af279928d742ea29dd6f0174e12f"
        )
        self.assertEqual(expected, actual)

    def test_external_request_boundary(self) -> None:
        config = """\
schema = 1
id = "sample"
name = "Sample University"
portal_driver = "external"
identity_driver = "local"
requires_external = true

[external]
program = "mentohust"
protocol = "ruijie-l2"
arguments = ["--auth", "ruijie"]
"""
        with tempfile.TemporaryDirectory() as temporary:
            schools_dir = Path(temporary) / "schools"
            school_dir = schools_dir / "SAMPLE"
            school_dir.mkdir(parents=True)
            (school_dir / "config.toml").write_text(
                config,
                encoding="utf-8",
            )
            profile = self.core.load_school_profile(
                "sample",
                schools_dir,
            )
            driver = self.core.load_driver("external")
            request = self.core.DriverRequest(
                session=object(),
                profile=profile,
                username="20260001",
                options={"no_ping": True},
            )
            payload = driver.build_request(request)
            self.assertEqual("mentohust", payload["program"])
            self.assertEqual("ruijie-l2", payload["protocol"])
            self.assertEqual("20260001", payload["username"])


if __name__ == "__main__":
    unittest.main()
