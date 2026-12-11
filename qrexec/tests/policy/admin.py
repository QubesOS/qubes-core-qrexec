#
# The Qubes OS Project, https://www.qubes-os.org/
#
# Copyright (C) 2020 Paweł Marczewski <pawel@invisiblethingslab.com>
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public
# License along with this library; if not, see <https://www.gnu.org/licenses/>.
#

from pathlib import Path
import tempfile

import pytest

from qrexec.policy.admin import (
    PolicyAdmin,
    PolicyAdminFileNotFoundException,
    PolicyAdminInvalidFileNameException,
    PolicyAdminProtocolException,
    PolicyAdminSyntaxException,
    PolicyAdminTokenException,
    compute_token,
)

# Disable warnings that conflict with Pytest's use of fixtures.
# pylint: disable=redefined-outer-name


@pytest.fixture
def policy_dir():
    with tempfile.TemporaryDirectory() as dir_name:
        policy_dir = Path(dir_name)
        (policy_dir / "include").mkdir()
        yield policy_dir


@pytest.fixture
def api(policy_dir):
    return PolicyAdmin(policy_dir)


def test_api_basic(api):
    with pytest.raises(
        PolicyAdminProtocolException, match="unrecognized method"
    ):
        api.handle_request("policy.NonExistent", "", b"")
    with pytest.raises(
        PolicyAdminProtocolException, match="Unexpected argument"
    ):
        api.handle_request("policy.List", "arg", b"")
    with pytest.raises(
        PolicyAdminProtocolException, match="Unexpected payload"
    ):
        api.handle_request("policy.List", "", b"payload")


def test_api_list(policy_dir, api):
    (policy_dir / "file1.policy").touch()
    (policy_dir / "file2.policy").touch()
    (policy_dir / "file3").touch()

    assert api.handle_request("policy.List", "", b"") == b"file1\nfile2\n"

    assert api.handle_request("policy.include.List", "", b"") == b""

    (policy_dir / "include/inc").touch()

    assert api.handle_request("policy.include.List", "", b"") == b"inc\n"


def test_api_get(policy_dir, api):
    (policy_dir / "file1.policy").write_text("policy text")

    data = api.handle_request("policy.Get", "file1", b"").decode()
    assert data.startswith("sha256:")
    assert data.endswith("\npolicy text")

    (policy_dir / "include/inc").write_text("include text")

    data = api.handle_request("policy.include.Get", "inc", b"").decode()
    assert data.startswith("sha256:")
    assert data.endswith("\ninclude text")

    with pytest.raises(PolicyAdminFileNotFoundException, match="Not found"):
        api.handle_request("policy.Get", "nonexistent", b"")

    with pytest.raises(
        PolicyAdminInvalidFileNameException, match="Invalid policy file"
    ):
        api.handle_request("policy.Get", ".hidden_evil_policy", b"")

    with pytest.raises(
        PolicyAdminInvalidFileNameException, match="Invalid policy file"
    ):
        api.handle_request("policy.Get", "Uppercase", b"")

    with pytest.raises(
        PolicyAdminInvalidFileNameException, match="Invalid policy file"
    ):
        api.handle_request("policy.include.Get", "..", b"")

    with pytest.raises(
        PolicyAdminInvalidFileNameException, match="Invalid policy file"
    ):
        api.handle_request("policy.include.Get", "", b"")

    with pytest.raises(PolicyAdminProtocolException, match="Invalid argument"):
        api.handle_request("policy.include.Get", "space in argument", b"")


def test_api_replace(policy_dir, api):
    api.handle_request("policy.Replace", "file1", b"any\n")
    assert (policy_dir / "file1.policy").read_text() == ""

    api.handle_request("policy.Replace", "valid-name_1", b"any\n")
    assert (policy_dir / "valid-name_1.policy").read_text() == ""

    with pytest.raises(
        PolicyAdminInvalidFileNameException, match="Invalid policy file"
    ):
        api.handle_request("policy.Replace", "Uppercase", b"any\n")
    assert not (policy_dir / "Uppercase.policy").exists()

    api.handle_request("policy.Replace", "file1", b"any\nrpc.Name * * * deny")
    assert (policy_dir / "file1.policy").read_text() == "rpc.Name * * * deny"

    api.handle_request(
        "policy.include.Replace", "inc", b"any\nrpc.Name * * * deny"
    )
    assert (policy_dir / "include/inc").read_text() == "rpc.Name * * * deny"

    api.handle_request("policy.Replace", "file1", b"any\n!include include/inc")


def test_api_replace_check_token(policy_dir, api):
    sample = b"rpc.Name * * * deny"

    api.handle_request("policy.Replace", "file1", b"new\n" + sample)
    assert (policy_dir / "file1.policy").read_bytes() == sample

    api.handle_request("policy.Replace", "file1", compute_token(sample) + b"\n")
    assert (policy_dir / "file1.policy").read_bytes() == b""

    with pytest.raises(
        PolicyAdminProtocolException,
        match="Payload needs to include first line with token",
    ):
        api.handle_request("policy.Replace", "file1", b"new")

    with pytest.raises(
        PolicyAdminProtocolException, match="Unrecognized token"
    ):
        api.handle_request("policy.Replace", "file1", b"oops\n")

    with pytest.raises(PolicyAdminTokenException, match="File exists"):
        api.handle_request("policy.Replace", "file1", b"new\n")

    with pytest.raises(PolicyAdminTokenException, match="Token mismatch"):
        api.handle_request("policy.Replace", "file1", b"sha256:aaaa\n")

    with pytest.raises(PolicyAdminTokenException, match="File doesn't exist"):
        api.handle_request("policy.Replace", "file2", b"sha256:aaaa\n")


def test_api_replace_validate(api):
    with pytest.raises(
        PolicyAdminSyntaxException, match="wrong number of fields"
    ):
        api.handle_request("policy.Replace", "file1", b"any\nxxx")

    # Trying to include a nonexistent file
    with pytest.raises(PolicyAdminSyntaxException, match="not a file"):
        api.handle_request(
            "policy.Replace", "file1", b"any\n!include include/inc"
        )

    # File that can be included, but not using !include-service
    api.handle_request(
        "policy.include.Replace", "inc", b"any\nrpc.Name * * * deny"
    )
    api.handle_request("policy.Replace", "file1", b"any\n!include include/inc")
    with pytest.raises(
        PolicyAdminSyntaxException, match="invalid number of params"
    ):
        api.handle_request(
            "policy.Replace", "file1", b"any\n!include-service include/inc"
        )


def test_api_remove(policy_dir, api):
    (policy_dir / "file1.policy").touch()
    (policy_dir / "include/inc").touch()

    api.handle_request("policy.Remove", "file1", b"any")
    assert not (policy_dir / "file1").exists()

    api.handle_request("policy.include.Remove", "inc", b"any")
    assert not (policy_dir / "include/inc").exists()


def test_api_remove_check_token(policy_dir, api):
    file_path = policy_dir / "file1.policy"

    file_path.touch()
    api.handle_request("policy.Remove", "file1", compute_token(b""))
    assert not file_path.exists()

    file_path.touch()
    with pytest.raises(PolicyAdminTokenException, match="Token mismatch"):
        api.handle_request("policy.Remove", "file1", b"sha256:aaaa\n")


def test_api_remove_validate(policy_dir, api):
    (policy_dir / "file1.policy").write_text("!include include/inc")
    (policy_dir / "include/inc").touch()

    with pytest.raises(
        PolicyAdminSyntaxException,
        match="including a file that will be removed",
    ):
        api.handle_request("policy.include.Remove", "inc", b"any")

    with pytest.raises(PolicyAdminFileNotFoundException, match="Not found"):
        api.handle_request("policy.Remove", "file100000", b"any")


def test_api_get_files(policy_dir, api):
    (policy_dir / "file1.policy").write_text(
        "test.service * $any dom0 deny\n" "test.service * $any $any allow"
    )
    (policy_dir / "file2.policy").write_text(
        "other.service * dom0 dom0 allow\n" "third.service * $any $any deny"
    )

    assert (
        api.handle_request("policy.GetFiles", "test.service", b"") == b"file1\n"
    )
    assert (
        api.handle_request("policy.GetFiles", "other.service", b"")
        == b"file2\n"
    )

    # files from outside normal policy directory should be listed as
    # complete path
    with tempfile.TemporaryDirectory() as other_dir_name:
        (policy_dir / "compat.policy").write_text("!compat-4.0")
        other_dir = Path(other_dir_name)

        from unittest import mock

        with mock.patch(
            "qrexec.policy.parser_compat.POLICYPATH_OLD", other_dir
        ):
            (other_dir / "third.service").write_text(
                "dom0 dom0 allow\n" "@anyvm @anyvm deny"
            )

            assert api.handle_request(
                "policy.GetFiles", "third.service", b""
            ) == f"{other_dir / 'third.service'}\nfile2\n".encode("utf-8")

    with pytest.raises(
        PolicyAdminProtocolException, match="Service cannot be empty"
    ):
        api.handle_request("policy.GetFiles", "", b"")

    with pytest.raises(
        PolicyAdminProtocolException, match="contains invalid characters"
    ):
        api.handle_request("policy.GetFiles", "service+param", b"")


def _run_register_argument(policy_dir, env_vars, stdin_bytes):
    import importlib.machinery
    import importlib.util
    import io
    import os
    from unittest import mock

    script_path = (
        Path(__file__).resolve().parents[3]
        / "qubes-rpc-dom0"
        / "policy.RegisterArgument"
    )
    loader = importlib.machinery.SourceFileLoader(
        "policy_register_argument", str(script_path)
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    fake_stdin = io.TextIOWrapper(io.BytesIO(stdin_bytes), encoding="utf-8")
    clean_env = {
        k: v for k, v in os.environ.items() if not k.startswith("QREXEC_")
    }
    clean_env.update(env_vars)

    old_umask = os.umask(0o077)
    try:
        with (
            mock.patch.object(mod, "POLICYPATH", policy_dir),
            mock.patch.object(
                mod,
                "POLICY_FILE",
                policy_dir / "60-registered-arguments.policy",
                create=True,
            ),
            mock.patch("qrexec.policy.parser.POLICYPATH", policy_dir),
            mock.patch("logging.basicConfig"),
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch("sys.stdin", fake_stdin),
        ):
            mod.main()
    finally:
        os.umask(old_umask)


def test_register_argument_validation_and_mode(policy_dir):
    import stat
    from qrexec.policy import parser

    (policy_dir / "90-default.policy").write_text(
        "* * @anyvm @anyvm deny\n", encoding="utf-8"
    )
    reg_file = policy_dir / "60-registered-arguments.policy"

    for bad_env in [
        {
            "QREXEC_REMOTE_DOMAIN": "sys-usb",
            "QREXEC_REQUESTED_TARGET": "work",
            "QREXEC_SERVICE_ARGUMENT": "u2f.Authenticate+injected",
        },
        {
            "QREXEC_REMOTE_DOMAIN": "sys-usb",
            "QREXEC_REQUESTED_TARGET": "work",
            "QREXEC_SERVICE_ARGUMENT": "",
        },
        {
            "QREXEC_REMOTE_DOMAIN": "sys-usb",
            "QREXEC_REQUESTED_TARGET": "work",
            "QREXEC_SERVICE_ARGUMENT": "*",
        },
        {
            "QREXEC_REMOTE_DOMAIN": "sys-usb",
            "QREXEC_REQUESTED_TARGET": (
                "uuid:00000000-0000-0000-0000-000000000000"
            ),
            "QREXEC_SERVICE_ARGUMENT": "u2f.Authenticate",
        },
        {
            "QREXEC_REMOTE_DOMAIN": "sys-usb",
            "QREXEC_REQUESTED_TARGET": "uuid:not-a-uuid",
            "QREXEC_SERVICE_ARGUMENT": "u2f.Authenticate",
        },
        {
            "QREXEC_REMOTE_DOMAIN": "sys-usb",
            "QREXEC_REQUESTED_TARGET": "@anyvm",
            "QREXEC_SERVICE_ARGUMENT": "u2f.Authenticate",
        },
        {
            "QREXEC_REMOTE_DOMAIN": "sys-usb",
            "QREXEC_REQUESTED_TARGET": "dom0",
            "QREXEC_SERVICE_ARGUMENT": "u2f.Authenticate",
        },
        {
            "QREXEC_REMOTE_DOMAIN": "sys-usb",
            "QREXEC_REQUESTED_TARGET": "stub-dm",
            "QREXEC_SERVICE_ARGUMENT": "u2f.Authenticate",
        },
        {
            "QREXEC_REMOTE_DOMAIN": "dom0",
            "QREXEC_REQUESTED_TARGET": "work",
            "QREXEC_SERVICE_ARGUMENT": "u2f.Authenticate",
        },
    ]:
        with pytest.raises(SystemExit) as exc:
            _run_register_argument(policy_dir, bad_env, b"KEYHANDLE1")
        assert exc.value.code == 1
        assert not reg_file.exists()

    ok_env = {
        "QREXEC_REMOTE_DOMAIN": "sys-usb",
        "QREXEC_REQUESTED_TARGET": "work",
        "QREXEC_SERVICE_ARGUMENT": "u2f.Authenticate",
    }
    _run_register_argument(policy_dir, ok_env, b"KH_01+plus.ok")
    assert reg_file.exists()
    assert stat.S_IMODE(reg_file.stat().st_mode) == 0o664

    uuid_target = "uuid:42d488d0-1168-44eb-9829-81bde8f43065"
    _run_register_argument(
        policy_dir,
        {**ok_env, "QREXEC_REQUESTED_TARGET": uuid_target},
        b"KH_UUID",
    )
    pol = parser.FilePolicy(policy_path=policy_dir)
    assert any(
        r.service == "u2f.Authenticate" and r.argument == "+KH_01+plus.ok"
        for r in pol.rules
    )
    assert any(
        r.service == "u2f.Authenticate" and r.argument == "+KH_UUID"
        for r in pol.rules
    )

    with pytest.raises(SystemExit) as exc:
        _run_register_argument(
            policy_dir,
            {**ok_env, "QREXEC_REQUESTED_TARGET": "personal"},
            b"KH_01+plus.ok",
        )
    assert exc.value.code == 1
