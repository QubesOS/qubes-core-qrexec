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
import functools
import importlib.machinery
import io
import os
import tempfile
import types
from unittest import mock

import pytest

from qrexec.policy.admin import (
    MAX_PAYLOAD_SIZE,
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


def test_api_payload_size_limit(policy_dir, api):
    policy = b"#" * (MAX_PAYLOAD_SIZE - len(b"new\n"))
    api.handle_request("policy.Replace", "file1", b"new\n" + policy)
    assert (policy_dir / "file1.policy").read_bytes() == policy

    with pytest.raises(PolicyAdminProtocolException):
        api.handle_request("policy.Replace", "file2", b"new\n" + policy + b"#")
    assert not (policy_dir / "file2.policy").exists()


def register_argument(policy_dir, runtime_dir, service, argument, **limits):
    script = (
        Path(__file__).resolve().parents[3]
        / "qubes-rpc-dom0"
        / "policy.RegisterArgument"
    )
    if not script.exists():
        pytest.skip("policy.RegisterArgument is not in this tree")
    loader = importlib.machinery.SourceFileLoader("register", str(script))
    module = types.ModuleType(loader.name)
    loader.exec_module(module)
    environ = {
        "QREXEC_REMOTE_DOMAIN": "sys-usb",
        "QREXEC_REQUESTED_TARGET": "work",
        "QREXEC_SERVICE_ARGUMENT": service,
    }
    with (
        mock.patch.multiple(
            module,
            POLICYPATH=policy_dir,
            POLICY_FILE=policy_dir / "60-registered-arguments.policy",
            **limits,
        ),
        mock.patch.multiple(
            "qrexec.policy.parser",
            POLICYPATH=policy_dir,
            RUNTIME_POLICY_PATH=runtime_dir,
        ),
        mock.patch("logging.basicConfig"),
        mock.patch.dict(os.environ, environ),
        mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(argument))),
    ):
        module.main()


def test_register_argument(policy_dir, tmp_path):
    register_argument(policy_dir, tmp_path, "u2f.Authenticate", b"KEY1")
    assert (policy_dir / "60-registered-arguments.policy").read_text() == (
        "u2f.Authenticate +KEY1 work sys-usb allow\n"
    )


@pytest.mark.parametrize(
    "service, reason",
    [
        ("u2f.Authenticate+x", "contains invalid characters"),
        ("", "wrong number of fields"),
    ],
)
def test_register_argument_invalid_service(
    policy_dir, tmp_path, caplog, service, reason
):
    with pytest.raises(SystemExit) as exc:
        register_argument(policy_dir, tmp_path, service, b"KEY1")
    assert exc.value.code == 1
    assert not (policy_dir / "60-registered-arguments.policy").exists()
    assert reason in caplog.text


def test_register_argument_many(policy_dir, tmp_path):
    keys = [f"{i:032x}" for i in range(50)]
    for key in keys:
        register_argument(
            policy_dir, tmp_path, "u2f.Authenticate", key.encode()
        )
    policy = (policy_dir / "60-registered-arguments.policy").read_text()
    assert policy.splitlines() == [
        f"u2f.Authenticate +{key} work sys-usb allow" for key in keys
    ]


def test_register_argument_file_full(policy_dir, tmp_path, caplog):
    policy_file = policy_dir / "60-registered-arguments.policy"
    rule_size = len("u2f.Authenticate +KEY1 work sys-usb allow\n")
    register = functools.partial(
        register_argument,
        policy_dir,
        tmp_path,
        "u2f.Authenticate",
        MAX_POLICY_FILE_SIZE=2 * rule_size,
    )
    register(b"KEY1")

    # the file is not full yet, but this rule does not fit
    with pytest.raises(SystemExit):
        register(b"LONGER_KEY2")
    assert policy_file.stat().st_size == rule_size

    # this one fills the file exactly
    register(b"KEY2")
    assert policy_file.stat().st_size == 2 * rule_size

    with pytest.raises(SystemExit) as exc:
        register(b"KEY3")
    assert exc.value.code == 1
    assert policy_file.stat().st_size == 2 * rule_size
    assert caplog.records[-1].levelname == "ERROR"


def test_register_argument_log_is_short(policy_dir, tmp_path, caplog):
    argument = b"A" * 65000
    register_argument(policy_dir, tmp_path, "u2f.Authenticate", argument)
    with pytest.raises(SystemExit):
        register_argument(policy_dir, tmp_path, "u2f.Authenticate", argument)
    assert len(caplog.text) < 1000
