#
# The Qubes OS Project, http://www.qubes-os.org
#
# Copyright (C) 2017 Marek Marczykowski-Górecki
#                               <marmarek@invisiblethingslab.com>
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

from unittest import mock
from pathlib import PosixPath

import pytest

from qrexec.exc import AccessDenied
from qrexec import QREXEC_CLIENT
from qrexec.tools import qrexec_policy_exec

# Disable warnings that conflict with Pytest's use of fixtures.
# pylint: disable=redefined-outer-name


class MockPolicy:
    def __init__(self):
        self.resolution_type = None
        self.targets_for_ask = None
        self.default_target = None
        self.target = None
        self.rule = mock.NonCallableMock()
        self.rule.filepath = "file"
        self.rule.autostart = True
        self.rulelineno = 42

    def set_ask(self, targets_for_ask, default_target=None, notify=False):
        self.resolution_type = "ask"
        self.targets_for_ask = targets_for_ask
        self.default_target = default_target
        self.rule.action.notify = notify

    def set_allow(self, target, notify=False):
        self.resolution_type = "allow"
        self.target = target
        self.rule.action.notify = notify

    def set_deny(self, notify=True):
        self.resolution_type = "deny"
        self.rule.action.notify = notify

    def evaluate(self, request):
        assert self.resolution_type is not None

        if self.resolution_type == "ask":
            return request.ask_resolution_type(
                self.rule,
                request,
                user="user",
                targets_for_ask=self.targets_for_ask,
                default_target=self.default_target,
                autostart=True,
            )

        if self.resolution_type == "allow":
            return request.allow_resolution_type(
                self.rule,
                request,
                user="user",
                target=self.target,
                autostart=True,
            )

        if self.resolution_type == "deny":
            raise AccessDenied("denied", notify=self.rule.action.notify)

        assert False, self.resolution_type
        return None


@pytest.fixture(autouse=True)
def policy():
    """
    Mock for FilePolicy object that will evaluate the requests.
    """

    policy = MockPolicy()
    with mock.patch("qrexec.policy.parser.FilePolicy") as mock_policy:
        mock_policy.return_value = policy
        yield policy

    assert mock_policy.mock_calls == [
        mock.call(
            policy_path=[
                PosixPath("/run/qubes/policy.d"),
                PosixPath("/etc/qubes/policy.d"),
            ]
        ),
    ]


@pytest.fixture(autouse=True)
def system_info():
    system_info = {
        "dom0": {
            "icon": "black",
            "template_for_dispvms": False,
            "guivm": None,
            "uuid": "00000000-0000-0000-0000-000000000000",
        },
        "source": {
            "icon": "red",
            "template_for_dispvms": False,
            "guivm": "gui",
            "uuid": "33e31fb2-31a3-4486-abef-e141416221d9",
        },
        "test-vm1": {
            "icon": "red",
            "template_for_dispvms": False,
            "guivm": "gui",
            "uuid": "42d488d0-1168-44eb-9829-81bde8f43065",
        },
        "test-vm2": {
            "icon": "red",
            "template_for_dispvms": False,
            "guivm": "gui",
            "uuid": "5b92449a-e783-4566-a1bc-67b6389be5cc",
        },
        "test-vm3": {
            "icon": "green",
            "template_for_dispvms": True,
            "guivm": None,
            "uuid": "5f3989a7-44e3-4154-bd14-7688f802ec21",
        },
        "gui": {
            "icon": "orange",
            "template_for_dispvms": False,
            "guivm": None,
            "uuid": "f5c8b32b-8ade-4cdf-8b28-180e07b30ace",
        },
    }
    for i, j in system_info.items():
        j["name"] = i
    system_info = {"domains": system_info}
    with mock.patch("qrexec.utils.get_system_info") as mock_system_info:
        mock_system_info.return_value = system_info
        yield system_info


def icons():
    return {
        "source": "red",
        "test-vm1": "red",
        "test-vm2": "red",
    }


@pytest.fixture(autouse=True)
def agent_service():
    """
    Mock for call_socket_service() used to contact the qrexec-policy-agent.
    """

    with mock.patch(
        "qrexec.tools.qrexec_policy_exec.call_socket_service", mock.AsyncMock()
    ) as mock_call_socket_service:
        yield mock_call_socket_service


def notify_call(resolution, *, argument="+arg"):
    """
    Mock call() object for policy.Notify.
    """

    return mock.call(
        "gui",
        "policy.Notify",
        "dom0",
        {
            "resolution": resolution,
            "service": "service",
            "source": "source",
            "argument": argument,
            "target": "test-vm1",
        },
    )


def ask_call(*, argument="+arg", default_target=""):
    """
    Mock call() object for policy.Ask.
    """

    return mock.call(
        "gui",
        "policy.Ask",
        "dom0",
        {
            "source": "source",
            "service": "service",
            "argument": argument,
            "targets": ["test-vm1", "test-vm2"],
            "default_target": default_target,
            "icons": icons(),
        },
    )


def test_000_allow(policy, agent_service):
    policy.set_allow("test-vm1")
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == """user=user
result=allow
target=test-vm1
target_uuid=uuid:42d488d0-1168-44eb-9829-81bde8f43065
autostart=True
requested_target=test-vm1"""
    assert agent_service.mock_calls == []


def test_001_allow_notify(policy, agent_service):
    policy.set_allow("test-vm1", notify=True)
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == """user=user
result=allow
target=test-vm1
target_uuid=uuid:42d488d0-1168-44eb-9829-81bde8f43065
autostart=True
requested_target=test-vm1"""
    assert agent_service.mock_calls == [
        notify_call("allow"),
    ]


def test_002_allow_notify_failed(policy, agent_service):
    policy.set_allow("test-vm1", notify=True)
    agent_service.side_effect = Exception("calling agent service failed")

    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == """user=user
result=allow
target=test-vm1
target_uuid=uuid:42d488d0-1168-44eb-9829-81bde8f43065
autostart=True
requested_target=test-vm1"""
    assert agent_service.mock_calls == [
        notify_call("allow"),
    ]


def test_004_allow_no_guivm(policy, system_info, agent_service):
    system_info["domains"]["source"]["guivm"] = None
    policy.set_allow("test-vm1", notify=True)

    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == """user=user
result=allow
target=test-vm1
target_uuid=uuid:42d488d0-1168-44eb-9829-81bde8f43065
autostart=True
requested_target=test-vm1"""
    assert agent_service.mock_calls == []


def test_010_ask_allow(policy, agent_service):
    policy.set_ask(["test-vm1", "test-vm2"])
    agent_service.return_value = "allow:test-vm1"
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == """user=user
result=allow
target=test-vm1
target_uuid=uuid:42d488d0-1168-44eb-9829-81bde8f43065
autostart=True
requested_target=test-vm1"""
    assert agent_service.mock_calls == [
        ask_call(),
    ]


def test_011_ask_allow_notify(policy, agent_service):
    policy.set_ask(["test-vm1", "test-vm2"], notify=True)
    agent_service.return_value = "allow:test-vm1"
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == """user=user
result=allow
target=test-vm1
target_uuid=uuid:42d488d0-1168-44eb-9829-81bde8f43065
autostart=True
requested_target=test-vm1"""
    assert agent_service.mock_calls == [
        ask_call(),
        notify_call("allow"),
    ]


def test_012_ask_allow_notify_no_argument(policy, agent_service):
    policy.set_ask(["test-vm1", "test-vm2"], notify=True)
    agent_service.return_value = "allow:test-vm1"
    retval = qrexec_policy_exec.get_result(["source", "test-vm1", "service"])
    assert (
        retval
        == "user=user\nresult=allow\ntarget=test-vm1\ntarget_uuid=uuid:42d488d0-1168-44eb-9829-81bde8f43065\nautostart=True\nrequested_target=test-vm1"
    )
    assert agent_service.mock_calls == [
        ask_call(argument="+"),
        notify_call("allow", argument="+"),
    ]


def test_015_ask_deny(policy, agent_service):
    policy.set_ask(["test-vm1", "test-vm2"])
    agent_service.return_value = "deny"
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == [
        ask_call(),
    ]


def test_016_ask_deny_notify(policy, agent_service):
    policy.set_ask(["test-vm1", "test-vm2"], notify=True)
    agent_service.return_value = "deny"
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == [
        ask_call(),
        notify_call("deny"),
    ]


def test_017_ask_default_target(policy, agent_service):
    policy.set_ask(["test-vm1", "test-vm2"], "test-vm1")
    agent_service.return_value = "allow:test-vm1"
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == """user=user
result=allow
target=test-vm1
target_uuid=uuid:42d488d0-1168-44eb-9829-81bde8f43065
autostart=True
requested_target=test-vm1"""
    assert agent_service.mock_calls == [
        ask_call(default_target="test-vm1"),
    ]


def test_018_ask_invalid_response(policy, agent_service):
    policy.set_ask(["test-vm1", "test-vm2"])
    agent_service.return_value = "xxx"
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == [
        ask_call(),
        notify_call("deny"),
    ]


def test_050_ask_guivm_scope(policy, system_info, agent_service):
    """A GuiVM other than dom0 is only offered (and can only approve) itself
    and the qubes it provides the GUI for: never dom0, qubes without a GuiVM
    or qubes of another GuiVM."""
    domains = system_info["domains"]
    domains["headless-vault"] = {
        "name": "headless-vault",
        "icon": "black",
        "template_for_dispvms": False,
        "guivm": None,
        "uuid": "1bd2f6c3-1a37-4b57-a5c6-2be4a31a6f0f",
    }
    domains["other-gui-vm"] = {
        "name": "other-gui-vm",
        "icon": "blue",
        "template_for_dispvms": False,
        "guivm": "dom0",
        "uuid": "7bd2f6c3-1a37-4b57-a5c6-2be4a31a6f0f",
    }
    domains["remote-vm"] = {
        "name": "remote-vm",
        "icon": "red",
        "template_for_dispvms": False,
        "guivm": None,
        "type": "RemoteVM",
        "relayvm": "other-gui-vm",
        "uuid": "0a6c2e2e-6a2b-4b7e-9d6e-0d7cbb1d2b9e",
    }
    policy.set_ask(
        [
            "test-vm1",
            "dom0",
            "gui",
            "headless-vault",
            "other-gui-vm",
            "remote-vm",
            "@dispvm:test-vm3",
        ],
        "other-gui-vm",
    )
    agent_service.return_value = "allow:dom0"
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == [
        mock.call(
            "gui",
            "policy.Ask",
            "dom0",
            {
                "source": "source",
                "service": "service",
                "argument": "+arg",
                "targets": ["test-vm1", "gui"],
                "default_target": "",
                "icons": {
                    "source": "red",
                    "test-vm1": "red",
                    "gui": "orange",
                },
            },
        ),
        notify_call("deny"),
    ]


def test_051_ask_dom0_target_shown_by_dom0(policy, system_info, agent_service):
    """A call to dom0 cannot be approved by a GuiVM other than dom0: if that
    GuiVM is itself shown by dom0 (like sys-gui), dom0 asks the user."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    policy.set_ask(["test-vm1", "dom0"])
    agent_service.return_value = "deny"
    retval = qrexec_policy_exec.get_result(["source", "dom0", "service+arg"])
    assert retval == "result=deny"
    assert agent_service.mock_calls == [
        mock.call(
            "dom0",
            "policy.Ask",
            "dom0",
            {
                "source": "source",
                "service": "service",
                "argument": "+arg",
                "targets": ["test-vm1", "dom0"],
                "default_target": "",
                "icons": {
                    "dom0": "black",
                    "source": "red",
                    "test-vm1": "red",
                    "test-vm2": "red",
                    "test-vm3": "green",
                    "@dispvm:test-vm3": "green",
                    "gui": "orange",
                },
            },
        ),
    ]


def test_052_ask_headless_target_shown_by_dom0(
    policy, system_info, agent_service
):
    """The same for a qube without a GuiVM (like a headless vault)."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    system_info["domains"]["test-vm2"]["guivm"] = None
    policy.set_ask(["test-vm1", "test-vm2"])
    agent_service.return_value = "allow:test-vm2"
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm2", "service+arg"]
    )
    assert retval == """user=user
result=allow
target=test-vm2
target_uuid=uuid:5b92449a-e783-4566-a1bc-67b6389be5cc
autostart=True
requested_target=test-vm2"""
    assert agent_service.mock_calls == [
        mock.call(
            "dom0",
            "policy.Ask",
            "dom0",
            {
                "source": "source",
                "service": "service",
                "argument": "+arg",
                "targets": ["test-vm1", "test-vm2"],
                "default_target": "",
                "icons": {
                    "dom0": "black",
                    "source": "red",
                    "test-vm1": "red",
                    "test-vm2": "red",
                    "test-vm3": "green",
                    "@dispvm:test-vm3": "green",
                    "gui": "orange",
                },
            },
        ),
    ]


def test_053_ask_dom0_target_guivm_not_shown_by_dom0(
    policy, system_info, agent_service
):
    """If the GuiVM is not shown by dom0 (like sys-gui-gpu), nobody can
    approve a call to dom0: deny without asking."""
    policy.set_ask(["dom0"])
    retval = qrexec_policy_exec.get_result(["source", "dom0", "service+arg"])
    assert retval == "result=deny"
    assert agent_service.mock_calls == []


def test_054_ask_default_target_kept_on_guivm(
    policy, system_info, agent_service
):
    """Like the USB mouse prompt of sys-gui-gpu: the GuiVM itself (the
    default target) is still offered, dom0 is not."""
    policy.set_ask(["dom0", "gui"], "gui")
    agent_service.return_value = "allow:gui"
    retval = qrexec_policy_exec.get_result(["source", "dom0", "service+arg"])
    assert retval == """user=user
result=allow
target=gui
target_uuid=uuid:f5c8b32b-8ade-4cdf-8b28-180e07b30ace
autostart=True
requested_target=dom0"""
    assert agent_service.mock_calls == [
        mock.call(
            "gui",
            "policy.Ask",
            "dom0",
            {
                "source": "source",
                "service": "service",
                "argument": "+arg",
                "targets": ["gui"],
                "default_target": "gui",
                "icons": {"source": "red", "gui": "orange"},
            },
        ),
    ]


def test_055_ask_guivm_itself(policy, system_info, agent_service):
    """A GuiVM shown by dom0 (like sys-gui) can still approve calls to
    itself."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    policy.set_ask(["gui"])
    agent_service.return_value = "allow:gui"
    retval = qrexec_policy_exec.get_result(["source", "gui", "service+arg"])
    assert retval == """user=user
result=allow
target=gui
target_uuid=uuid:f5c8b32b-8ade-4cdf-8b28-180e07b30ace
autostart=True
requested_target=gui"""
    assert agent_service.mock_calls == [
        mock.call(
            "gui",
            "policy.Ask",
            "dom0",
            {
                "source": "source",
                "service": "service",
                "argument": "+arg",
                "targets": ["gui"],
                "default_target": "",
                "icons": {"source": "red", "gui": "orange"},
            },
        ),
    ]


def test_056_ask_dom0_agent_unavailable(policy, system_info, agent_service):
    """No policy agent is running in dom0: deny."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    policy.set_ask(["dom0"])
    agent_service.side_effect = FileNotFoundError("policy.Ask")
    retval = qrexec_policy_exec.get_result(["source", "dom0", "service+arg"])
    assert retval == "result=deny"
    assert [call.args[0] for call in agent_service.mock_calls] == ["dom0"]


def test_057_ask_target_shown_by_dom0_denied(
    policy, system_info, agent_service
):
    """A qube shown by dom0 is not managed by the GuiVM of the source either:
    deny, without offering other qubes instead."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    system_info["domains"]["test-vm2"]["guivm"] = "dom0"
    policy.set_ask(["test-vm1", "test-vm2"])
    agent_service.return_value = "allow:test-vm2"
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm2", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == []


def test_058_ask_default_keyword_offers_owned_targets(
    policy, system_info, agent_service
):
    """A call to @default (like qvm-copy without a target) still offers the
    qubes the GuiVM manages."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    policy.set_ask(["test-vm1", "dom0"])
    agent_service.return_value = "allow:test-vm1"
    retval = qrexec_policy_exec.get_result(
        ["source", "@default", "service+arg"]
    )
    assert retval == """user=user
result=allow
target=test-vm1
target_uuid=uuid:42d488d0-1168-44eb-9829-81bde8f43065
autostart=True
requested_target=@default"""
    assert agent_service.mock_calls == [
        mock.call(
            "gui",
            "policy.Ask",
            "dom0",
            {
                "source": "source",
                "service": "service",
                "argument": "+arg",
                "targets": ["test-vm1"],
                "default_target": "",
                "icons": {"source": "red", "test-vm1": "red"},
            },
        ),
    ]


def test_059_ask_default_keyword_default_target_shown_by_dom0(
    policy, system_info, agent_service
):
    """A call to @default whose default target is a qube without a GuiVM
    (like split-gpg with QUBES_GPG_DOMAIN=@default) is asked by dom0, like
    a call to that qube."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    system_info["domains"]["test-vm2"]["guivm"] = None
    policy.set_ask(["test-vm2"], "test-vm2")
    agent_service.return_value = "allow:test-vm2"
    retval = qrexec_policy_exec.get_result(
        ["source", "@default", "service+arg"]
    )
    assert retval == """user=user
result=allow
target=test-vm2
target_uuid=uuid:5b92449a-e783-4566-a1bc-67b6389be5cc
autostart=True
requested_target=@default"""
    assert agent_service.mock_calls == [
        mock.call(
            "dom0",
            "policy.Ask",
            "dom0",
            {
                "source": "source",
                "service": "service",
                "argument": "+arg",
                "targets": ["test-vm2"],
                "default_target": "test-vm2",
                "icons": {
                    "dom0": "black",
                    "source": "red",
                    "test-vm1": "red",
                    "test-vm2": "red",
                    "test-vm3": "green",
                    "@dispvm:test-vm3": "green",
                    "gui": "orange",
                },
            },
        ),
    ]


def test_060_ask_redirect_to_dom0_shown_by_dom0(
    policy, system_info, agent_service
):
    """A rule that redirects the call to dom0 ("ask target=dom0") is asked
    by dom0, whatever qube was called."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    policy.set_ask(["dom0"])
    policy.rule.action.target = "dom0"
    agent_service.return_value = "deny"
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == "result=deny"
    assert [call.args[0] for call in agent_service.mock_calls] == ["dom0"]


def test_061_ask_redirect_by_uuid_shown_by_dom0(
    policy, system_info, agent_service
):
    """A rule that redirects the call by uuid to a qube without a GuiVM is
    asked by dom0, like a call to that qube."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    system_info["domains"]["test-vm2"]["guivm"] = None
    target = "uuid:5b92449a-e783-4566-a1bc-67b6389be5cc"
    system_info["domains"][target] = system_info["domains"]["test-vm2"]
    policy.set_ask([target])
    policy.rule.action.target = target
    agent_service.return_value = "allow:" + target
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert "result=allow" in retval.split("\n")
    assert [
        (call.args[0], call.args[3]["targets"])
        for call in agent_service.mock_calls
    ] == [("dom0", [target])]


def test_062_ask_default_keyword_no_owned_target_shown_by_dom0(
    policy, system_info, agent_service
):
    """A call to @default without a default target, none of whose targets
    the GuiVM owns (like qubes-video-companion with a sys-usb without a
    GuiVM), is asked by dom0 for dom0 and the qubes without a GuiVM."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    system_info["domains"]["test-vm2"]["guivm"] = None
    policy.set_ask(["dom0", "test-vm2"])
    agent_service.return_value = "allow:test-vm2"
    retval = qrexec_policy_exec.get_result(
        ["source", "@default", "service+arg"]
    )
    assert "result=allow" in retval.split("\n")
    assert [
        (call.args[0], call.args[3]["targets"])
        for call in agent_service.mock_calls
    ] == [("dom0", ["dom0", "test-vm2"])]


def test_063_ask_default_keyword_no_owned_target_denied(
    policy, system_info, agent_service
):
    """The same when dom0 does not show the GuiVM: denied without a
    prompt."""
    system_info["domains"]["test-vm2"]["guivm"] = None
    policy.set_ask(["dom0", "test-vm2"])
    retval = qrexec_policy_exec.get_result(
        ["source", "@default", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == []


def test_064_ask_default_keyword_default_target_not_owned_denied(
    policy, system_info, agent_service
):
    """A call to @default whose default target is shown by dom0 is denied
    without offering other qubes, like a call to that qube."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    system_info["domains"]["test-vm2"]["guivm"] = "dom0"
    policy.set_ask(["test-vm1", "test-vm2"], "test-vm2")
    retval = qrexec_policy_exec.get_result(
        ["source", "@default", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == []


def test_065_ask_dispvm_keyword(policy, system_info, agent_service):
    """A call to @dispvm is offered as the default disposable template when
    the GuiVM owns it."""
    system_info["domains"]["source"]["default_dispvm"] = "test-vm3"
    system_info["domains"]["test-vm3"]["guivm"] = "gui"
    policy.set_ask(["@dispvm:test-vm3", "dom0"])
    agent_service.return_value = "allow:@dispvm:test-vm3"
    retval = qrexec_policy_exec.get_result(["source", "@dispvm", "service+arg"])
    assert "result=allow" in retval.split("\n")
    assert agent_service.mock_calls[0] == mock.call(
        "gui",
        "policy.Ask",
        "dom0",
        {
            "source": "source",
            "service": "service",
            "argument": "+arg",
            "targets": ["@dispvm:test-vm3"],
            "default_target": "",
            "icons": {
                "source": "red",
                "test-vm3": "green",
                "@dispvm:test-vm3": "green",
            },
        },
    )


def test_066_ask_redirect_to_unknown_uuid_denied(
    policy, system_info, agent_service
):
    """A rule that redirects the call to the uuid of a qube that no longer
    exists is owned by no GuiVM: deny without asking."""
    target = "uuid:0f6b1a52-0a53-4b8d-9a8e-3d8f0b0c1d2e"
    policy.set_ask([target])
    policy.rule.action.target = target
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == []


def test_067_ask_remotevm_unknown_relay_denied(
    policy, system_info, agent_service
):
    """A RemoteVM whose relay qube is unknown is owned by no GuiVM: deny."""
    system_info["domains"]["gui"]["guivm"] = "dom0"
    system_info["domains"]["remote-vm"] = {
        "name": "remote-vm",
        "icon": "red",
        "template_for_dispvms": False,
        "guivm": None,
        "type": "RemoteVM",
        "relayvm": "uuid:6c1f1f8e-2b0c-4f55-8a7e-1b2a3c4d5e6f",
        "uuid": "0a6c2e2e-6a2b-4b7e-9d6e-0d7cbb1d2b9e",
    }
    policy.set_ask(["test-vm1", "remote-vm"])
    retval = qrexec_policy_exec.get_result(
        ["source", "remote-vm", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == []


def test_013_ask_no_guivm(policy, system_info, agent_service):
    system_info["domains"]["source"]["guivm"] = None
    policy.set_ask(["test-vm1", "test-vm2"])
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == []


def test_020_deny(policy, agent_service):
    policy.set_deny()
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == [
        notify_call("deny"),
    ]


def test_021_deny_no_notify(policy, agent_service):
    policy.set_deny(notify=False)
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == []


def test_022_deny_no_guivm(policy, system_info, agent_service):
    system_info["domains"]["source"]["guivm"] = None
    policy.set_deny()
    retval = qrexec_policy_exec.get_result(
        ["source", "test-vm1", "service+arg"]
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == []


def test_030_just_evaluate_allow(policy, agent_service):
    policy.set_allow("test-vm1")
    retval = qrexec_policy_exec.get_result(
        [
            "--just-evaluate",
            "source",
            "test-vm1",
            "service+arg",
        ]
    )
    assert retval == 0
    assert agent_service.mock_calls == []


def test_031_just_evaluate_deny(policy, agent_service):
    policy.set_deny()
    retval = qrexec_policy_exec.get_result(
        [
            "--just-evaluate",
            "source",
            "test-vm1",
            "service+arg",
        ]
    )
    assert retval == 1
    assert agent_service.mock_calls == []


def test_032_just_evaluate_ask(policy, agent_service):
    policy.set_ask(["test-vm1", "test-vm2"])
    retval = qrexec_policy_exec.get_result(
        [
            "--just-evaluate",
            "source",
            "test-vm1",
            "service+arg",
        ]
    )
    assert retval == 1
    assert agent_service.mock_calls == []


def test_033_just_evaluate_ask_assume_yes(policy, agent_service):
    policy.set_ask(["test-vm1", "test-vm2"])
    retval = qrexec_policy_exec.get_result(
        [
            "--just-evaluate",
            "--assume-yes-for-ask",
            "source",
            "test-vm1",
            "service+arg",
        ]
    )
    assert retval == 0
    assert agent_service.mock_calls == []


def test_034_allow_policy_exec(policy, agent_service):
    policy.set_allow("test-vm1")
    with mock.patch("subprocess.call", return_value=0) as m, mock.patch(
        "qrexec.utils.qubesd_call"
    ) as c:
        retval = qrexec_policy_exec.get_result(
            ["source-id", "source", "test-vm1", "service+arg", "process_ident"]
        )
        assert c.mock_calls == [
            mock.call(
                "uuid:42d488d0-1168-44eb-9829-81bde8f43065", "admin.vm.Start"
            )
        ]
        assert agent_service.mock_calls == []
        assert retval == 0
        assert m.mock_calls == [
            mock.call(
                (
                    QREXEC_CLIENT,
                    "-Ed",
                    "uuid:42d488d0-1168-44eb-9829-81bde8f43065",
                    "-c",
                    "process_ident,source,source-id",
                    "--",
                    "user:QUBESRPC service+arg source",
                )
            ),
        ]
