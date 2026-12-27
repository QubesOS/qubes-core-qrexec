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

import asyncio
import copy
import logging
from unittest import mock
from pathlib import PosixPath

import pytest

from qrexec.exc import AccessDenied
from qrexec import QREXEC_CLIENT
from qrexec.policy import parser
from qrexec.policy.utils import PolicyCache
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

    # the policy is loaded again when the answer to an ask arrives
    load = mock.call(
        policy_path=[
            PosixPath("/run/qubes/policy.d"),
            PosixPath("/etc/qubes/policy.d"),
        ]
    )
    assert mock_policy.mock_calls in ([load], [load, load])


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
            "guivm": None,
            "uuid": "42d488d0-1168-44eb-9829-81bde8f43065",
        },
        "test-vm2": {
            "icon": "red",
            "template_for_dispvms": False,
            "guivm": None,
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
        "dom0": "black",
        "source": "red",
        "test-vm1": "red",
        "test-vm2": "red",
        "test-vm3": "green",
        "gui": "orange",
        "@dispvm:test-vm3": "green",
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


@pytest.fixture
def system_info_per_call(system_info):
    """
    Make every get_system_info() call return a new object, as qubesd does,
    so that a change made later is not visible in what was read before.
    """

    with mock.patch(
        "qrexec.utils.get_system_info",
        side_effect=lambda: copy.deepcopy(system_info),
    ):
        yield


def get_result_with_held_prompt(
    agent_service, change=None, target="test-vm1", answer=None
):
    """
    Get the result of a call whose prompt the GuiVM holds: it runs change(),
    if given, and only then answers with target or the given answer.
    """

    async def ask(_guivm, service, *_args):
        if service == "policy.Ask":
            if change:
                change()
            return answer if answer is not None else "allow:" + target
        return ""

    agent_service.side_effect = ask
    return qrexec_policy_exec.get_result(["source", "test-vm1", "service+arg"])


def test_040_ask_policy_denies_while_asking(policy, agent_service):
    policy.set_ask(["test-vm1", "test-vm2"])
    denying_policy = MockPolicy()
    denying_policy.set_deny()
    # the policy files read after the answer differ from the ones read before
    parser.FilePolicy.side_effect = [policy, denying_policy]
    retval = get_result_with_held_prompt(agent_service)
    assert retval == "result=deny"
    assert agent_service.mock_calls == [
        ask_call(),
        notify_call("deny"),
    ]


def test_041_ask_tag_removed_while_asking(
    system_info, system_info_per_call, agent_service
):
    source = system_info["domains"]["source"]
    source["tags"] = ["tag"]
    parser.FilePolicy.return_value = parser.StringPolicy(
        policy="service * @tag:tag test-vm1 ask"
    )
    retval = get_result_with_held_prompt(agent_service, source["tags"].clear)
    assert retval == "result=deny"
    assert [call.args[1] for call in agent_service.mock_calls] == [
        "policy.Ask",
        "policy.Notify",
    ]


@pytest.mark.parametrize("answer", ["allow:test-vm1", "deny", "garbage", ""])
def test_042_ask_guivm_changed_while_asking(
    policy, system_info, system_info_per_call, agent_service, answer
):
    policy.set_ask(["test-vm1", "test-vm2"], notify=True)
    source = system_info["domains"]["source"]
    retval = get_result_with_held_prompt(
        agent_service, lambda: source.update(guivm="dom0"), answer=answer
    )
    assert retval == "result=deny"
    assert agent_service.mock_calls == [ask_call()]


def test_043_ask_target_tag_removed_while_asking(
    system_info, system_info_per_call, agent_service
):
    for domain in system_info["domains"].values():
        domain["tags"] = []
    system_info["domains"]["test-vm1"]["tags"] = ["tag"]
    parser.FilePolicy.return_value = parser.StringPolicy(
        policy="service * source @tag:tag ask"
    )
    retval = get_result_with_held_prompt(
        agent_service,
        system_info["domains"]["test-vm1"]["tags"].clear,
    )
    assert retval == "result=deny"
    assert [call.args[1] for call in agent_service.mock_calls] == [
        "policy.Ask",
        "policy.Notify",
    ]


def test_047_ask_target_removed_while_asking(
    system_info, system_info_per_call, agent_service
):
    parser.FilePolicy.return_value = parser.StringPolicy(
        policy="service * source test-vm1 ask"
    )
    retval = get_result_with_held_prompt(
        agent_service,
        lambda: system_info["domains"].pop("test-vm1"),
    )
    assert retval == "result=deny"
    assert [call.args[1] for call in agent_service.mock_calls] == [
        "policy.Ask",
        "policy.Notify",
    ]


@pytest.mark.parametrize(
    "options, target",
    [
        ("target=test-vm2", "test-vm2"),
        ("default_target=test-vm2", "test-vm2"),
        ("target=dom0", "dom0"),
        ("", "@dispvm:test-vm3"),
    ],
)
def test_044_ask_real_policy_unchanged_while_asking(
    options, target, agent_service
):
    parser.FilePolicy.return_value = parser.StringPolicy(
        policy=f"service * source @anyvm ask {options}"
    )
    retval = get_result_with_held_prompt(agent_service, target=target)
    assert f"target={target}" in retval.splitlines()


@pytest.mark.parametrize(
    "target, result", [("test-vm2", "allow"), ("test-vm1", "deny")]
)
def test_045_ask_changed_to_allow_while_asking(
    policy, agent_service, target, result
):
    policy.set_ask(["test-vm1", "test-vm2"])
    parser.FilePolicy.side_effect = [
        policy,
        parser.StringPolicy(
            policy="service * source @anyvm allow target=test-vm2"
        ),
    ]
    retval = get_result_with_held_prompt(agent_service, target=target)
    assert f"result={result}" in retval.splitlines()


def test_046_ask_remotevm_source_while_asking(
    policy, system_info, agent_service
):
    system_info["domains"]["remote"] = dict(
        system_info["domains"]["source"], type="RemoteVM", relayvm="source"
    )
    policy.set_ask(["test-vm1", "test-vm2"])
    agent_service.return_value = "allow:test-vm1"
    result = asyncio.run(
        qrexec_policy_exec.handle_request(
            "source",
            "test-vm1",
            "service+arg",
            logging.getLogger("policy"),
            policy_cache=PolicyCache(),
            requested_source="remote",
        )
    )
    assert "policy_source=remote" in result.splitlines()
