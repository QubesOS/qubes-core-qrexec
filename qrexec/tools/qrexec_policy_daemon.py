#
# The Qubes OS Project, http://www.qubes-os.org
#
# Copyright (C) 2019 Marta Marczykowska-Górecka
#                               <marmarta@invisiblethingslab.com>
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

import argparse
import functools
import json
import pathlib
import asyncio
import logging
import os

from ..utils import sanitize_domain_name, get_system_info
from .qrexec_policy_exec import handle_request
from .. import (
    POLICYPATH,
    POLICYSOCKET,
    POLICY_EVAL_SOCKET,
    POLICY_FULL_SOCKET,
    POLICY_GUI_SOCKET,
    RUNTIME_POLICY_PATH,
)
from ..exc import AccessDenied
from ..policy import parser
from ..policy.utils import PolicyCache

argparser = argparse.ArgumentParser(description="Evaluate qrexec policy daemon")

argparser.add_argument(
    "--policy-path",
    type=pathlib.Path,
    default=[RUNTIME_POLICY_PATH, POLICYPATH],
    help="Use alternative policy path",
    action="append",
)
argparser.add_argument(
    "--socket-path",
    type=pathlib.Path,
    default=POLICYSOCKET,
    help="Use alternative policy socket path",
)
argparser.add_argument(
    "--eval-socket-path",
    type=pathlib.Path,
    default=POLICY_EVAL_SOCKET,
    help="Use alternative policy eval socket path",
)
argparser.add_argument(
    "--full-socket-path",
    type=pathlib.Path,
    default=POLICY_FULL_SOCKET,
    help="Use alternative policy full eval socket path",
)
argparser.add_argument(
    "--gui-socket-path",
    type=pathlib.Path,
    default=POLICY_GUI_SOCKET,
    help="Use alternative policy gui eval socket path",
)

REQUIRED_REQUEST_ARGUMENTS = (
    "source",
    "intended_target",
    "service_and_arg",
)

OPTIONAL_REQUEST_ARGUMENTS = (
    "assume_yes_for_ask",
    "just_evaluate",
    "requested_source",
)

ALLOWED_REQUEST_ARGUMENTS = (
    REQUIRED_REQUEST_ARGUMENTS + OPTIONAL_REQUEST_ARGUMENTS
)


async def handle_client_connection(log, policy_cache, reader, writer):

    args = {}

    try:
        while True:
            line = await reader.readline()
            line = line.decode("ascii").rstrip("\n")

            if not line:
                break

            argument, value = line.split("=", 1)
            if argument in args:
                log.error(
                    "error parsing policy request: "
                    "duplicate argument {}".format(argument)
                )
                return
            if argument not in ALLOWED_REQUEST_ARGUMENTS:
                log.error(
                    "error parsing policy request: unknown argument {}".format(
                        argument
                    )
                )
                return

            if argument in ("assume_yes_for_ask", "just_evaluate"):
                if value == "yes":
                    value = True
                elif value == "no":
                    value = False
                else:
                    log.error(
                        "error parsing policy request: invalid bool value "
                        "{} for argument {}".format(value, argument)
                    )
                    return

            args[argument] = value

        if not all(arg in args for arg in REQUIRED_REQUEST_ARGUMENTS):
            log.error("error parsing policy request: required argument missing")
            return

        result = await handle_request(
            **args, log=log, policy_cache=policy_cache
        )

        writer.write(
            result.encode("ascii", "strict") if result else b"result=deny\n"
        )
        await writer.drain()

    finally:
        writer.close()


async def read_all_up_to_limit(
    stream: asyncio.StreamReader, limit: int
) -> bytes:
    """
    Read up to ``limit`` bytes.  Retries on partial reads.
    """
    untrusted_data = []
    while limit > 0:
        untrusted_data_just_read = await stream.read(limit)
        if not untrusted_data_just_read:
            break
        limit -= len(untrusted_data_just_read)
        untrusted_data.append(untrusted_data_just_read)
    return b"".join(untrusted_data)


async def _extract_qrexec_parameters(reader):
    """
    Extract data from an incoming socket-based qrexec connection.
    FIXME: make this a reusable library.

    Returns the qrexec command (with argument) and the remote domain.
    Both have already been sanitized by qrexec.
    """
    # Qrexec guarantees that this space will be present.
    qrexec_command_with_arg = (await reader.readuntil(b" "))[:-1].split(b"+", 1)
    try:
        invoked_service, service_argument = qrexec_command_with_arg
    except ValueError:
        invoked_service = qrexec_command_with_arg[0]
        service_argument = None
    # Same with this NUL character.
    qrexec_metadata = (await reader.readuntil(b"\0"))[:-1]
    # The space will only be present in dom0.
    remote_domain = qrexec_metadata.split(b" ", 1)[0].decode("ascii", "strict")
    return invoked_service, service_argument, remote_domain


def _authorize_query(policy, system_info, *, caller, service, source, target):
    domains = system_info["domains"]

    def check(qube):
        if qube not in domains:
            raise AccessDenied("query not allowed")
        if caller == "dom0":
            return
        request = parser.Request(
            "policy.EvalFull",
            "+" + service,
            caller,
            qube,
            system_info=system_info,
        )
        result = policy.evaluate(request)
        if not isinstance(result, parser.AllowResolution) or not parser.is_dom0(
            result.target
        ):
            raise AccessDenied("query not allowed")

    check(source)
    if target == "@default":
        return
    if target == "@dispvm":
        target = domains[source].get("default_dispvm")
    elif target.startswith("@dispvm:"):
        target = target[len("@dispvm:") :]
    elif target == "@adminvm":
        target = "dom0"
    check(target)


def _eval_full(policy, system_info, *, caller, service, source, target):
    _authorize_query(
        policy,
        system_info,
        caller=caller,
        service=service,
        source=source,
        target=target,
    )
    name, _, argument = service.partition("+")
    try:
        request = parser.Request(
            name, "+" + argument, source, target, system_info=system_info
        )
        result = policy.evaluate(request)
        if isinstance(result, parser.AskResolution):
            return {
                "action": "ask",
                "targets": sorted(result.targets_for_ask),
                "default_target": result.default_target,
            }
        if result.target == source:
            raise AccessDenied("loopback qrexec connection not supported")
        return {"action": "allow", "target": result.target}
    except AccessDenied:
        return {"action": "deny"}


# pylint: disable=too-many-return-statements,too-many-arguments,too-many-positional-arguments
async def qrexec_policy_eval(
    log,
    policy_cache,
    service_name,
    reader,
    writer,
    remote_domain,
    service_queried,
):
    # service_queried is already restricted by qrexec since it's passed as
    # argument to the policy.Eval service. So we just check that when it's
    # split by '+' in handler_request to get the service name to evaluate it
    # that name won't be empty.
    if (
        service_queried is None
        or len(service_queried) == 0
        or service_queried[0:1] == b"+"
    ):
        log.warning(
            "%s requires an argument (the service to query), but"
            "%s did not provide one",
            service_name,
            remote_domain,
        )
        return
    untrusted_data = await read_all_up_to_limit(reader, 96)
    try:
        ### SANITIZE BEGIN
        untrusted_source, untrusted_target = untrusted_data.split(b"\0", 1)
        del untrusted_data

        # Check that qube name lengths are reasonable
        # pylint: disable=superfluous-parens
        if not (1 <= len(untrusted_target) <= 63):
            log.warning(
                "%s: %s sent a target of length %d, but the limit is 63",
                service_name,
                remote_domain,
                len(untrusted_target),
            )
            return
        # pylint: disable=superfluous-parens
        if not (1 <= len(untrusted_source) <= 31):
            log.warning(
                "%s: %s sent a source of length %d, but the limit is 31",
                service_name,
                remote_domain,
                len(untrusted_source),
            )
            return
        untrusted_source = untrusted_source.decode("ascii", "strict")
        untrusted_target = untrusted_target.decode("ascii", "strict")

        # these throw exceptions if the domain name is not valid
        sanitize_domain_name(untrusted_source, True)
        target_name = untrusted_target
        if service_name == b"policy.EvalFull" and target_name.startswith(
            "@dispvm:"
        ):
            target_name = target_name[len("@dispvm:") :]
        sanitize_domain_name(target_name, True)
        ### SANITIZE END
        source, intended_target = untrusted_source, untrusted_target
    except (ValueError, UnicodeError):
        log.warning(
            "%s: invalid data from qube %s", service_name, remote_domain
        )
        return

    system_info = get_system_info()
    if service_name == b"policy.EvalGUI":
        domains = system_info["domains"]
        tag = "guivm-" + remote_domain
        for i in (source, intended_target):
            if i not in domains or tag not in domains[i]["tags"]:
                log.warning(
                    "%s can only be invoked by a "
                    "domain that provides GUI to both the source "
                    "and target domains, not %s",
                    service_name,
                    remote_domain,
                )
                return

    service = service_queried.decode("ascii", "strict")
    if service_name == b"policy.EvalFull":
        try:
            result = json.dumps(
                _eval_full(
                    policy_cache.get_policy(),
                    system_info,
                    caller=remote_domain,
                    service=service,
                    source=source,
                    target=intended_target,
                )
            )
        except AccessDenied as err:
            log.warning(
                "policy.EvalFull query from %s denied: %s", remote_domain, err
            )
            return
    else:
        result = await handle_request(
            source=source,
            intended_target=intended_target,
            service_and_arg=service,
            assume_yes_for_ask=True,
            just_evaluate=True,
            log=log,
            policy_cache=policy_cache,
            system_info=system_info,
        )

    writer.write(result.encode("ascii", "strict") + b"\n")
    await writer.drain()


# pylint: disable=too-many-arguments
async def handle_qrexec_connection(
    reader, writer, *, log, policy_cache, service_name
):
    """
    Handle a connection to the qrexec policy socket.
    """
    try:
        (
            invoked_service,
            service_queried,
            remote_domain,
        ) = await _extract_qrexec_parameters(reader)
        if invoked_service != service_name:
            # This is an error because qrexec should forbid this.
            log.error(
                "%s invoked with incorrect name %s by %s",
                service_name,
                invoked_service,
                remote_domain,
            )
            return
        await qrexec_policy_eval(
            log,
            policy_cache,
            service_name,
            reader,
            writer,
            remote_domain,
            service_queried,
        )
    finally:
        writer.close()


async def start_serving(args=None):
    args = argparser.parse_args(args)
    if len(args.policy_path) > 2:
        args.policy_path = args.policy_path[2:]

    logging.basicConfig(format="%(message)s")
    log = logging.getLogger("policy")
    log.setLevel(logging.INFO)

    services = {
        b"policy.EvalSimple": args.eval_socket_path,
        b"policy.EvalGUI": args.gui_socket_path,
        b"policy.EvalFull": args.full_socket_path,
    }
    paths = [args.socket_path, *services.values()]
    for i in paths:
        try:
            os.unlink(i)
        except FileNotFoundError:
            pass
    policy_cache = PolicyCache(args.policy_path)
    policy_cache.initialize_watcher()
    policy_server = await asyncio.start_unix_server(
        functools.partial(handle_client_connection, log, policy_cache),
        path=args.socket_path,
    )

    servers = [policy_server]
    for service_name, path in services.items():
        handler = functools.partial(
            handle_qrexec_connection,
            log=log,
            policy_cache=policy_cache,
            service_name=service_name,
        )
        servers.append(await asyncio.start_unix_server(handler, path=path))

    for i in paths:
        os.chmod(i, 0o660)

    await asyncio.wait(
        [asyncio.create_task(server.serve_forever()) for server in servers]
    )


def main(args=None):
    import grp

    os.umask(0o007)
    if os.getuid() == 0:
        os.setgid(grp.getgrnam("qubes").gr_gid)
    # pylint: disable=no-member
    # due to travis' limitations we have to use python 3.5 in pylint
    asyncio.run(start_serving(args))


if __name__ == "__main__":
    main()
