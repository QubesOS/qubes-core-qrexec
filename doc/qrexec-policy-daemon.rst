Qubes Policy Request Daemon
===========================

Protocol
^^^^^^^^

Request
-------

Newline-separated:

- domain_id=
- source=
- intended_target=
- service_and_arg=
- process_ident=

Optional arguments:

- assume_yes_for_ask=yes
- just_evaluate=yes
- requested_source=

End of request is always an empty line.

Response
--------

result=allow/deny

All responses that do not start with result=allow or result=deny are incorrect and will be rejected.
Any possible extensions may be placed on next lines.
Response is always terminated by EOF.

- result=allow requires autostart= and either target= or target_uuid= extensions.
- result=deny forbids autostart=, target= and target_uuid= extensions.

Extensions include:

- target=: The name of the target qube. If prefixed with @dispvm:, it indicates a disposable VM template, and a new disposable VM will be created automatically.
- target_uuid=: The UUID of the target qube.
- autostart=: True to automatically start the VM, False to not start it. Anything else is invalid.
- requested_target=: Normalized version of the target qube.
- service=: Service and argument to be used.
- policy_source=: The name of the source qube. This is the processed `SOURCE_QUBE` argument from `qrexec-client-vm` by policies.

policy.EvalFull
^^^^^^^^^^^^^^^

Call ``policy.EvalFull+SERVICE`` or ``policy.EvalFull+SERVICE+ARGUMENT`` in
dom0. Send the source qube name, one NUL byte and the intended target,
then close the input. The daemon evaluates the policy without starting
a qube, calling the service or prompting the user.

The reply is one JSON object followed by a newline. Examples::

    {"action": "allow", "target": "sys-net"}
    {"action": "ask", "targets": ["sys-net", "sys-whonix"], "default_target": null}
    {"action": "deny"}

For a caller outside dom0, grant access to the service in dom0 and to
each qube it may query. For example::

    policy.EvalFull +qubes.UpdatesProxy sys-gui dom0             allow
    policy.EvalFull +qubes.UpdatesProxy sys-gui @tag:guivm-sys-gui allow target=dom0

The daemon checks that calls to the same service with the same argument
from the caller to both the source and the intended target would be
allowed and routed to dom0. For ``@default`` it checks only the source.
For ``@dispvm`` and ``@dispvm:NAME`` it checks the disposable template.
An unauthorized query returns no data.

Grant access only to callers trusted to see redirected targets and the
entire list of choices for ``ask``, including qubes outside the queried set.
