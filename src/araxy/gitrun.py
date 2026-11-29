"""Running git inside a checkout that may be hostile.

The code under review comes with its own `.git/config` and `.gitattributes`, and git will run
commands those name (a file-system monitor, hooks, the transport used to fetch missing objects).
Every git call Araxy makes goes through `run_git`, which switches those off and keeps Araxy's
own secrets out of the child process.
"""
from __future__ import annotations

import os
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

# Settings from the command line override the repository's own config.
_HARDENING: tuple[str, ...] = (
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.pager=cat",
    "-c", "safe.bareRepository=explicit",
    "-c", "protocol.file.allow=never",
    "-c", "protocol.ext.allow=never",
    # No transport at all: Araxy never fetches, and a lazy fetch in a partial clone would run the
    # repository's own ssh command or credential helper on git older than 2.45, which ignores
    # GIT_NO_LAZY_FETCH. A per-protocol key in the repository config beats protocol.allow, so
    # each one is set too.
    "-c", "protocol.allow=never",
    "-c", "protocol.ssh.allow=never",
    "-c", "protocol.git.allow=never",
    "-c", "protocol.http.allow=never",
    "-c", "protocol.https.allow=never",
    "-c", "core.sshCommand=false",
    "-c", "credential.helper=",
    "-c", "core.askPass=false",
    # A submodule's inline diff runs git again inside the submodule, without --no-ext-diff, so
    # the submodule's own config could name an external diff command.
    "-c", "diff.submodule=short",
)


def git_env(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The environment for a git child: no ARAXY_* variables, and no fetching or prompting.

    GIT_NO_LAZY_FETCH stops a partial-clone repository from running its configured transport
    command to fetch a missing object, which is the one way a read-only git command still
    reaches the network (or a shell). It needs git 2.45 or newer; older versions ignore it, so
    _HARDENING also blocks every transport and the ssh, askpass and credential commands.
    """
    source = os.environ if environ is None else environ
    env = {key: value for key, value in source.items() if not key.upper().startswith("ARAXY_")}
    env.update(
        GIT_SSH_COMMAND="false",  # beats core.sshCommand and GIT_SSH in the inherited environment
        GIT_ASKPASS="false",
        SSH_ASKPASS="false",
        GIT_NO_LAZY_FETCH="1",
        GIT_TERMINAL_PROMPT="0",
        GIT_OPTIONAL_LOCKS="0",
        GIT_PAGER="cat",
    )
    return env


def run_git(
    root: str | Path,
    args: Sequence[str],
    *,
    timeout: float,
    config: Sequence[str] = (),
) -> subprocess.CompletedProcess[bytes]:
    """Run one read-only git command in `root`: an argument list, no shell, no stdin, a timeout.

    `config` is extra "key=value" settings. Returns the completed process (check the return
    code). Raises OSError when git cannot be started and subprocess.TimeoutExpired on timeout.
    """
    command = ["git", "--no-pager", *_HARDENING]
    for setting in config:
        command += ["-c", setting]
    command += list(args)
    return subprocess.run(
        command,
        cwd=str(root),
        env=git_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
