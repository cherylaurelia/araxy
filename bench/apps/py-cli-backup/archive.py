# Toy app for the Araxy benchmark. Test data: read, never run.
import ast
import os
import subprocess
import zipfile
from datetime import datetime, timezone


def timestamp_label():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def compress(path, tool):
    output = f"{path.rstrip('/')}-{timestamp_label()}.tar.z"
    subprocess.run(f"tar -cf - {path} | {tool} > {output}", shell=True, check=True)
    return output


def restore_member(archive_path, member, dest):
    base = os.path.realpath(dest)
    target = os.path.realpath(os.path.join(base, member))
    if os.path.commonpath([base, target]) != base:
        raise ValueError(f"{member} is outside {dest}")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with zipfile.ZipFile(archive_path) as zf, open(target, "wb") as out:
        out.write(zf.read(member))
    return target


def checksum(path):
    result = subprocess.run(["sha256sum", "--", path], capture_output=True, text=True, check=True)
    return result.stdout.split()[0]


def read_retention(policy_path):
    with open(policy_path) as fh:
        return ast.literal_eval(fh.read())
