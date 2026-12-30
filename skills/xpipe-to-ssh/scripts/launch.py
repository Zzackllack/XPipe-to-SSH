#!/usr/bin/env -S uv run --no-project --quiet --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["xpipe-to-ssh==1.7.1"]
# ///
"""Run the pinned xpipe-to-ssh release from PyPI without a global install."""

from xpipe_to_ssh.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
