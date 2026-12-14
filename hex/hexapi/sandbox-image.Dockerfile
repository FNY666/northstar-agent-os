# The image the sandboxed tools run in -- `hexagent-tools:1.2`.
#
# WHY THIS FILE EXISTS HERE
#
# `hexapi/sandbox_exec.py` names the image every sandboxed tool runs
# in, so the image is part of the API's contract.  This file lives
# beside it so the contract and its recipe cannot drift apart.
#
# WHAT IT IS
#
# `hexagent-tools:1.1` (python + lief + capstone + upx + openssl) plus
# EXACTLY the five dependencies that the round-6 needs-runner backlog
# needed and that image was missing:
#
#   pefile   -- g1.dotnet_info, the .NET assembly reader
#   pillow   -- g4.screenshot_falsify, the PNG decoder
#   yara     -- g6.triage_copilot, the YARA-draft referee
#   git      -- g5.rebuild_from_source, the upstream diff
#   java     -- g3.jadx_safe, because jadx is a JVM program
#   dnfile   -- g1.dotnet_info, the .NET metadata reader
#   cryptography -- g1.apk_signing, the PKCS#7 signer identity
#
# MEASURED 2026-12-12: `hexagent-tools:1.1` had NONE of them.  A
# tool that needs one of them and reads attacker content cannot run in
# that image at all -- `dotnet_info` dies with `ModuleNotFoundError: No
# module named 'pefile'`, and `screenshot_falsify` reports every capture
# UNREADABLE ("PNG decoding needs Pillow").  Both are the CONTAINER
# being measured, not the artefact.  The image was extended rather than
# the tools exempted, because the iron rule is about WHERE a tool runs
# and not about WHAT it is allowed to lack.
#
# THE DEPENDENCY LIST WAS DERIVED, NOT GUESSED
#
# The first attempt at this image added five dependencies and the
# `dotnet_info` job still failed -- with `dnfile not installed: pip
# install dnfile`.  The list was then DERIVED by walking each tool's
# AST for its imports, so a sixth (`dnfile`) and a seventh
# (`cryptography`, which `apk_signing` needs to read the signer's
# identity and otherwise degrades to "the signer's identity could not
# be read") turned up before the image was rebuilt rather than after.
#
# NOTHING ELSE CHANGED
#
# The base image is the same, the rootfs is still read-only, /tmp and
# /run are still tmpfs, no host directory is added, and no host path is
# bind-mounted.  The image gains libraries and binaries; it gains no
# access.
#
# Build:
#   docker build -t hexagent-tools:1.2 -f hexapi/sandbox-image.Dockerfile .
#
# The build context is EMPTY on purpose: the repository root carries
# sample trees with broken symlinks and missing mount points, and a
# build context that cannot be walked fails before the build starts.
# The base image is the locally built hexagent-tools:1.1.
FROM hexagent-tools:1.1

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      yara \
      git \
      default-jre-headless \
 && pip3 install --no-cache-dir pefile pillow dnfile cryptography \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /plat
ENV HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1
