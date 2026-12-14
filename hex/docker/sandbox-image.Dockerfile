# The image the sandboxed tools run in.
#
# It is `hexagent-tools:1.0` (python + lief + capstone) plus the TOOLS a
# sandboxed tool needs to shell out to.  The ELF unpacker needs upx; a
# sandbox without it would report UNAVAILABLE for a reason that has
# nothing to do with the binary under analysis -- the tool would be
# judging the container, not the sample.
#
# Build:
#   docker build -t hexagent-tools:1.1 -f docker/sandbox-image.Dockerfile .
#
# The build context is EMPTY on purpose: the repository root carries
# sample trees with broken symlinks and missing mount points, and a
# build context that cannot be walked fails before the build starts.
# The base image is the locally built hexagent-tools:1.0.
FROM hexagent-tools:1.0

RUN apt-get update \
 && apt-get install -y --no-install-recommends upx-ucl \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /plat
ENV HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1
