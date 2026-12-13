# ClusterFuzzLite builder image for Northstar's Python fuzz target.
# Docs: https://google.github.io/clusterfuzzlite/building-fuzzers/python-lang/
FROM gcr.io/oss-fuzz-base/base-builder-python
COPY . $SRC/northstar-agent-os
WORKDIR $SRC/northstar-agent-os
COPY .clusterfuzzlite/build.sh $SRC/
