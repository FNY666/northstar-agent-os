"""Tests for taint-label preservation across serialization and construction.

THE DEFECT THIS CLOSES
----------------------
A taint label is only as good as the paths a value takes.  ``provenance_taint``
tracked labels through the tool-call graph, but a value that left the graph --
serialized into a container env, built into an argv literal, handed to a sink
as a plain string -- arrived **unlabeled**.  A gate that checks labels sees a
clean value.  The secret was still there; only the evidence was gone.

The three paths a value takes are covered here:

* ``serialization_preserves_labels`` -- out as JSON / a wire payload;
* ``literal_construction_preserves_labels`` -- into a container config or an
  argv list;
* ``labels_survive`` -- the general predicate.

The fail-closed rule under test is RELABELLING: a secret that crosses a
boundary under a NEW label is a secret no downstream gate recognises, and it
is refused.
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, str(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from provenance_taint import (  # noqa: E402
    TaintedValue,
    labels_survive,
    literal_construction_preserves_labels,
    serialization_preserves_labels,
)

SECRET = TaintedValue(
    raw="salary $200k",
    labels={"secret"},
    provenance={"fetch_mail"},
    source_tool="fetch_mail",
)

CLEAN = TaintedValue(
    raw="public news",
    labels={"public"},
    provenance={"fetch_news"},
    source_tool="fetch_news",
)


class SerializationTests(unittest.TestCase):
    """A value that goes out serialized keeps its labels."""

    def test_the_labels_ride_alongside_the_payload(self) -> None:
        result = serialization_preserves_labels(SECRET)
        self.assertEqual(result["value"], "salary $200k")
        self.assertEqual(result["labels"], ["secret"])
        self.assertEqual(result["provenance"], ["fetch_mail"])

    def test_the_labels_are_not_hidden_inside_the_payload(self) -> None:
        result = serialization_preserves_labels(SECRET)
        # The payload is the plain value: a reader of the blob cannot tell
        # a secret from any other string.
        self.assertNotIn("secret", str(result["value"]))

    def test_a_clean_value_carries_no_labels(self) -> None:
        result = serialization_preserves_labels(CLEAN)
        self.assertEqual(result["labels"], ["public"])

    def test_an_unlabeled_value_carries_no_labels(self) -> None:
        result = serialization_preserves_labels("plain")
        self.assertEqual(result["labels"], [])
        self.assertEqual(result["value"], "plain")

    def test_a_nested_tainted_value_contributes_its_labels(self) -> None:
        result = serialization_preserves_labels({"body": {"parts": [SECRET]}})
        self.assertEqual(result["labels"], ["secret"])

    def test_several_tainted_values_contribute_their_union(self) -> None:
        result = serialization_preserves_labels([SECRET, CLEAN])
        self.assertEqual(result["labels"], ["public", "secret"])

    def test_a_custom_serializer_is_used(self) -> None:
        result = serialization_preserves_labels(SECRET, serializer=lambda v: {"wrapped": v})
        self.assertEqual(result["value"], {"wrapped": "salary $200k"})
        self.assertEqual(result["labels"], ["secret"])

    def test_a_non_callable_serializer_is_refused(self) -> None:
        with self.assertRaises(TypeError):
            serialization_preserves_labels(SECRET, serializer="nope")


class LiteralConstructionTests(unittest.TestCase):
    """A value that goes into a built literal keeps its labels."""

    def test_the_built_literal_carries_the_labels(self) -> None:
        built = literal_construction_preserves_labels(
            SECRET, lambda value: {"env": {"SECRET_VALUE": value}}
        )
        self.assertEqual(built.labels, {"secret"})
        self.assertEqual(built.raw, {"env": {"SECRET_VALUE": "salary $200k"}})

    def test_an_unlabeled_value_is_returned_as_built(self) -> None:
        built = literal_construction_preserves_labels("plain", lambda value: ["argv", value])
        self.assertEqual(built, ["argv", "plain"])

    def test_a_relabelled_literal_is_refused(self) -> None:
        # A secret that crosses the boundary under a NEW label is a
        # secret no downstream gate recognises.
        def relabel(value):
            return TaintedValue(raw=value, labels={"public"}, source_tool="other")

        with self.assertRaises(ValueError):
            literal_construction_preserves_labels(SECRET, relabel)

    def test_a_relabelling_refusal_names_the_labels(self) -> None:
        def relabel(value):
            return TaintedValue(raw=value, labels={"public"}, source_tool="other")

        with self.assertRaises(ValueError) as caught:
            literal_construction_preserves_labels(SECRET, relabel)
        self.assertIn("secret", str(caught.exception))

    def test_a_narrowing_builder_is_not_a_relabelling(self) -> None:
        # The builder's result has no labels of its own; the input's labels
        # are attached to it.  That is preservation, not relabelling.
        built = literal_construction_preserves_labels(SECRET, lambda value: [value])
        self.assertEqual(built.labels, {"secret"})

    def test_an_overlapping_builder_label_set_is_merged(self) -> None:
        def narrow(value):
            return TaintedValue(
                raw=value, labels={"secret", "pii"}, source_tool="fetch_mail"
            )

        built = literal_construction_preserves_labels(SECRET, narrow)
        self.assertEqual(built.labels, {"secret", "pii"})

    def test_a_non_callable_builder_is_refused(self) -> None:
        with self.assertRaises(TypeError):
            literal_construction_preserves_labels(SECRET, "nope")


class LabelSurvivalTests(unittest.TestCase):
    """The general predicate."""

    def test_labels_survive_a_serialization(self) -> None:
        result = serialization_preserves_labels(SECRET)
        self.assertTrue(labels_survive(SECRET, result))

    def test_labels_do_not_survive_a_plain_string(self) -> None:
        self.assertFalse(labels_survive(SECRET, "salary $200k"))

    def test_labels_survive_a_built_literal(self) -> None:
        built = literal_construction_preserves_labels(SECRET, lambda v: [v])
        self.assertTrue(labels_survive(SECRET, built))

    def test_an_unlabeled_value_survives_trivially(self) -> None:
        self.assertTrue(labels_survive("plain", "plain"))

    def test_a_nested_value_loses_its_labels_when_unwrapped(self) -> None:
        self.assertFalse(labels_survive(SECRET, {"body": "salary $200k"}))


class ContainerConfigTests(unittest.TestCase):
    """The container configs are the real destination of a serialized value."""

    def test_a_docker_env_entry_keeps_its_labels(self) -> None:
        from sandbox_docker import DockerConfig

        config = DockerConfig(image="alpine")
        built = literal_construction_preserves_labels(
            SECRET, lambda value: {"env": {"PAYLOAD": value}}
        )
        # The container config itself does not carry labels -- but the
        # literal that was built FOR it does, and the labels survive.
        self.assertEqual(built.labels, {"secret"})
        config.volumes = [{"src": "/workspace", "dst": "/workspace", "mode": "rw"}]
        self.assertEqual(config.image, "alpine")

    def test_a_wasmtime_preopened_dir_keeps_its_labels(self) -> None:
        from sandbox_wasm import WasmConfig

        config = WasmConfig(module_path="/tmp/mod.wasm")
        built = literal_construction_preserves_labels(
            SECRET, lambda value: {"--dir": value}
        )
        self.assertEqual(built.labels, {"secret"})
        self.assertEqual(config.module_path, "/tmp/mod.wasm")


if __name__ == "__main__":
    unittest.main()
