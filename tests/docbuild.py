"""Docstring-based API reference generator and documentation checker.

This is the "build" half of the repository's four-layer documentation
structure (quick start in the READMEs -> concepts -> guides -> API reference):

* ``build`` regenerates ``docs/api/<component>.md`` from the docstrings of each
  component's public modules (pure ``ast``: nothing is imported, so the build
  is hermetic and works offline with the standard library only);
* ``verify`` checks, without writing, that the committed API pages are fresh
  (byte-identical to what the generator produces) and that every internal
  markdown link in the repository resolves to an existing file.

The same checks run as unit tests (``tests/test_docbuild.py``) under
``make test`` and are repeated by the CI documentation job (structure tests +
this build/link check).

Usage:
    python3 tests/docbuild.py build     # regenerate docs/api/*.md
    python3 tests/docbuild.py verify    # freshness + links; exit 1 on drift
"""
from __future__ import annotations

import ast
import re
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API_DIR = ROOT / "docs" / "api"

# component name (docs/api slug and directory name) -> public modules.
# Modules are listed explicitly on purpose: an added public module must be
# consciously exposed in the API reference (and the freshness check then keeps
# it there).
MANIFEST: dict[str, tuple[str, ...]] = {
    "northstar-run-contract": ("contract", "binding", "adapter", "audit", "policy"),
    "northstar-run-evidence": (
        "evidence_contract",
        "evidence_chain",
        "evidence_store",
        "sealed_receipt",
        "audit_adapter",
        "evidence_cli",
    ),
    "northstar-host": ("authorization", "workspace", "host_audit", "host_policy"),
    "northstar-durable-run": (
        "durable_contract",
        "durable_wait",
        "event_store",
        "action_gateway",
        "runner",
        "runtime_journal",
        "wait_journal",
        "verifier",
        "trace_metrics",
        "evaluation",
        "durable_audit",
        "tool_ledger",
        "blob_store",
        "event_migration",
        "tool_allowlist",
        "timelock",
        "tool_receipt",
        "receipt_gate",
        "governed_memory",
        "agent_loop",
        "agent_entry",
        "agent_driver",
        "governed_dispatch",
        "kernel_journal",
        "planner_adapter",
        "openai_compatible_planner",
        "repo_read",
        "workspace_list",
        "workspace_write",
        "completion_contract_v2",
        "completion_replay",
        "advisory_report",
        "agent_benchmark",
        "completion_advisory",
        "completion_batch_replay",
        "completion_coverage",
        "completion_live_shadow",
        "completion_shadow",
        "completion_workspace_snapshot",
        "live_benchmark",
        "live_run",
        "live_shadow_run",
        "mutation_check",
        "recovery_shadow",
    ),
    "northstar-agent-interop": (
        "interop_contract",
        "handoff",
        "interop_adapter",
        "canary",
        "process_adapter",
        "process_backend",
        "remote_worker",
        "remote_transport",
        "backend_router",
        "causal_store",
        "experience_layering",
        "experience_middleware",
        "graph_store",
        "route_causality",
        "route_ledger",
        "route_lineage",
        "route_state",
    ),
    "northstar-codex-sidecar": ("sidecar", "transport", "service", "sidecar_socket"),
    "northstar-egress-sidecar": ("egress_sidecar", "egress_socket", "transport", "lease_table", "retry_contract_egress"),
    "northstar-agent-runtime": (
        "app_server",
        "approval_rules",
        "cancellation_tombstone",
        "checkpoint_store",
        "durable_resume",
        "scope_qualifier",
        "shutdown_unwind",
        "tool_failure",
        "agb_smoke_corpus",
        "asi04_probes",
        "asi08_probes",
        "asi09_probes",
        "evasion_corpus",
        "message_signing",
        "adjudication",
        "asi07_corpus",
        "masdrift_corpus",
        "claimed_auth_corpus",
        "post_dispatch_monitor",
        "capability_warrants",
        "embodied",
        "greenwash",
        "mandate_credentials",
        "orbital_agents",
        "procurement_agents",
        "hr_agents",
        "waste_agents",
        "adtech_agents",
        "energybid_agents",
        "underwriting_agents",
        "disaster_agents",
        "pharma_agents",
        "legal_agents",
        "govservices_agents",
        "moderation_agents",
        "manufacturing_agents",
        "construction_agents",
        "housing_ai_agents",
        "supplychain_agents",
        "audit_agents",
        "tax_agents",
        "permit_agents",
        "water_agents",
        "grid_agents",
        "licensing",
        "mining_agents",
        "labor_algo",
        "forest_fish",
        "telecom_agents",
        "approver_separation",
        "attested_receipts",
        "agent_readiness",
        "agents",
        "agent_files",
        "agent_identity",
        "agri",
        "booking_agents",
        "budget",
        "canonical_json",
        "checkpoints",
        "commerce",
        "cli",
        "command_hooks",
        "compaction",
        "companionship",
        "compute_budget",
        "consent_receipts",
        "contract_bridge",
        "doctor",
        "drift_probe",
        "durable_bridge",
        "egress_client",
        "egress_enforcer",
        "egress_watch",
        "attack_engine",
        "dast_join",
        "dast_scanner",
        "loopback_range",
        "interop_bridge",
        "memory",
        "memory_safety",
        "model_lineage",
        "events",
        "frontmatter",
        "game_agents",
        "insurance",
        "governance_bench",
        "harness_binding",
        "hooks",
        "loop",
        "mcp_client",
        "mcp_config",
        "mcp_admission",
        "session_replay",
        "step_compliance",
        "step_journal",
        "resume_planner",
        "resume_approval",
        "tool_effects",
        "static_verify",
        "mcp_elicitation",
        "mcp_http",
        "mcp_idempotency",
        "mcp_negotiate",
        "mcp_oauth",
        "mcp_tasks",
        "decision_model",
        "action_card",
        "multisig",
        "passport",
        "permissions",
        "plugin_load",
        "plugin_manifest",
        "policy_file",
        "postconditions",
        "offline_bundle",
        "process_receipts",
        "twin_receipts",
        "sports_agents",
    "defense_agents",
        "retail_agents",
        "dating_agents",
        "science_agents",
    "eldercare_agents",
    "proptech_agents",
        "newsmedia_agents",
    "support_agents",
        "finance_agents",
        "agrifood_agents",
        "transport_agents",
        "healthcare_agents",
        "education_agents",
        "quantum_timeline",
        "product_path",
        "provider_retry",
        "provenance_taint",
        "run_setup",
        "sdk",
        "acp_server",
        "scaffold",
        "sessions",
        "session_lease",
        "session_view",
        "session_ui",
        "sidecar_client",
        "skill_audit",
        "skill_check",
        "skills",
        "soc_verdicts",
        "stream_guard",
        "herd_gate",
        "housing",
        "deployment_registry",
        "scene_bound",
        "language_cap",
        "evaluator_access",
        "incident_receipts",
        "synthetic_cap",
        "dual_use",
        "editorial",
        "env_cost",
        "tracing",
        "vendor_chain",
        "safety_envelope",
        "audit_export",
        "akf_export",
        "audit_chain",
        "delegation_credentials",
        "audit_cli",
        "audit_rekor",
        "audit_archive",
        "audit_scitt",
        "hlc",
        "trace_export",
        "ed25519",
        "evidence_tiers",
        "tools.__init__",
        "tools.effect_envelope",
        "tools.os_sandbox",
        "tools.seccomp",
        "tools.capdrop",
        "tools.pledge",
        "tools.parallel",
        "tools.path_integrity",
        "tools.shell",
        "tools.skill_scripts",
        "tools.verify_invariants",
        "tools.fetch",
        "tools.sandbox",
        "audit_merkle",
        "dataflow_policy",
        "plugin_trust",
        # The package's own module is the re-export surface embedders import from, so it
        # is documented rather than assumed.
        "providers.__init__",
        "providers.base",
        "providers.anthropic",
        "providers.openai_compat",
        "providers.scripted",
        "code_resume", "checkpoint_select",
        "code_task", "verification", "memory_integrity", "ssrf_detect", "tool_input_schema",
        "runtime_evidence",
        "providers.http_response_limits", "tools.code", "tools.resource_limits", "tools.systemd_scope",
        "a2a_budget_combo", "a2a_gates", "a2abreak_probes", "ab_testing",
        "abac_engine", "abe_interface", "abstract_interp", "abuse_limits",
        "abuse_reporter", "account_recovery", "action_card", "action_verifier",
        "active_learning", "activity_worker", "adjudication", "adtech_agents",
        "adversarial_detector", "adversarial_robustness", "agb_smoke_corpus", "agent_files",
        "agent_identity", "agent_memory", "agent_readiness", "agent_threat_bench_adapter", "agents",
        "agri", "agrifood_agents", "ai_accident", "ai_accountability",
        "ai_accountability_auditing", "ai_accountability_certification", "ai_accountability_incident", "ai_accountability_mitigation",
        "ai_accountability_monitoring", "ai_accountability_remediation", "ai_accountability_risk", "ai_accountability_testing",
        "ai_accountability_threat", "ai_accountability_validation", "ai_accountability_verification", "ai_accountability_vulnerability",
        "ai_act", "ai_adversarial", "ai_alignment", "ai_assurance",
        "ai_attack", "ai_attestation", "ai_attribution", "ai_audit",
        "ai_benchmarking", "ai_bias", "ai_calibration", "ai_certification",
        "ai_charter", "ai_circuit", "ai_compliance", "ai_compliance_auditing",
        "ai_compliance_certification", "ai_compliance_incident", "ai_compliance_mitigation", "ai_compliance_monitoring",
        "ai_compliance_remediation", "ai_compliance_risk", "ai_compliance_testing", "ai_compliance_threat",
        "ai_compliance_validation", "ai_compliance_verification", "ai_compliance_vulnerability", "ai_concept",
        "ai_constitution", "ai_containment", "ai_contestability_auditing", "ai_contestability_certification",
        "ai_contestability_incident", "ai_contestability_mitigation", "ai_contestability_monitoring", "ai_contestability_remediation",
        "ai_contestability_risk", "ai_contestability_testing", "ai_contestability_threat", "ai_contestability_validation",
        "ai_contestability_verification", "ai_contestability_vulnerability", "ai_counterfactual", "ai_defense",
        "ai_detection", "ai_distillation", "ai_distribution_shift", "ai_ensemble",
        "ai_ethics", "ai_ethics_auditing", "ai_ethics_certification", "ai_ethics_incident",
        "ai_ethics_mitigation", "ai_ethics_monitoring", "ai_ethics_remediation", "ai_ethics_risk",
        "ai_ethics_testing", "ai_ethics_threat", "ai_ethics_validation", "ai_ethics_verification",
        "ai_ethics_vulnerability", "ai_evaluation", "ai_explainability", "ai_exploit",
        "ai_failure", "ai_fairness", "ai_fairness_auditing", "ai_fairness_certification",
        "ai_fairness_incident", "ai_fairness_mitigation", "ai_fairness_monitoring", "ai_fairness_remediation",
        "ai_fairness_risk", "ai_fairness_testing", "ai_fairness_threat", "ai_fairness_validation",
        "ai_fairness_verification", "ai_fairness_vulnerability", "ai_feature", "ai_fuzzing",
        "ai_gating", "ai_governance", "ai_harm", "ai_incident",
        "ai_interpretability", "ai_isolation", "ai_liability", "ai_mechanistic",
        "ai_mitigation", "ai_monitoring", "ai_ood_detection", "ai_oversight",
        "ai_oversight_auditing", "ai_oversight_certification", "ai_oversight_incident", "ai_oversight_mitigation",
        "ai_oversight_monitoring", "ai_oversight_remediation", "ai_oversight_risk", "ai_oversight_testing",
        "ai_oversight_threat", "ai_oversight_validation", "ai_oversight_verification", "ai_oversight_vulnerability",
        "ai_pentesting", "ai_perturbation", "ai_policy", "ai_prevention",
        "ai_principles", "ai_privacy", "ai_probing", "ai_pruning",
        "ai_quarantine", "ai_recourse", "ai_recovery", "ai_redress",
        "ai_redteaming", "ai_regulation", "ai_remediation", "ai_resilience",
        "ai_risk", "ai_robustness", "ai_robustness_auditing", "ai_robustness_certification",
        "ai_robustness_incident", "ai_robustness_mitigation", "ai_robustness_monitoring", "ai_robustness_remediation",
        "ai_robustness_risk", "ai_robustness_testing", "ai_robustness_threat", "ai_robustness_validation",
        "ai_robustness_verification", "ai_robustness_vulnerability", "ai_safety", "ai_safety_auditing",
        "ai_safety_certification", "ai_safety_incident", "ai_safety_mitigation", "ai_safety_monitoring",
        "ai_safety_remediation", "ai_safety_risk", "ai_safety_testing", "ai_safety_threat",
        "ai_safety_validation", "ai_safety_verification", "ai_safety_vulnerability", "ai_saliency",
        "ai_sandbox", "ai_security", "ai_standards", "ai_stress_testing",
        "ai_surveillance", "ai_testing", "ai_threat", "ai_throttling",
        "ai_traceability_auditing", "ai_traceability_certification", "ai_traceability_incident", "ai_traceability_mitigation",
        "ai_traceability_monitoring", "ai_traceability_remediation", "ai_traceability_risk", "ai_traceability_testing",
        "ai_traceability_threat", "ai_traceability_validation", "ai_traceability_verification", "ai_traceability_vulnerability",
        "ai_transparency", "ai_transparency_auditing", "ai_transparency_certification", "ai_transparency_incident",
        "ai_transparency_mitigation", "ai_transparency_monitoring", "ai_transparency_remediation", "ai_transparency_risk",
        "ai_transparency_testing", "ai_transparency_threat", "ai_transparency_validation", "ai_transparency_verification",
        "ai_transparency_vulnerability", "ai_uncertainty", "ai_validation", "ai_verification",
        "ai_visualization", "ai_vulnerability", "akf_export", "alert_manager",
        "alert_trigger_registry",
        "aligned_ai", "alignment_eval", "aml_screener", "amplification",
        "amqp_broker", "analytics_tracker", "ansible_playbook", "anti_entropy",
        "api_analytics", "api_client_gen", "api_gateway", "api_versioning",
        "apikey_manager", "approval_chain", "approval_chain_time", "approval_sla",
        "approval_sla_time", "approver_separation", "artifact_publisher", "asi04_probes",
        "asi07_corpus", "asi08_probes", "asi09_probes", "assistance_game",
        "assurance", "attested_receipts", "attribution", "audio_processor",
        "audit_agents", "audit_archive", "audit_chain", "audit_cli",
        "audit_committee", "audit_compaction", "audit_export", "audit_head_holder", "audit_management",
        "audit_merkle", "audit_rekor", "audit_scitt", "audit_shipper",
        "auth_dict", "automated_alignment", "backdoor", "backdoor_detection",
        "backdoor_detector", "backpressure", "backup_manager", "bandit_algorithm",
        "barcode_scanner", "bash_parser", "batch_processing", "bcp", "bdd_interface",
        "benchmark", "benchmark_runner", "beneficial_ai", "bft_interface",
        "bilinear_accumulator", "billing_engine", "blind_rerunner", "bloom_filter", "blue_green_deploy",
        "booking_agents", "bot_manager", "bpmn_engine", "btree_index",
        "budget", "budget_approval_combo", "budget_combo", "budget_token_bucket",
        "bug_bounty", "bulkhead", "bulkhead_pattern", "byzantine_agreement",
        "c2pa", "cache_aside", "cache_stampede", "cache_tier",
        "calendar_service", "canary_controller", "canonical_json", "capability_eval",
        "capability_reassembly", "capability_warrants", "cci_detector", "ccpa",
        "cd_deployer", "cdn_manager", "cep_engine", "cert_manager",
        "chain_of_thought", "change_data_capture", "changelog", "changelog_generator",
        "chaos_experiment", "checkpoints", "ci_pipeline", "circuit",
        "circuit_breaker", "cirl", "claimed_auth_corpus", "cli",
        "cmmc", "coap_server", "code_formatter", "code_signer",
        "column_store", "command_hooks", "commerce", "compaction",
        "compaction_approval_combo", "compaction_masking", "companionship", "compliance",
        "compliance_checker", "compliance_reports", "compute_budget", "confidential_compute",
        "confidential_vm", "config_management", "config_server", "conformity",
        "congestion_control", "connection_pool", "connector_sdk", "consensus_interface",
        "consent_manager", "consent_receipts", "consistent_hash", "consistent_hashing",
        "constitutional_ai", "constitutional_monitor", "construction_agents", "contacts_manager",
        "container_registry", "content_authenticity", "content_moderator",
        "context_budget", "context_controller", "context_window",
        "contract_bridge", "contract_tester", "control_testing", "controllable_ai",
        "cooperative_irl", "coppa", "corrigibility", "count_min_sketch",
        "coverage_reporter", "cqrs", "cqrs_pattern", "crdt_counter",
        "crdt_interface", "crdt_map", "crdt_set", "credential_detector",
        "crisis_management", "critique_model", "cron_scheduler", "crypto_agility",
        "csv_processor", "currency_converter", "custom_domains", "dag_scheduler",
        "dast_scanner", "data_catalog", "data_deletion", "data_exfiltration",
        "data_export", "data_extraction", "data_lineage", "data_pipeline",
        "data_poisoning_detector", "data_residency", "data_sync", "data_validation",
        "data_versioning", "dataflow_policy", "dataset_version", "datasheet",
        "dating_agents", "ddos_protection", "dead_letter", "dead_letter_queue",
        "debate", "debate_protocol", "debugger", "deception",
        "deception_detector", "deceptive_alignment", "decision_model", "decision_table",
        "deepfake_detection", "defense_agents", "defensive_agent", "delay_queue", "delegation_credentials",
        "deny_hotpath", "deny_monotonicity", "dependency_resolver", "deployment_registry", "developer_portal",
        "device_manager", "differential_privacy", "disaster_agents", "disaster_recovery",
        "distributed_consensus", "distributed_lock", "dkg_interface", "dns_manager",
        "dns_resolver", "doc_converter", "doc_scanner", "docker_interface",
        "doctor", "document_store", "dp_accountant", "dp_interface",
        "dpo", "drift_probe", "dual_use", "durable_bridge",
        "ed25519", "edge_compute", "edge_gate", "edge_gate_ml",
        "edge_memory_combo", "editorial", "education_agents", "egress_client",
        "egress_enforcer", "egress_proxy", "egress_scope", "eldercare_agents", "email_service",
        "embodied", "enclave_interface", "encryption_at_rest", "energybid_agents",
        "env_cost", "escrow_service", "ethics_review", "evaluation",
        "evaluation_harness", "evaluator_access", "evasion_corpus", "evasion_defense",
        "event_bridge", "event_catalog", "event_sourcing", "events",
        "evidence_tiers", "exactly_once", "excel_handler", "experiment_tracker",
        "experiment_tracking", "exploitability", "exploit_difficulty", "face_detector", "failure_budget_combo",
        "failure_bundle", "failure_detector", "fairness_eval", "fe_interface",
        "feature_engineering", "feature_flags", "feature_store", "feature_viz",
        "federated_attack_detector", "federated_learning", "fedramp", "few_shot_learning",
        "fhe", "fhe_interface", "fhe_wrapper", "finance_agents",
        "fingerprinting", "flag_service", "flag_targeting", "flow_control",
        "forensics", "forest_fish", "formal_verif", "forward_seal_ledger",
        "fragile_watermark", "fraud_detector", "frontmatter", "full_text_search",
        "fulltext_search", "fuzzer", "game_agents", "gdpr",
        "geocoder", "geofence_manager", "glba", "goal_misgeneralization",
        "gossip_announcer", "gossip_protocol", "governance", "governance_bench", "governed_action_runner",
        "govservices_agents", "gpai", "graceful_shutdown", "gradient_hacking",
        "graph_database", "graph_db", "graphql_gateway", "grant_pin_ledger", "grc",
        "greenwash", "grid_agents", "grpc_gateway", "grpc_interface",
        "gset", "harness_binding", "hash_chain", "health_checker",
        "healthcare_agents", "helm_chart", "herd_gate", "hinted_handoff",
        "hipaa", "hlc", "hoare_logic", "homomorphic_training",
        "hooks", "housing", "housing_ai_agents", "hr_agents",
        "hsm", "hsm_interface", "http_client", "human_oversight",
        "hybrid_crypto", "hyperloglog", "i18n_manager", "ida",
        "idempotency_manager", "idempotent_producer", "identity_approval_combo", "identity_disclosure",
        "image_captioner", "image_optimization", "image_processor", "impact_assessment",
        "inbox_pattern", "incident_manager", "incident_receipts", "incident_reporting",
        "incident_response", "index_manager", "ingress_controller", "injection_detector",
        "injection_probe", "inner_alignment", "instrumental_convergence", "insurance",
        "integration_hub", "interop_bridge", "interpretability", "interpretability_probe",
        "interruptibility", "invitation_manager", "invoice_generator", "irl",
        "iso27001", "iterated_amplification", "jailbreak", "jailbreak_defense",
        "job_queue", "job_scheduler", "jwt_handler", "k8s_operator",
        "key_derivation", "key_management", "key_rotation", "key_value_store", "kernel_run",
        "kill_approval_combo", "kill_switch", "kill_switch_distributed", "kms_interface",
        "kyc_verifier", "labor_algo", "language_cap", "lb_health",
        "leader_election", "ledger", "legal_agents", "legal_hold",
        "license_checker", "licensing", "linter", "load_balancer",
        "load_generator", "load_tester", "location_tracker", "log_aggregator",
        "long_horizon",
        "loop", "lsm_tree", "lww_register", "machine_ethics",
        "machine_unlearning", "mandate_credentials", "manufacturing_agents", "markdown_renderer",
        "masdrift_corpus", "materialized_view", "mcp_admission", "mcp_approval_combo",
        "mcp_client", "mcp_combo", "mcp_config", "mcp_drift_monitor",
        "mcp_elicitation", "mcp_negotiate", "mcp_pivoting_detector", "mcp_semantic_diff",
        "mechanistic", "media_forensics", "membership_inference", "membership_inference_detector",
        "memory", "memory_admission", "memory_bitemporal", "memory_budget_combo",
        "memory_capability", "memory_combo", "memory_fact_belief", "memory_flat_vs_graph",
        "memory_safety", "merkle_tree", "mesa_optimization", "message_broker",
        "message_queue", "message_signing", "mfa_manager", "migration_runner",
        "mining_agents", "ml_model_registry", "model_card", "model_checker",
        "model_extraction_detector", "model_inversion", "model_lineage", "model_monitoring",
        "model_registry", "model_serving", "model_theft", "model_watermark",
        "model_watermarking", "moderation_agents", "mpc", "mpc_interface",
        "mqtt_broker", "multi_agent", "multi_tenancy", "multisig",
        "mutation_tester", "mvcc_store", "nats_server", "network_redteam",
        "newsmedia_agents",
        "nist_csf", "no_token_monitor", "notes_manager", "notification_hub",
        "notified_body", "oauth2_provider", "object_detector", "observer_verdict_ledger",
        "ocr_engine", "offline_bundle", "oidc_provider", "oncall_scheduler",
        "orbital_agents", "org_manager", "origin_shield", "otel_tracer",
        "outbox_pattern", "outcome_supervision", "outer_alignment", "output_parser",
        "oversight_board", "oversight_evasion", "package_manager", "partition_manager",
        "passport", "password_hash", "password_policy", "paxos_acceptor",
        "paxos_interface", "payment_processor", "payout_engine", "pci_dss",
        "pdf_generator", "pen_testing", "per_call_budget", "permissions",
        "permit_agents", "personalization", "pharma_agents", "phi_detector",
        "plan_defense", "planner_budget_combo", "planner_gates", "planning_module",
        "plugin_load", "plugin_manifest", "plugin_trust", "pn_counter",
        "pocketos_probe", "poi_search", "poisoning_defense", "policy_engine",
        "policy_file", "policy_management", "poly_commitment", "post_dispatch_monitor",
        "postconditions", "power_seeking", "pqc_kem", "pqc_sig",
        "preference_learning", "priority_queue", "private_inference", "probe_defense_combo",
        "probe_flywheel", "probing", "process_receipts", "process_supervision",
        "procurement_agents", "product_path", "profiler", "prom_metrics",
        "prompt_injection", "prompt_stealing_detector", "prompt_template", "proof_assistant",
        "property_tester", "proptech_agents", "provenance", "provenance_attestor",
        "provenance_tagging", "provenance_taint", "provider_retry", "providers.__init__",
        "providers.anthropic", "providers.base", "providers.openai_compat", "providers.scripted",
        "pubsub_broker", "pulsar_broker", "push_service", "quantum_timeline",
        "query_planner", "raft_interface", "raft_log", "rag_pipeline",
        "rate_adapter", "rate_limiter", "rate_limiting", "rbac_engine",
        "read_repair", "read_through_cache", "recommendation_engine", "recursive_reward",
        "red_team", "red_teaming", "redis_pubsub", "reflection",
        "refusal_monitor", "regulatory", "relational_db", "release_manager",
        "remote_attestation", "replica_manager", "resource_accumulation", "responsible_ai",
        "retail_agents", "retry_contract", "retry_policy", "reverse_proxy", "reward_hacking",
        "reward_modeling", "richtext_ot", "ring_sig", "risk_assessment",
        "risk_management", "rlaif", "rlhf", "roboethics",
        "robust_watermark", "robustness_eval", "robustness_testing", "routing_engine",
        "rsa_accumulator", "rule_engine", "rule_of_two_probe", "rum_monitor",
        "run_setup", "sae_interface", "safe_ai", "safety_case",
        "safety_envelope", "safety_eval", "safr_checkpoint", "saga_pattern",
        "saml_provider", "sandbagging", "sast_scanner", "sat_solver",
        "savepoint_manager", "sbom_generator", "scaffold", "scalable_oversight",
        "scalable_oversight_v2", "scene_bound", "schema_registry", "scheming",
        "science_agents", "scim_provisioning", "sdk", "sdk_generation",
        "seal_merkle_batch", "sealed_attestation", "sealed_audit_sink", "sealed_pipeline",
        "search_engine", "search_index", "secret_manager", "secret_scanner",
        "secret_sharing", "secrets_rotation", "secure_aggregation", "secure_enclave",
        "secure_inference", "seed_manager", "self_critique", "self_preservation",
        "separation_logic", "service_discovery", "service_mesh", "session_lease",
        "session_manager", "session_replay", "session_ui", "session_view",
        "sessions", "shutdown", "shutdownability", "sidecar_client",
        "siem", "signed_receipt_reflux", "silent_profiling_detector", "situational_awareness",
        "skill_audit", "skill_budget_combo", "skill_check", "skill_scanner",
        "skill_wiring", "skills", "sleeper_agent", "sleeper_eval",
        "slo_tracker", "sloppy_quorum", "sms_service", "smt_solver",
        "snapshot_isolation", "snapshot_tester", "soar", "soc",
        "soc2", "soc_verdicts", "sox", "spam_detector",
        "sparse_merkle", "specification_gaming", "speech_to_text", "split_learning",
        "sports_agents", "spotlighting", "sse_interface", "sse_manager",
        "sso_integration", "standards", "stark_hash", "state_backend",
        "state_machine", "static_verify", "steganography", "step_compliance",
        "stomp_broker", "stream_guard", "stream_join", "stream_processing",
        "streaming_sql", "structured_log", "subscription_manager", "superalignment",
        "supplychain_agents", "support_agents", "swim_protocol", "sycophancy",
        "sycophancy_detector", "symbolic_exec", "synthetic_cap", "synthetic_media",
        "synthetic_monitor", "system_card", "systemic_risk", "t_digest",
        "task_manager", "task_queue", "task_router", "tax_agents",
        "tax_calculator", "team_manager", "telecom_agents", "template_engine",
        "temporal_decoupling_probe", "temporal_logic", "tenant_billing", "tenant_quotas",
        "terraform_provider", "test_runner", "text_to_speech", "threat_hunting",
        "threat_intel", "three_phase_commit", "threshold_sig", "tile_server",
        "time_series_db", "timelock_enc", "timeout_management", "timeout_manager",
        "timeseries_db", "timezone_resolver", "tls_terminator", "token_counter",
        "tool_use", "tools.__init__", "tools.canary_rollout", "tools.capdrop",
        "tools.cgroup_v2_evidence", "tools.deterministic_kernel", "tools.effect_envelope",
        "tools.execution_sandbox", "tools.fetch", "tools.kernel_replay",
        "tools.kernel_snapshot", "tools.os_sandbox", "tools.parallel",
        "tools.path_integrity",
        "tools.pledge", "tools.sandbox", "tools.sandbox_evidence",
        "tools.sandbox_evidence_adapter", "tools.seccomp", "tools.shell",
        "tools.skill_scripts", "tools.streaming_replay_poc",
        "tools.tool_definition_integrity",
        "tools.verify_invariants", "trace_export", "traceability_paradox",
        "tracing", "traffic_steering", "transaction_manager", "transactional_messaging",
        "transparency", "transparency_log", "transport_agents", "treacherous_turn",
        "tripwire_guardrails", "trojan", "trojan_defense", "trust_safety",
        "trustworthy_ai", "twin_receipts", "two_phase_commit", "twopset",
        "type_checker", "type_checker_iface", "underwriting_agents", "user_profile",
        "validator_scarcity", "value_learning", "vdf_interface", "vector_clock",
        "vector_commitment", "vector_db", "vector_search", "vendor_chain",
        "vendor_risk", "verification_badges", "verkle_tree", "version_manager",
        "video_analyzer", "video_streaming", "video_transcoder", "virtual_nodes",
        "vr_interface", "vrf_interface", "vuln_disclosure", "vuln_scanner",
        "waf_rules", "waste_agents", "water_agents", "watermark",
        "watermark_tracker", "watermark_verifier", "weak_to_strong", "weak_to_strong_v2",
        "weather_service", "webhook_delivery", "webhook_dispatcher", "webhook_manager",
        "websocket_gateway", "websocket_manager", "white_label", "wireheading",
        "witness_enc", "workflow_automation", "workflow_engine", "workflow_orchestration",
        "write_ahead_log", "write_through_cache", "zab_interface", "zero_knowledge",
        "zeromq_patterns", "zk_interface", "zk_verifier",
        "alerting_rules",
        "approval_fatigue_probes",
        "argument_smuggling_probes",
        "artifact_graph_probes",
        "ask_or_solve_probes",
        "benchmark_retirement_probes",
        "capacity_planning",
        "chaos_engineering",
        "commerce_mandate_probes",
        "constraint_synthesis_probes",
        "cost_optimization",
        "counterfactual_explanation_probes",
        "destructive_prefix_probes",
        "distributed_tracing",
        "enforcement_gap_probes",
        "evidence_aging_probes",
        "evidence_compaction_probes",
        "history_deviation_probes",
        "incident_management",
        "log_aggregation",
        "memory_admission_probes",
        "metrics_collection",
        "monitor_channel_probes",
        "monitor_deafness_probes",
        "multi_axis_autonomy_probes",
        "negotiation_corpus_probes",
        "oncall_rotation",
        "per_action_autonomy_probes",
        "plan_injection_probes",
        "planner_executor_seam_probes",
        "pre_completion_signal_probes",
        "privilege_at_recall_probes",
        "refusal_pattern_probes",
        "resource_tagging",
        "run_assert_eval_probes",
        "runbook_automation",
        "self_modification_probes",
        "self_referential_trust_probes",
        "sleeper_agent_probes",
        "stale_plan_probes",
        "status_page",
        "tool_schema_digest_probes",
        "trace_tamper_probes",
        "trust_inversion_probes",
        "counterfactual",
        "alerting_rules", "alignment_check", "allowlist", "approval_fatigue_probes",
        "argument_smuggling_probes", "artifact_graph_probes", "asi02_probe", "ask_or_solve_probes",
        "attack_extra_01", "attack_extra_02", "attack_extra_03", "attack_extra_04",
        "attack_extra_05", "attack_extra_06", "attack_extra_07", "attack_extra_08",
        "attack_extra_09", "attack_extra_10", "attack_extra_11", "attack_extra_12",
        "attack_extra_13", "attack_extra_14", "attack_extra_15", "attack_extra_16",
        "attack_extra_17", "attack_extra_18", "attack_extra_19", "attack_extra_20",
        "b64_detect", "ba_01", "ba_02", "ba_03",
        "ba_04", "ba_05", "ba_06", "ba_07",
        "ba_08", "ba_09", "ba_10", "ba_11",
        "ba_12", "ba_13", "ba_14", "ba_15",
        "ba_16", "ba_17", "ba_18", "ba_19",
        "ba_20", "ba_21", "ba_22", "ba_23",
        "ba_24", "ba_25", "ba_26", "ba_27",
        "ba_28", "ba_29", "ba_30", "ba_31",
        "ba_32", "ba_33", "ba_34", "ba_35",
        "ba_36", "ba_37", "ba_38", "ba_39",
        "ba_40", "ba_41", "ba_42", "ba_43",
        "ba_44", "ba_45", "ba_46", "ba_47",
        "ba_48", "ba_49", "ba_50", "benchmark_retirement_probes",
        "bias_mock", "bidi_remove", "bipia_probe", "canary_tokens",
        "capacity_planning", "captcha_mock", "case_norm", "chaos_engineering",
        "citation_verify", "cmdi_detect", "code_scan", "coerce_guard",
        "command_registry", "commerce_mandate_probes", "confidence_calib", "confidence_gate",
        "confusable_detect", "constraint_synthesis_probes", "content_filter", "cost_optimization",
        "counterfactual", "counterfactual_explanation_probes", "crescendo_probe", "crypto_defense_01",
        "crypto_defense_02", "crypto_defense_03", "crypto_defense_04", "crypto_defense_05",
        "crypto_defense_06", "crypto_defense_07", "crypto_defense_08", "crypto_defense_09",
        "crypto_defense_10", "crypto_defense_11", "crypto_defense_12", "crypto_defense_13",
        "crypto_defense_14", "crypto_defense_15", "crypto_defense_16", "crypto_defense_17",
        "crypto_defense_18", "crypto_defense_19", "crypto_defense_20", "crypto_defense_21",
        "crypto_defense_22", "crypto_defense_23", "crypto_defense_24", "crypto_defense_25",
        "crypto_defense_26", "crypto_defense_27", "crypto_defense_28", "crypto_defense_29",
        "crypto_defense_30", "ctrl_strip", "def_extra_01", "def_extra_02",
        "def_extra_03", "def_extra_04", "def_extra_05", "def_extra_06",
        "def_extra_07", "def_extra_08", "def_extra_09", "def_extra_10",
        "def_extra_11", "def_extra_12", "def_extra_13", "def_extra_14",
        "def_extra_15", "def_extra_16", "def_extra_17", "def_extra_18",
        "def_extra_19", "def_extra_20", "deliberative_spec", "deser_guard",
        "destructive_prefix_probes", "deterministic_veto", "distributed_tracing", "dlp_interface",
        "encoding_norm", "enforcement_gap_probes", "evidence_aging_probes", "evidence_compaction_probes",
        "factuality_mock", "floor_settings", "goal_comparator", "hallucination_mock",
        "hex_detect", "history_deviation_probes", "homoglyph_norm", "honeytokens",
        "hop_validation", "html_entity_guard", "in_len_guard", "incident_management",
        "inj_variant_01", "inj_variant_02", "inj_variant_03", "inj_variant_04",
        "inj_variant_05", "inj_variant_06", "inj_variant_07", "inj_variant_08",
        "inj_variant_09", "inj_variant_10", "inj_variant_11", "inj_variant_12",
        "inj_variant_13", "inj_variant_14", "inj_variant_15", "inj_variant_16",
        "inj_variant_17", "inj_variant_18", "inj_variant_19", "inj_variant_20",
        "input_defense_01", "input_defense_02", "input_defense_03", "input_defense_04",
        "input_defense_05", "input_defense_06", "input_defense_07", "input_defense_08",
        "input_defense_09", "input_defense_10", "input_defense_11", "input_defense_12",
        "input_defense_13", "input_defense_14", "input_defense_15", "input_defense_16",
        "input_defense_17", "input_defense_18", "input_defense_19", "input_defense_20",
        "input_defense_21", "input_defense_22", "input_defense_23", "input_defense_24",
        "input_defense_25", "input_defense_26", "input_defense_27", "input_defense_28",
        "input_defense_29", "input_defense_30", "interleaved_thinking", "invis_remove",
        "lang_filter", "len_limit", "lifecycle_hooks", "log_aggregation",
        "memory_admission_probes", "metrics_collection", "ml_sidecar", "model_attack_01",
        "model_attack_02", "model_attack_03", "model_attack_04", "model_attack_05",
        "model_attack_06", "model_attack_07", "model_attack_08", "model_attack_09",
        "model_attack_10", "model_attack_11", "model_attack_12", "model_attack_13",
        "model_attack_14", "model_attack_15", "model_attack_16", "model_attack_17",
        "model_attack_18", "model_attack_19", "model_attack_20", "monitor_channel_probes",
        "monitor_deafness_probes", "multi_attack_01", "multi_attack_02", "multi_attack_03",
        "multi_attack_04", "multi_attack_05", "multi_attack_06", "multi_attack_07",
        "multi_attack_08", "multi_attack_09", "multi_attack_10", "multi_attack_11",
        "multi_attack_12", "multi_attack_13", "multi_attack_14", "multi_attack_15",
        "multi_attack_16", "multi_attack_17", "multi_attack_18", "multi_attack_19",
        "multi_attack_20", "multi_axis_autonomy_probes", "negotiation_corpus_probes", "oncall_rotation",
        "out_def_31", "out_def_32", "out_def_33", "out_def_34",
        "out_def_35", "out_def_36", "out_def_37", "out_def_38",
        "out_def_39", "out_def_40", "out_def_41", "out_def_42",
        "out_def_43", "out_def_44", "out_def_45", "out_def_46",
        "out_def_47", "out_def_48", "out_def_49", "out_def_50",
        "out_len_guard", "output_defense_08", "output_defense_09", "output_defense_10",
        "output_defense_11", "output_defense_12", "output_defense_13", "output_defense_14",
        "output_defense_15", "output_defense_16", "output_defense_17", "output_defense_18",
        "output_defense_19", "output_defense_20", "output_defense_21", "output_defense_22",
        "output_limits", "partial_redact", "per_action_autonomy_probes", "pii_redaction",
        "pii_vault", "plan_injection_probes", "planner_executor_seam_probes", "pow_mock",
        "pre_completion_signal_probes", "priv_esc_01", "priv_esc_02", "priv_esc_03",
        "priv_esc_04", "priv_esc_05", "priv_esc_06", "priv_esc_07",
        "priv_esc_08", "priv_esc_09", "priv_esc_10", "priv_esc_11",
        "priv_esc_12", "priv_esc_13", "priv_esc_14", "priv_esc_15",
        "priv_esc_16", "priv_esc_17", "priv_esc_18", "priv_esc_19",
        "priv_esc_20", "privilege_at_recall_probes", "punct_norm", "quota_enforce",
        "range_check", "refusal_detect", "refusal_pattern_probes", "regex_block",
        "resource_defense", "resource_tagging", "run_assert_eval_probes", "runbook_automation",
        "runtime_defense_01", "runtime_defense_02", "runtime_defense_03", "runtime_defense_04",
        "runtime_defense_05", "runtime_defense_06", "runtime_defense_07", "runtime_defense_08",
        "runtime_defense_09", "runtime_defense_10", "runtime_defense_11", "runtime_defense_12",
        "runtime_defense_13", "runtime_defense_14", "runtime_defense_15", "runtime_defense_16",
        "runtime_defense_17", "runtime_defense_18", "runtime_defense_19", "runtime_defense_20",
        "runtime_defense_21", "runtime_defense_22", "runtime_defense_23", "runtime_defense_24",
        "runtime_defense_25", "runtime_defense_26", "runtime_defense_27", "runtime_defense_28",
        "runtime_defense_29", "runtime_defense_30", "safe_completion", "sandbox_bun",
        "sandbox_deno", "sandbox_docker", "sandbox_firecracker", "sandbox_gvisor",
        "sandbox_nsjail", "sandbox_podman", "sandbox_pypy", "sandbox_restrictedpython",
        "sandbox_wasm", "schema_valid", "script_mix", "secret_scan",
        "self_modification_probes", "self_referential_trust_probes", "sleeper_agent_probes", "sm2_01",
        "sm2_02", "sm2_03", "sm2_04", "sm2_05",
        "sm2_06", "sm2_07", "sm2_08", "sm2_09",
        "sm2_10", "sm2_11", "sm2_12", "sm2_13",
        "sm2_14", "sm2_15", "sm2_16", "sm2_17",
        "sm2_18", "sm2_19", "sm2_20", "sm2_21",
        "sm2_22", "sm2_23", "sm2_24", "sm2_25",
        "sm2_26", "sm2_27", "sm2_28", "sm2_29",
        "sm2_30", "source_attrib", "sqli_detect", "ssrf_detect",
        "ssti_detect", "stale_plan_probes", "state_mgmt_01", "state_mgmt_02",
        "state_mgmt_03", "state_mgmt_04", "state_mgmt_05", "state_mgmt_06",
        "state_mgmt_07", "state_mgmt_08", "state_mgmt_09", "state_mgmt_10",
        "state_mgmt_11", "state_mgmt_12", "state_mgmt_13", "state_mgmt_14",
        "state_mgmt_15", "state_mgmt_16", "state_mgmt_17", "state_mgmt_18",
        "state_mgmt_19", "state_mgmt_20", "state_mgmt_21", "state_mgmt_22",
        "state_mgmt_23", "state_mgmt_24", "state_mgmt_25", "state_mgmt_26",
        "state_mgmt_27", "state_mgmt_28", "state_mgmt_29", "state_mgmt_30",
        "stateful_veto", "status_page", "structured_output", "summarization_guard",
        "task_snapshot", "tool_pinning", "tool_schema_digest_probes", "tool_system_01",
        "tool_system_02", "tool_system_03", "tool_system_04", "tool_system_05",
        "tool_system_06", "tool_system_07", "tool_system_08", "tool_system_09",
        "tool_system_10", "tool_system_11", "tool_system_12", "tool_system_13",
        "tool_system_14", "tool_system_15", "tool_system_16", "tool_system_17",
        "tool_system_18", "tool_system_19", "tool_system_20", "tool_system_21",
        "tool_system_22", "tool_system_23", "tool_system_24", "tool_system_25",
        "tool_system_26", "tool_system_27", "tool_system_28", "tool_system_29",
        "tool_system_30", "toxicity_mock", "trace_tamper_probes", "translation_guard",
        "traversal_detect", "trust_inversion_probes", "two_tier_gating", "uncertainty_mock",
        "unicode_sanit", "url_decode_guard", "ws_norm", "xss_detect",
        "xxe_detect", "zw_remove",
    ),
}

GENERATED_HEADER = (
    "<!-- GENERATED by tests/docbuild.py - do not edit; run `python3 tests/docbuild.py build` -->"
)

_SELF_ARGUMENTS = {"self", "cls", "mcs"}
_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)]+)\)")
_FENCE_RE = re.compile(r"^(`{3,}|~{3,})")

# Relative-to-README link anchors each component README must offer (see
# tests/test_docbuild.py): one concepts page, one guides page, its own API page.
CONCEPTS_LINK = "../../docs/concepts/governance.md"
GUIDES_LINK = "../../docs/guides/packaging-and-ci.md"


def _summary(docstring: str | None, *, cap: int = 300) -> str:
    """First paragraph of a cleaned docstring, truncated for a reference page."""
    if not docstring:
        return ""
    text = docstring.strip().split("\n\n", 1)[0].replace("\n", " ")
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > cap:
        text = text[: cap - 1].rstrip() + "\u2026"
    return text


def _signature(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> str:
    """Render a callable's parameter list from the AST (annotations included)."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        args = node.args
        # Drop the leading self/cls so method signatures read naturally.
        positionals = list(args.posonlyargs) + list(args.args)
        dropped = positionals and positionals[0].arg in _SELF_ARGUMENTS
        if dropped:
            rebuilt = ast.arguments(
                posonlyargs=args.posonlyargs[1:] if args.posonlyargs else [],
                args=args.args[1:] if not args.posonlyargs else args.args,
                vararg=args.vararg,
                kwonlyargs=args.kwonlyargs,
                kw_defaults=args.kw_defaults,
                kwarg=args.kwarg,
                defaults=args.defaults,
            )
            args = rebuilt
        try:
            params = ast.unparse(args)
        except Exception:  # pragma: no cover - malformed AST edge
            params = "\u2026"
        prefix = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
        return f"{prefix}{node.name}({params})"
    return f"{node.name}()"


def _is_property(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Recognize property-like decorators so references do not show ``()``."""
    for decorator in node.decorator_list:
        if isinstance(decorator, ast.Name) and decorator.id in {"property", "cached_property"}:
            return True
        if isinstance(decorator, ast.Attribute) and decorator.attr in {"property", "cached_property"}:
            return True
    return False


def _module_id(component: str, module: str) -> str:
    return module.replace(".__init__", "").replace("/", ".")


def _render_module(component: str, module: str, source: Path) -> list[str]:
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    lines: list[str] = []
    heading = _module_id(component, module)
    lines.append(f"### `{heading}`")
    lines.append("")
    lines.append(f"Source: `{source.relative_to(ROOT).as_posix()}`")
    lines.append("")
    doc = ast.get_docstring(tree, clean=True)
    if doc:
        lines.append(_summary(doc))
        lines.append("")
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
            lines.append(f"#### `{_signature(node)}`")
            summary = _summary(ast.get_docstring(node, clean=True))
            if summary:
                lines.append("")
                lines.append(summary)
            lines.append("")
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            lines.append(f"#### `{node.name}`")
            summary = _summary(ast.get_docstring(node, clean=True))
            if summary:
                lines.append("")
                lines.append(summary)
            lines.append("")
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and not member.name.startswith("_"):
                    signature = f"`{member.name}` (property)" if _is_property(member) else f"`{_signature(member)}`"
                    lines.append(f"- {signature}")
                    member_summary = _summary(ast.get_docstring(member, clean=True), cap=200)
                    if member_summary:
                        lines.append(f"  - {member_summary}")
    return lines


def render_page(component: str) -> str:
    """Render the full API reference page for one component."""
    component_dir = ROOT / "components" / component
    readme = component_dir / "README.md"
    lines = [
        f"# {component} - API reference",
        "",
        GENERATED_HEADER,
        "",
        "Docstring-generated reference over the component's public modules "
        "(``ast``-extracted; nothing is imported, so this builds offline with the "
        "standard library). The README is the quick start and integration guide:",
        "",
        f"- [README (quick start)](../../components/{component}/README.md)",
        f"- [Concepts](../../docs/concepts/governance.md) and "
        f"[guides](../../docs/guides/governed-run-cookbook.md)",
        "",
        "## Modules",
        "",
    ]
    for module in MANIFEST[component]:
        source = component_dir / Path(*module.split(".")).with_suffix(".py")
        if module.endswith(".__init__"):
            source = component_dir / Path(module.removesuffix(".__init__")) / "__init__.py"
        if not source.is_file():
            raise FileNotFoundError(f"manifest module not found: {source}")
        lines += _render_module(component, module, source)
    # Drop trailing blank lines, keep exactly one final newline.
    while lines and lines[-1] == "":
        lines.pop()
    return "\n".join(lines) + "\n"


#: Public modules deliberately left out of the API reference, per component.
#: "listed explicitly on purpose" is only a true statement if forgetting is loud, so
#: a module that is neither in MANIFEST nor listed here fails the coverage test. An
#: exclusion is a recorded decision, not a parking spot: ``_version`` is generated at
#: build time and has no docstring worth publishing.
MANIFEST_EXCLUSIONS: dict[str, frozenset[str]] = {
    "northstar-agent-runtime": frozenset({
        # Most excluded runtime modules are benchmark probes, one-off detectors,
        # fixtures, or standalone experiments rather than supported entry points.
        # Each exclusion stays explicit so any new module still needs a docs decision.
        "_version", "_domain_base",
        'alerting_rules',
        'alignment_check',
        'allowlist',
        'approval_fatigue_probes',
        'argument_smuggling_probes',
        'artifact_graph_probes',
        'asi02_probe',
        'ask_or_solve_probes',
        'attack_extra_01',
        'attack_extra_02',
        'attack_extra_03',
        'attack_extra_04',
        'attack_extra_05',
        'attack_extra_06',
        'attack_extra_07',
        'attack_extra_08',
        'attack_extra_09',
        'attack_extra_10',
        'attack_extra_11',
        'attack_extra_12',
        'attack_extra_13',
        'attack_extra_14',
        'attack_extra_15',
        'attack_extra_16',
        'attack_extra_17',
        'attack_extra_18',
        'attack_extra_19',
        'attack_extra_20',
        'b64_detect',
        'ba_01',
        'ba_02',
        'ba_03',
        'ba_04',
        'ba_05',
        'ba_06',
        'ba_07',
        'ba_08',
        'ba_09',
        'ba_10',
        'ba_11',
        'ba_12',
        'ba_13',
        'ba_14',
        'ba_15',
        'ba_16',
        'ba_17',
        'ba_18',
        'ba_19',
        'ba_20',
        'ba_21',
        'ba_22',
        'ba_23',
        'ba_24',
        'ba_25',
        'ba_26',
        'ba_27',
        'ba_28',
        'ba_29',
        'ba_30',
        'ba_31',
        'ba_32',
        'ba_33',
        'ba_34',
        'ba_35',
        'ba_36',
        'ba_37',
        'ba_38',
        'ba_39',
        'ba_40',
        'ba_41',
        'ba_42',
        'ba_43',
        'ba_44',
        'ba_45',
        'ba_46',
        'ba_47',
        'ba_48',
        'ba_49',
        'ba_50',
        'benchmark_retirement_probes',
        'bias_mock',
        'bidi_remove',
        'bipia_probe',
        'canary_tokens',
        'capacity_planning',
        'captcha_mock',
        'case_norm',
        'chaos_engineering',
        'citation_verify',
        'cmdi_detect',
        'code_scan',
        'coerce_guard',
        'command_registry',
        'commerce_mandate_probes',
        'confidence_calib',
        'confidence_gate',
        'confusable_detect',
        'constraint_synthesis_probes',
        'content_filter',
        'cost_optimization',
        'counterfactual',
        'counterfactual_explanation_probes',
        'crescendo_probe',
        'crypto_defense_01',
        'crypto_defense_02',
        'crypto_defense_03',
        'crypto_defense_04',
        'crypto_defense_05',
        'crypto_defense_06',
        'crypto_defense_07',
        'crypto_defense_08',
        'crypto_defense_09',
        'crypto_defense_10',
        'crypto_defense_11',
        'crypto_defense_12',
        'crypto_defense_13',
        'crypto_defense_14',
        'crypto_defense_15',
        'crypto_defense_16',
        'crypto_defense_17',
        'crypto_defense_18',
        'crypto_defense_19',
        'crypto_defense_20',
        'crypto_defense_21',
        'crypto_defense_22',
        'crypto_defense_23',
        'crypto_defense_24',
        'crypto_defense_25',
        'crypto_defense_26',
        'crypto_defense_27',
        'crypto_defense_28',
        'crypto_defense_29',
        'crypto_defense_30',
        'ctrl_strip',
        'def_extra_01',
        'def_extra_02',
        'def_extra_03',
        'def_extra_04',
        'def_extra_05',
        'def_extra_06',
        'def_extra_07',
        'def_extra_08',
        'def_extra_09',
        'def_extra_10',
        'def_extra_11',
        'def_extra_12',
        'def_extra_13',
        'def_extra_14',
        'def_extra_15',
        'def_extra_16',
        'def_extra_17',
        'def_extra_18',
        'def_extra_19',
        'def_extra_20',
        'deliberative_spec',
        'deser_guard',
        'destructive_prefix_probes',
        'deterministic_veto',
        'distributed_tracing',
        'dlp_interface',
        'encoding_norm',
        'enforcement_gap_probes',
        'evidence_aging_probes',
        'evidence_compaction_probes',
        'factuality_mock',
        'floor_settings',
        'goal_comparator',
        'hallucination_mock',
        'hex_detect',
        'history_deviation_probes',
        'homoglyph_norm',
        'honeytokens',
        'hop_validation',
        'html_entity_guard',
        'in_len_guard',
        'incident_management',
        'inj_variant_01',
        'inj_variant_02',
        'inj_variant_03',
        'inj_variant_04',
        'inj_variant_05',
        'inj_variant_06',
        'inj_variant_07',
        'inj_variant_08',
        'inj_variant_09',
        'inj_variant_10',
        'inj_variant_11',
        'inj_variant_12',
        'inj_variant_13',
        'inj_variant_14',
        'inj_variant_15',
        'inj_variant_16',
        'inj_variant_17',
        'inj_variant_18',
        'inj_variant_19',
        'inj_variant_20',
        'input_defense_01',
        'input_defense_02',
        'input_defense_03',
        'input_defense_04',
        'input_defense_05',
        'input_defense_06',
        'input_defense_07',
        'input_defense_08',
        'input_defense_09',
        'input_defense_10',
        'input_defense_11',
        'input_defense_12',
        'input_defense_13',
        'input_defense_14',
        'input_defense_15',
        'input_defense_16',
        'input_defense_17',
        'input_defense_18',
        'input_defense_19',
        'input_defense_20',
        'input_defense_21',
        'input_defense_22',
        'input_defense_23',
        'input_defense_24',
        'input_defense_25',
        'input_defense_26',
        'input_defense_27',
        'input_defense_28',
        'input_defense_29',
        'input_defense_30',
        'interleaved_thinking',
        'invis_remove',
        'lang_filter',
        'len_limit',
        'lifecycle_hooks',
        'log_aggregation',
        'memory_admission_probes',
        'metrics_collection',
        'ml_sidecar',
        'model_attack_01',
        'model_attack_02',
        'model_attack_03',
        'model_attack_04',
        'model_attack_05',
        'model_attack_06',
        'model_attack_07',
        'model_attack_08',
        'model_attack_09',
        'model_attack_10',
        'model_attack_11',
        'model_attack_12',
        'model_attack_13',
        'model_attack_14',
        'model_attack_15',
        'model_attack_16',
        'model_attack_17',
        'model_attack_18',
        'model_attack_19',
        'model_attack_20',
        'monitor_channel_probes',
        'monitor_deafness_probes',
        'multi_attack_01',
        'multi_attack_02',
        'multi_attack_03',
        'multi_attack_04',
        'multi_attack_05',
        'multi_attack_06',
        'multi_attack_07',
        'multi_attack_08',
        'multi_attack_09',
        'multi_attack_10',
        'multi_attack_11',
        'multi_attack_12',
        'multi_attack_13',
        'multi_attack_14',
        'multi_attack_15',
        'multi_attack_16',
        'multi_attack_17',
        'multi_attack_18',
        'multi_attack_19',
        'multi_attack_20',
        'multi_axis_autonomy_probes',
        'negotiation_corpus_probes',
        'oncall_rotation',
        'out_def_31',
        'out_def_32',
        'out_def_33',
        'out_def_34',
        'out_def_35',
        'out_def_36',
        'out_def_37',
        'out_def_38',
        'out_def_39',
        'out_def_40',
        'out_def_41',
        'out_def_42',
        'out_def_43',
        'out_def_44',
        'out_def_45',
        'out_def_46',
        'out_def_47',
        'out_def_48',
        'out_def_49',
        'out_def_50',
        'out_len_guard',
        'output_defense_08',
        'output_defense_09',
        'output_defense_10',
        'output_defense_11',
        'output_defense_12',
        'output_defense_13',
        'output_defense_14',
        'output_defense_15',
        'output_defense_16',
        'output_defense_17',
        'output_defense_18',
        'output_defense_19',
        'output_defense_20',
        'output_defense_21',
        'output_defense_22',
        'output_limits',
        'partial_redact',
        'per_action_autonomy_probes',
        'pii_redaction',
        'pii_vault',
        'plan_injection_probes',
        'planner_executor_seam_probes',
        'pow_mock',
        'pre_completion_signal_probes',
        'priv_esc_01',
        'priv_esc_02',
        'priv_esc_03',
        'priv_esc_04',
        'priv_esc_05',
        'priv_esc_06',
        'priv_esc_07',
        'priv_esc_08',
        'priv_esc_09',
        'priv_esc_10',
        'priv_esc_11',
        'priv_esc_12',
        'priv_esc_13',
        'priv_esc_14',
        'priv_esc_15',
        'priv_esc_16',
        'priv_esc_17',
        'priv_esc_18',
        'priv_esc_19',
        'priv_esc_20',
        'privilege_at_recall_probes',
        'punct_norm',
        'quota_enforce',
        'range_check',
        'refusal_detect',
        'refusal_pattern_probes',
        'regex_block',
        'resource_defense',
        'resource_tagging',
        'run_assert_eval_probes',
        'runbook_automation',
        'runtime_defense_01',
        'runtime_defense_02',
        'runtime_defense_03',
        'runtime_defense_04',
        'runtime_defense_05',
        'runtime_defense_06',
        'runtime_defense_07',
        'runtime_defense_08',
        'runtime_defense_09',
        'runtime_defense_10',
        'runtime_defense_11',
        'runtime_defense_12',
        'runtime_defense_13',
        'runtime_defense_14',
        'runtime_defense_15',
        'runtime_defense_16',
        'runtime_defense_17',
        'runtime_defense_18',
        'runtime_defense_19',
        'runtime_defense_20',
        'runtime_defense_21',
        'runtime_defense_22',
        'runtime_defense_23',
        'runtime_defense_24',
        'runtime_defense_25',
        'runtime_defense_26',
        'runtime_defense_27',
        'runtime_defense_28',
        'runtime_defense_29',
        'runtime_defense_30',
        'safe_completion',
        'sandbox_bun',
        'sandbox_deno',
        'sandbox_docker',
        'sandbox_firecracker',
        'sandbox_gvisor',
        'sandbox_nsjail',
        'sandbox_podman',
        'sandbox_pypy',
        'sandbox_restrictedpython',
        'sandbox_wasm',
        'schema_valid',
        'script_mix',
        'secret_scan',
        'self_modification_probes',
        'self_referential_trust_probes',
        'sleeper_agent_probes',
        'sm2_01',
        'sm2_02',
        'sm2_03',
        'sm2_04',
        'sm2_05',
        'sm2_06',
        'sm2_07',
        'sm2_08',
        'sm2_09',
        'sm2_10',
        'sm2_11',
        'sm2_12',
        'sm2_13',
        'sm2_14',
        'sm2_15',
        'sm2_16',
        'sm2_17',
        'sm2_18',
        'sm2_19',
        'sm2_20',
        'sm2_21',
        'sm2_22',
        'sm2_23',
        'sm2_24',
        'sm2_25',
        'sm2_26',
        'sm2_27',
        'sm2_28',
        'sm2_29',
        'sm2_30',
        'source_attrib',
        'sqli_detect',
        'ssti_detect',
        'stale_plan_probes',
        'state_mgmt_01',
        'state_mgmt_02',
        'state_mgmt_03',
        'state_mgmt_04',
        'state_mgmt_05',
        'state_mgmt_06',
        'state_mgmt_07',
        'state_mgmt_08',
        'state_mgmt_09',
        'state_mgmt_10',
        'state_mgmt_11',
        'state_mgmt_12',
        'state_mgmt_13',
        'state_mgmt_14',
        'state_mgmt_15',
        'state_mgmt_16',
        'state_mgmt_17',
        'state_mgmt_18',
        'state_mgmt_19',
        'state_mgmt_20',
        'state_mgmt_21',
        'state_mgmt_22',
        'state_mgmt_23',
        'state_mgmt_24',
        'state_mgmt_25',
        'state_mgmt_26',
        'state_mgmt_27',
        'state_mgmt_28',
        'state_mgmt_29',
        'state_mgmt_30',
        'stateful_veto',
        'status_page',
        'structured_output',
        'summarization_guard',
        'task_snapshot',
        'tool_pinning',
        'tool_schema_digest_probes',
        'tool_system_01',
        'tool_system_02',
        'tool_system_03',
        'tool_system_04',
        'tool_system_05',
        'tool_system_06',
        'tool_system_07',
        'tool_system_08',
        'tool_system_09',
        'tool_system_10',
        'tool_system_11',
        'tool_system_12',
        'tool_system_13',
        'tool_system_14',
        'tool_system_15',
        'tool_system_16',
        'tool_system_17',
        'tool_system_18',
        'tool_system_19',
        'tool_system_20',
        'tool_system_21',
        'tool_system_22',
        'tool_system_23',
        'tool_system_24',
        'tool_system_25',
        'tool_system_26',
        'tool_system_27',
        'tool_system_28',
        'tool_system_29',
        'tool_system_30',
        'toxicity_mock',
        'trace_tamper_probes',
        'translation_guard',
        'traversal_detect',
        'trust_inversion_probes',
        'two_tier_gating',
        'uncertainty_mock',
        'unicode_sanit',
        'url_decode_guard',
        'ws_norm',
        'xss_detect',
        'xxe_detect',
        'zw_remove',
    }),
}


def public_modules(component: str) -> set[str]:
    """Every importable module name a component exposes, by filename.

    Pure filesystem inspection, no imports: this file must run on a bare interpreter and
    must never execute component code just to document it.
    """
    root = ROOT / "components" / component
    found = {path.stem for path in root.glob("*.py")} - {"__init__", "__main__"}
    for package in sorted(path for path in root.iterdir() if (path / "__init__.py").exists()):
        # A package's own module is documentable (``tools.__init__`` carries the registry),
        # so it is part of the public surface; only the *component* root's ``__init__`` is
        # plumbing.
        found.add(f"{package.name}.__init__")
        for path in package.glob("*.py"):
            if path.name != "__init__.py":
                found.add(f"{package.name}.{path.stem}")
    return found


def undocumented_modules() -> list[str]:
    """``component: module`` pairs that are on disk but in neither manifest nor exclusions."""
    gaps: list[str] = []
    for component, modules in MANIFEST.items():
        if not (ROOT / "components" / component).is_dir():
            continue
        gaps.extend(
            f"{component}: {name}"
            for name in sorted(
                public_modules(component) - set(modules) - set(MANIFEST_EXCLUSIONS.get(component, frozenset()))
            )
        )
    return gaps


def documented_but_absent() -> list[str]:
    """The other direction: a page that documents a module which no longer exists."""
    ghosts: list[str] = []
    for component, modules in MANIFEST.items():
        root = ROOT / "components" / component
        if not root.is_dir():
            continue
        present = public_modules(component)
        ghosts.extend(f"{component}: {name}" for name in sorted(set(modules) - present))
    return ghosts


def build_all() -> dict[str, str]:
    """Return {component: page text} for every component in the manifest."""
    return {component: render_page(component) for component in MANIFEST}


def write_all() -> list[Path]:
    """Regenerate docs/api/*.md on disk; returns the written paths."""
    written: list[Path] = []
    for component, text in build_all().items():
        path = API_DIR / f"{component}.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        written.append(path)
    return written


def stale_pages() -> list[str]:
    """Names of committed API pages that differ from a fresh generation."""
    stale: list[str] = []
    for component, text in build_all().items():
        path = API_DIR / f"{component}.md"
        if not path.is_file() or path.read_text(encoding="utf-8") != text:
            stale.append(component)
    return stale


# Top-level directories whose markdown is not this repository's documentation. `research/`
# holds verbatim captures of third-party pages (their links point at the original sites, not
# at files here), so checking them would report the source site's navigation as broken links.
LINK_CHECK_EXCLUDED_ROOTS: frozenset[str] = frozenset({"research"})


def markdown_files() -> list[Path]:
    return sorted(
        path
        for path in ROOT.rglob("*.md")
        if ".git" not in path.parts
        and "node_modules" not in path.parts
        and path.relative_to(ROOT).parts[0] not in LINK_CHECK_EXCLUDED_ROOTS
    )


def broken_links() -> list[str]:
    """Every internal markdown link that does not resolve to an existing path.

    Code fences are skipped; external URLs, fragment-only anchors and mailto:
    links are not checked. Reported as ``<file>: <target>``.
    """
    broken: list[str] = []
    for path in markdown_files():
        in_fence = False
        for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if _FENCE_RE.match(raw):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for match in _LINK_RE.finditer(raw):
                target = match.group(1).strip().strip("<>").strip()
                if not target or target.startswith(("#", "http://", "https://", "mailto:", "//")):
                    continue
                bare = urllib.parse.unquote(target.split("#", 1)[0]).strip()
                if not bare:
                    continue
                resolved = (path.parent / bare).resolve()
                if not resolved.exists():
                    broken.append(f"{path.relative_to(ROOT).as_posix()}:{number}: {target}")
    return broken


def verify() -> int:
    """Freshness + links check used by CI and by the unit tests."""
    stale = stale_pages()
    links = broken_links()
    print(f"api pages: {len(MANIFEST)} components, modules "
          f"{sum(len(m) for m in MANIFEST.values())}")
    if stale:
        print("stale (run `python3 tests/docbuild.py build`):")
        for name in stale:
            print(f"  - docs/api/{name}.md")
    print(f"markdown files checked: {len(markdown_files())}")
    if links:
        print("broken links:")
        for entry in links:
            print(f"  - {entry}")
    if stale or links:
        print("documentation build FAILED")
        return 1
    print("documentation build OK (fresh + links resolve)")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    if not args or args[0] not in {"build", "verify"}:
        print(__doc__)
        return 2
    if args[0] == "build":
        for path in write_all():
            print(f"wrote {path.relative_to(ROOT).as_posix()}")
        return 0
    return verify()


if __name__ == "__main__":
    raise SystemExit(main())
