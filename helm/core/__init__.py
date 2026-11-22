"""helm.core: OS-level foundations, security vault, daemon, and trust enforcement."""

__all__ = [
    "action_broker",
    "agent_audit_ledger",
    "canary_monitor",
    "client_token_auth",
    "crypto_vault",
    "db_utils",
    "device_registry",
    "durable_memory",
    "event_log",
    "heartbeat_lease",
    "heartbeat_service",
    "helm",
    "helm_confinement",
    "helm_credential_stripper",
    "helm_episodic_memory",
    "helm_file_witness",
    "helm_hal",
    "helm_hardware_profiler",
    "helm_intrusion_watch",
    "helm_knowledge_graph",
    "helm_layout_profiles",
    "helm_netstat",
    "helm_quarantine_reader",
    "helm_resource_tracker",
    "helm_selfheal",
    "helm_ssrf",
    "helm_structured_approval",
    "helm_supervisor",
    "helm_supervisor_daemon",
    "helm_sync",
    "helm_sync_vault",
    "helm_telemetry",
    "helm_updater",
    "helm_watchdog",
    "key_recovery",
    "kill_switch",
    "locked_recovery",
    "log_redactor",
    "pipeline_telemetry",
    "policy_envelope",
    "rails_audit",
    "rails_config",
    "rails_confirmation",
    "rails_content_boundary",
    "shadow_mode",
    "step_up_gate",
    "taint_tracker",
    "trust_tiers",
    "update_verifier",
    "windows_hello",
    "worker_confinement",
    "workspace_manager",
]

def __getattr__(name):
    if name in ("helm_confinement", "windows_hello", "worker_confinement"):
        import importlib
        mod = importlib.import_module(f"helm.experimental.{name}")
        globals()[name] = mod
        return mod
    raise AttributeError(f"module 'helm.core' has no attribute '{name}'")
