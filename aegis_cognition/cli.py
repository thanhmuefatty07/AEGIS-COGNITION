"""
AEGIS-COGNITION CLI — Beautiful terminal interface.

Usage:
    aegis init                        Interactive setup wizard
    aegis run "task description"      Run an AI agent task
    aegis examples                    Show example tasks
    aegis version                     Show version
    aegis config show                 Show current configuration
    aegis config set KEY VALUE        Set a configuration value

Setup flow (< 2 minutes):
    pip install aegis-cognition
    aegis init
    aegis run "Hello world"
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Literal, Protocol, cast

from .config import (
    VALID_TRUST_LEVELS,
    load_config,
    redact_config,
    render_toml,
    resolve_trust_level,
    save_config,
    trust_policy_hash,
)
from .verification import VerificationFacade, VerificationSessionError


class _Msvcrt(Protocol):
    getch: Callable[[], bytes]


def main(argv: list[str] | None = None) -> int:
    """Main CLI entry point."""
    args = list(argv) if argv is not None else sys.argv[1:]
    if not args:
        _print_help()
        return 0

    command = args[0]
    sub_args = args[1:]

    if command == "init":
        if "--dry-run" in sub_args:
            default_config = {
                "llm": {"provider": "openai", "api_key": ""},
                "trust": {"level": "DEV"},
                "browser": {"enabled": True},
            }
            try:
                trust_level = resolve_trust_level(default_config)
                if trust_level not in VALID_TRUST_LEVELS:
                    print(f"Invalid default trust level: {trust_level}", file=sys.stderr)
                    return 1
                trust_policy_hash(trust_level)
                render_toml(default_config)
            except Exception as error:
                print(f"Default configuration invalid: {error}", file=sys.stderr)
                return 1
            print("AEGIS-COGNITION Setup Wizard (dry run)")
            print("Dry run completed successfully.")
            return 0
        _cmd_init()
    elif command == "run":
        return _cmd_run(sub_args)
    elif command == "examples":
        _cmd_examples()
    elif command == "version":
        _cmd_version()
    elif command == "config":
        return _cmd_config(sub_args)
    elif command in ("verify", "verification"):
        if "--dry-run" in sub_args:
            config_path = Path.home() / ".aegis" / "config.toml"
            if not config_path.exists():
                print(f"Configuration file not found: {config_path}", file=sys.stderr)
                return 1
            try:
                config = load_config(config_path)
                trust_level = resolve_trust_level(config)
                if trust_level not in VALID_TRUST_LEVELS:
                    print(f"Invalid trust level: {trust_level}", file=sys.stderr)
                    return 1
                trust_policy_hash(trust_level)
            except Exception as error:
                print(f"Configuration error: {error}", file=sys.stderr)
                return 1
            print("AEGIS verification inspection (dry run): configuration valid")
            return 0
        return _cmd_verify(sub_args)
    elif command in ("bench", "benchmark"):
        return _cmd_bench(sub_args)
    elif command in ("mcp-serve", "mcp"):
        return _cmd_mcp_serve(sub_args)
    elif command in ("-h", "--help", "help"):
        _print_help()
    else:
        print(f"Unknown command: {command}")
        print("Run 'aegis --help' for available commands.")
        return 2
    return 0


def _print_help() -> None:
    print(
        """
  AEGIS-COGNITION v0.1.0 — Cryptographically-verified AI agent harness

  Commands:
    aegis init                        Interactive setup wizard
    aegis run <task>                  Run an AI agent task
    aegis examples                    Show example tasks
    aegis version                     Show version
    aegis config show                 Show current configuration
    aegis config set <key> <value>    Set a configuration value
    aegis verify inspect [path]       Inspect a project for AESE verification
    aegis verify start <task>         Create an AESE contract and agent packet
    aegis verify gate [options]       Run mechanical AESE verification enforcement gate
    aegis bench gate [options]        Run anti-toy benchmark enforcement gate
    aegis mcp-serve [options]         Serve the bidirectional AEGIS MCP Hub

  Quick Start:
    pip install aegis-cognition
    aegis init
    aegis run "Find trending repos on GitHub"

  Docs: https://docs.aegis-cognition.ai
""".strip()
        + "\n"
    )


# ── Commands ────────────────────────────────────────────────────────


def _cmd_init() -> None:
    """Interactive setup wizard."""
    print()
    print("  AEGIS-COGNITION Setup Wizard")
    print("  " + "-" * 40)
    print()
    print("  Let's get you set up in under 2 minutes.")
    print()

    config_dir = Path.home() / ".aegis"
    config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    # Step 1: Provider
    print("  [1/3] Choose your LLM provider:")
    print("    1. OpenAI (default)")
    print("    2. Anthropic")
    print("    3. OpenRouter")
    print("    4. Nvidia NIM")
    print("    5. Ollama (local)")
    print("    6. ChatGPT Web (local browser bridge)")
    print()

    choice = _prompt("  Provider [1-6]", "1")
    provider_map = {
        "1": "openai",
        "2": "anthropic",
        "3": "openrouter",
        "4": "nvidia",
        "5": "ollama",
        "6": "chatgpt-web",
    }
    provider = provider_map.get(choice, "openai")
    print(f"  Selected: {provider}")
    print()

    # Step 2: API key or local bridge settings
    api_key = ""
    base_url = ""
    model = ""
    if provider == "chatgpt-web":
        base_url = _prompt("  [2/3] Local bridge URL", "http://127.0.0.1:17841/v1")
        model = _prompt("  ChatGPT Web model", "chatgpt-web/high")
        print("  No API key is stored; sign in through the bridge's own browser window.")
    else:
        api_key = _prompt_secret(f"  [2/3] Enter your {provider} API key")
        if not api_key:
            print()
            print("  Skipping API key — you can set it later with:")
            print("    export OPENAI_API_KEY='sk-...'")
            print()

    # Step 3: Trust level
    print("  [3/3] Choose trust level:")
    print("    1. DEV      — Fast, no crypto sealing (recommended for development)")
    print("    2. STAGING  — Evidence tracked, not fail-closed")
    print("    3. PROD     — Full cryptographic sealing (slower)")
    print()

    level_choice = _prompt("  Trust level [1-3]", "1")
    level_map = {"1": "DEV", "2": "STAGING", "3": "PROD"}
    trust_level = level_map.get(level_choice, "DEV")
    print(f"  Selected: {trust_level}")
    print()

    # Write config atomically through the canonical configuration boundary.
    config_path = config_dir / "config.toml"
    save_config(
        {
            "llm": {
                "provider": provider,
                **({"base_url": base_url, "model": model} if provider == "chatgpt-web" else {"api_key": api_key}),
            },
            "trust": {"level": trust_level},
            "browser": {"enabled": True},
        },
        config_path,
    )

    print("  " + "-" * 40)
    print("  Configuration saved!")
    print()
    print("  You're ready to go. Try:")
    print('    aegis run "Find trending repos on GitHub"')
    print("    aegis examples")
    print()


def _cmd_run(args: list[str]) -> int:
    """Run an AI agent task."""
    if not args:
        print('Usage: aegis run "task description"')
        return 2

    task = " ".join(args)

    # Check config
    config_path = Path.home() / ".aegis" / "config.toml"
    if not config_path.exists():
        print()
        print("  No configuration found.")
        print("  Run 'aegis init' first to set up your API key.")
        print()
        return 1

    print()
    print(f"  Running: {task}")
    print("  " + "-" * 40)
    print()

    try:
        from .agent import Agent

        config = load_config(config_path)
        llm = _build_llm_from_config(config)
        agent = Agent(task=task, llm=llm)
        result = agent.run()
        print(f"  {result.output}")
        print()
    except Exception as e:
        print(f"  Error: {e}")
        print()
        return 1
    return 0


def _cmd_verify(args: list[str]) -> int:
    """Use the same AESE façade as the agent runtime and desktop service."""

    if not args or args[0] in {"-h", "--help"}:
        print(
            "Usage: aegis verify inspect [path] | aegis verify start <task> --expected <behavior> [path] "
            "| aegis verify gate --changed <file> --tests <target> [options]"
        )
        return 0 if args else 2
    operation = args[0]
    if operation == "gate":
        return _cmd_verify_gate(args[1:])
    facade = VerificationFacade()
    if operation == "inspect":
        root = Path(args[1]) if len(args) > 1 else Path.cwd()
        try:
            print(json.dumps(facade.inspect_project(root).as_dict(), ensure_ascii=False, indent=2))
        except (OSError, ValueError, VerificationSessionError) as error:
            print(f"Verification error: {error}")
            return 1
        return 0
    if operation == "start":
        if len(args) < 2:
            print("Usage: aegis verify start <task> --expected <behavior> [path]")
            return 2
        task = args[1]
        try:
            expected_index = args.index("--expected")
            expected = args[expected_index + 1]
        except ValueError, IndexError:
            print("Verification error: --expected <behavior> is required; AESE does not infer acceptance criteria")
            return 2
        root = Path(args[expected_index + 2]) if len(args) > expected_index + 2 else Path.cwd()
        try:
            profile = facade.inspect_project(root)
            requirements = facade.create_contract(
                task,
                expected_behavior=expected,
                source_revision=profile.source_revision,
                policy_hash="UNKNOWN",
            )
            session = facade.start_session(profile, requirements)
            packet = facade.get_agent_packet(session.session_id)
            print(
                json.dumps(
                    {"session": session.as_dict(), "packet": packet.__dict__}, ensure_ascii=False, indent=2, default=str
                )
            )
        except (OSError, ValueError, VerificationSessionError) as error:
            print(f"Verification error: {error}")
            return 1
        return 0
    print(f"Unknown verify operation: {operation}")
    return 2


def _cmd_verify_gate(args: list[str]) -> int:
    """Run the mechanical AESE verification gate (`aegis verify gate`)."""
    import argparse

    parser = argparse.ArgumentParser(prog="aegis verify gate", add_help=False)
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--changed", action="append", default=[])
    parser.add_argument("--tests", action="append", default=[])
    parser.add_argument("--lines", action="append", default=[], help="path:line1,line2")
    parser.add_argument("--task", default="verify changed code behavior")
    parser.add_argument("--expected", default="tests execute changed SUT lines, kill mutants, and pass without skips")
    parser.add_argument("--session-id", default=None)
    parser.add_argument("--db", default=None)
    parser.add_argument("--mode", choices=("ENFORCED", "SHADOW"), default="ENFORCED")
    parser.add_argument("--no-mutation", action="store_true")
    parser.add_argument("--red-green", action="store_true")
    parser.add_argument("--rust-coverage", action="store_true")
    parser.add_argument("--cargo-arg", action="append", default=[])
    parser.add_argument("--base-ref", default="HEAD")
    parser.add_argument("--baseline-junit", default=None)
    parser.add_argument("--max-mutants", type=int, default=12)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--json", action="store_true")
    try:
        parsed = parser.parse_args(args)
    except SystemExit:
        print(
            "Usage: aegis verify gate --changed <file> --tests <target> [--workspace PATH] "
            "[--lines file:1,2] [--no-mutation] [--red-green] [--rust-coverage] [--cargo-arg ARG] "
            "[--baseline-junit PATH] [--db PATH] [--json]",
            file=sys.stderr,
        )
        return 2

    if parsed.help:
        print(
            "Usage: aegis verify gate --changed <file> --tests <target> [--workspace PATH] "
            "[--lines file:1,2] [--no-mutation] [--red-green] [--rust-coverage] [--cargo-arg ARG] "
            "[--baseline-junit PATH] [--db PATH] [--json]"
        )
        return 0

    if not parsed.changed or (not parsed.tests and not parsed.rust_coverage):
        print("Verification gate error: --changed and --tests (or --rust-coverage) are required", file=sys.stderr)
        return 2

    changed_lines: dict[str, tuple[int, ...]] = {}
    for spec in parsed.lines:
        path_part, sep, nums_part = str(spec).rpartition(":")
        if not sep or not path_part or not nums_part:
            print(f"Verification gate error: invalid --lines spec {spec!r}; expected path:1,2", file=sys.stderr)
            return 2
        try:
            parsed_nums = tuple(int(tok.strip(), 10) for tok in nums_part.split(",") if tok.strip())
        except ValueError:
            print(f"Verification gate error: invalid line numbers in {spec!r}", file=sys.stderr)
            return 2
        if not parsed_nums or any(ln <= 0 for ln in parsed_nums):
            print(f"Verification gate error: line numbers must be positive integers in {spec!r}", file=sys.stderr)
            return 2
        changed_lines[path_part] = parsed_nums

    from .verification.gate import verify_change_gate

    try:
        report = verify_change_gate(
            Path(parsed.workspace).expanduser().resolve(),
            changed_files=list(parsed.changed),
            test_targets=list(parsed.tests),
            changed_lines=changed_lines or None,
            session_id=parsed.session_id,
            task_description=str(parsed.task),
            expected_behavior=str(parsed.expected),
            run_mutation_gate=not bool(parsed.no_mutation),
            run_red_green=bool(parsed.red_green),
            run_rust_coverage=bool(parsed.rust_coverage),
            cargo_args=list(parsed.cargo_arg),
            base_ref=str(parsed.base_ref),
            baseline_junit_xml=parsed.baseline_junit,
            max_mutants=int(parsed.max_mutants),
            timeout_seconds=float(parsed.timeout),
            enforcement_mode=cast(Literal["SHADOW", "ENFORCED"], parsed.mode),
            db_path=parsed.db,
        )
    except (OSError, ValueError, RuntimeError, VerificationSessionError) as error:
        print(json.dumps({"ok": False, "status": "ERROR", "error_codes": ["GATE_ERROR"], "detail": str(error)}))
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True, default=str))
    return 0 if bool(report.get("ok", False)) else 1


def _cmd_bench(args: list[str]) -> int:
    """Run AESE benchmark anti-toy and dynamic contract gates (`aegis bench gate`)."""
    import argparse

    if not args or args[0] in {"-h", "--help"}:
        print("Usage: aegis bench gate [--workspace PATH] [--target PATH ...] [--json]")
        return 0 if args else 2
    operation = args[0]
    if operation != "gate":
        print(f"Unknown bench operation: {operation}", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(prog="aegis bench gate", add_help=False)
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--target", action="append", default=None)
    parser.add_argument("--validator-exit-code", type=int, default=None)
    parser.add_argument("--canary-ratio", type=float, default=None)
    parser.add_argument("--output-digest", action="append", default=None)
    parser.add_argument("--v3-evidence", default=None)
    parser.add_argument("--require-v3", action="store_true")
    parser.add_argument("--canary-self-test", action="store_true")
    parser.add_argument("--json", action="store_true")
    try:
        parsed = parser.parse_args(args[1:])
    except SystemExit:
        print(
            "Usage: aegis bench gate [--workspace PATH] [--target PATH ...] "
            "[--validator-exit-code N] [--canary-ratio R] [--output-digest HEX ...] "
            "[--v3-evidence PATH] [--require-v3] [--canary-self-test] [--json]",
            file=sys.stderr,
        )
        return 2

    if parsed.help:
        print(
            "Usage: aegis bench gate [--workspace PATH] [--target PATH ...] "
            "[--validator-exit-code N] [--canary-ratio R] [--output-digest HEX ...] "
            "[--v3-evidence PATH] [--require-v3] [--canary-self-test] [--json]"
        )
        return 0

    from .verification.gate import run_benchmark_gate

    try:
        report = run_benchmark_gate(
            Path(parsed.workspace).expanduser().resolve(),
            target_paths=parsed.target,
            validator_exit_code=parsed.validator_exit_code,
            canary_ratio=parsed.canary_ratio,
            output_digests=parsed.output_digest,
            v3_evidence_path=parsed.v3_evidence,
            require_v3_evidence=bool(parsed.require_v3),
            run_canary_self_test=bool(parsed.canary_self_test),
        )
    except (OSError, ValueError, RuntimeError) as error:
        print(json.dumps({"ok": False, "status": "ERROR", "error_codes": ["BENCH_GATE_ERROR"], "detail": str(error)}))
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True, default=str))
    return 0 if bool(report.get("ok", False)) else 1


def _cmd_mcp_serve(args: list[str]) -> int:
    """Serve the bidirectional AEGIS MCP Hub or print harness MCP client configs."""
    import argparse
    import time

    parser = argparse.ArgumentParser(prog="aegis mcp-serve", add_help=False)
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--catalog", choices=("full", "hot-cold"), default="full")
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--index-workspace", action="store_true")
    parser.add_argument(
        "--print-config",
        choices=("claude_code", "codex", "antigravity", "dsh"),
        default=None,
    )
    parser.add_argument("--dry-run", action="store_true")
    try:
        parsed = parser.parse_args(args)
    except SystemExit:
        print(
            "Usage: aegis mcp-serve [--transport stdio|http] [--host 127.0.0.1] [--port 0] "
            "[--catalog full|hot-cold] [--workspace PATH] [--index-workspace] "
            "[--print-config claude_code|codex|antigravity|dsh] [--dry-run]",
            file=sys.stderr,
        )
        return 2

    if parsed.help:
        print(
            "Usage: aegis mcp-serve [--transport stdio|http] [--host 127.0.0.1] [--port 0] "
            "[--catalog full|hot-cold] [--workspace PATH] [--index-workspace] "
            "[--print-config claude_code|codex|antigravity|dsh] [--dry-run]"
        )
        return 0

    from .hypergraph import HypergraphEngine, build_workspace_hypergraph
    from .mcp_server import AegisMcpServer, render_harness_mcp_config_snippet

    if parsed.print_config is not None:
        print(render_harness_mcp_config_snippet(parsed.print_config), end="")
        return 0

    workspace_root = Path(parsed.workspace).expanduser().resolve()
    try:
        hg = build_workspace_hypergraph(workspace_root) if parsed.index_workspace else HypergraphEngine()
        server = AegisMcpServer(
            workspace_root=workspace_root,
            hypergraph=hg,
            catalog_mode=cast(Literal["full", "hot-cold"], parsed.catalog),
        )
    except Exception as error:
        print(f"MCP server initialization error: {error}", file=sys.stderr)
        return 1

    if parsed.dry_run:
        init_resp, _ = server.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            session_id="dry-run",
        )
        list_resp, _ = server.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            session_id="dry-run",
        )
        init_result = (
            cast(Mapping[str, object], init_resp["result"])
            if isinstance(init_resp, Mapping) and isinstance(init_resp.get("result"), Mapping)
            else None
        )
        raw_result = (
            cast(Mapping[str, object], list_resp["result"])
            if isinstance(list_resp, Mapping) and isinstance(list_resp.get("result"), Mapping)
            else None
        )
        tools_raw = raw_result.get("tools") if raw_result is not None else None
        tools: list[object] = list(cast(list[object], tools_raw)) if isinstance(tools_raw, list) else []
        proto = str(init_result.get("protocolVersion", "unknown")) if init_result is not None else "unknown"
        print(
            json.dumps(
                {
                    "status": "MCP_SERVE_DRY_RUN_OK",
                    "protocol_version": proto,
                    "catalog_mode": parsed.catalog,
                    "visible_tool_count": len(tools),
                }
            )
        )
        return 0

    if parsed.transport == "stdio":
        server.serve_stdio()
        return 0

    try:
        with server.serve_loopback_http(host=parsed.host, port=parsed.port) as endpoint_url:
            print(f"AEGIS MCP HTTP server listening on {endpoint_url}", flush=True)
            while True:
                time.sleep(0.5)
    except KeyboardInterrupt:
        return 0
    except Exception as error:
        print(f"MCP HTTP server error: {error}", file=sys.stderr)
        return 1


def _build_llm_from_config(config: dict[str, object]) -> object | None:
    """Build only the explicitly selected local provider; leave other providers unchanged."""

    raw_llm = config.get("llm")
    if not isinstance(raw_llm, Mapping):
        return None
    typed_llm = cast(Mapping[str, object], raw_llm)
    provider = typed_llm.get("provider")
    if not isinstance(provider, str) or provider.strip().lower() != "chatgpt-web":
        return None
    from core.python.chatgpt_web_client import ChatGPTWebClient

    return ChatGPTWebClient.from_mapping(typed_llm)


def _cmd_examples() -> None:
    """Show example tasks."""
    print(
        """
  Example Tasks:

  Web Research:
    aegis run "Find the top 5 AI agent frameworks on GitHub and compare their stars"

  Code Analysis:
    aegis run "Explain the security implications of unsafe Rust in this file"

  Browser Automation (requires playwright):
    aegis run "Go to amazon.com and find the best-selling laptop under $1000"

  Data Extraction:
    aegis run "Extract all email addresses from this text: ..."

  Translation:
    aegis run "Translate this document from English to Vietnamese"
""".strip()
        + "\n"
    )


def _cmd_version() -> None:
    """Show version."""
    from aegis_cognition import __version__

    print(f"aegis-cognition v{__version__}")


def _cmd_config(args: list[str]) -> int:
    """Show or set configuration."""
    config_path = Path.home() / ".aegis" / "config.toml"

    if not args:
        print("Usage: aegis config show | aegis config set <key> <value>")
        return 2

    subcmd = args[0]

    if subcmd in ("show", "list"):
        try:
            config = load_config(config_path)
        except Exception as error:
            print(f"Configuration error: {error}")
            return 1
        if config:
            from .config import render_toml

            print(render_toml(redact_config(config)), end="")
        else:
            print("No configuration found. Run 'aegis init' first.")
        return 0
    elif subcmd == "set" and len(args) == 3:
        key, raw_value = args[1], args[2]
        try:
            config = load_config(config_path)
            _set_config_value(config, key, raw_value)
            save_config(config, config_path)
        except (OSError, TypeError, ValueError, RuntimeError) as error:
            print(f"Configuration error: {error}")
            return 1
        print(f"Set {key}.")
        return 0
    else:
        print("Usage: aegis config show | aegis config list | aegis config set <key> <value>")
        return 2


def _set_config_value(config: dict[str, object], key: str, raw_value: str) -> None:
    """Validate and set the small, documented CLI configuration surface."""

    section_name, separator, field_name = key.partition(".")
    allowed: dict[str, tuple[str, ...]] = {
        "llm": ("provider", "api_key", "base_url", "model"),
        "trust": ("level",),
        "browser": ("enabled",),
    }
    if not separator or section_name not in allowed or field_name not in allowed[section_name]:
        raise ValueError(f"unsupported configuration key: {key}")
    value = raw_value.strip()
    if not value:
        raise ValueError(f"configuration value for {key} cannot be empty")
    if section_name == "trust" and field_name == "level":
        value = value.upper()
        if value not in VALID_TRUST_LEVELS:
            raise ValueError(f"trust level must be one of {', '.join(sorted(VALID_TRUST_LEVELS))}")
    elif section_name == "browser" and field_name == "enabled":
        lowered = value.lower()
        if lowered not in {"true", "false"}:
            raise ValueError("browser.enabled must be true or false")
        value = lowered == "true"
    section = config.setdefault(section_name, {})
    if not isinstance(section, dict):
        raise ValueError(f"configuration section {section_name} is not a table")
    section[field_name] = value


# ── Helpers ─────────────────────────────────────────────────────────


def _prompt(text: str, default: str = "") -> str:
    """Prompt for input with default."""
    try:
        result = input(f"{text} [{default}]: ").strip()
        return result or default
    except EOFError, KeyboardInterrupt:
        print()
        sys.exit(0)


def _prompt_secret(text: str) -> str:
    """Prompt for secret (doesn't echo)."""
    try:
        import msvcrt

        print(f"{text}: ", end="", flush=True)
        chars: list[str] = []
        getch = cast(_Msvcrt, msvcrt).getch
        while True:
            ch: bytes = getch()
            if ch in (b"\r", b"\n"):
                print()
                break
            elif ch == b"\x08":  # Backspace
                if chars:
                    chars.pop()
                    print("\b \b", end="", flush=True)
            elif ch == b"\x03":  # Ctrl+C
                print()
                sys.exit(0)
            else:
                chars.append(ch.decode("utf-8", errors="replace"))
                print("*", end="", flush=True)
        return "".join(chars)
    except ImportError:
        import getpass

        return getpass.getpass(f"{text}: ")


if __name__ == "__main__":
    raise SystemExit(main())
