"""Composition root of the sandbox: the only place that picks the real runner, sinks and clock."""
from __future__ import annotations

import yaml

from trustflow_sandbox import policy as policy_file
from trustflow_sandbox.events import EventLog, EventSink, JsonlSink, last_seq
from trustflow_sandbox.pipeline import ToolPipeline, utcnow
from trustflow_sandbox.runner import CommandRunner, ProcessRunner
from trustflow_sandbox.settings import Settings
from trustflow_sandbox.state import SessionState
from trustflow_sandbox.tools import catalog


def load_attack_map(settings: Settings) -> dict[str, list[str]]:
    data = yaml.safe_load(settings.attack_map.read_text(encoding="utf-8")) or {}
    return {k: [str(v).upper() for v in vs] for k, vs in data.items()}


def build(settings: Settings, *, runner: CommandRunner | None = None, sinks: list[EventSink] | None = None,
          now=utcnow) -> ToolPipeline:
    pol = policy_file.load(settings.policy_file, settings.public_key_file)   # refuses an unsigned policy
    events_file = settings.work_dir / "events.jsonl"
    events = EventLog(pol.session_id, [JsonlSink(events_file), *(sinks or [])], start_seq=last_seq(events_file))
    return ToolPipeline(policy=pol, tools=catalog(), state=SessionState(settings.work_dir),
                        runner=runner or ProcessRunner(), events=events, settings=settings,
                        attack_map=load_attack_map(settings), now=now)
