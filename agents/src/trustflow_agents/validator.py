"""The validator agent (docs/design/modules/agents.md, "The validator agent's loop").

The model picks the next step; the loop keeps the rules that must not depend on the model:
- it only ever offers the tools the session lists (the sandbox enforces the policy again on every call);
- one tool call per turn, every call counted against the budget;
- verdicts come from the tools' pass conditions, never from the model's words;
- it stops when every technique has a verdict, when the budget is spent, or when the session is stopped;
- it cleans up what it warmed up, unless the session was stopped (Stop cleans up from the core).
"""
from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from trustflow.contracts.agent import AgentRun
from trustflow_agents.llm import LLMError, LLMProvider, Reply, ToolCall
from trustflow_agents.toolbox import Outcome, Toolbox, ToolSpec

NOTE_TOOL = "agent_note"
HIDDEN = {NOTE_TOOL, "kubescape_scan", "stratus_list"}   # the runtime writes notes; long scans are not the agent's job
MAX_RESULT_CHARS = 1500                                    # what the model sees of one tool result
MAX_NOTE_CHARS = 380
MAX_IDLE = 2                                               # then the runtime takes the next step itself


class CancelToken:
    def __init__(self):
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()


@dataclass
class Budget:
    max_steps: int
    max_seconds: float
    clock: Callable[[], float] = time.monotonic
    steps: int = 0
    started: float = field(default=0.0)

    def __post_init__(self):
        self.started = self.clock()

    def spend(self) -> None:
        self.steps += 1

    @property
    def left(self) -> bool:
        return self.steps < self.max_steps and self.clock() - self.started < self.max_seconds

    def why_spent(self) -> str:
        if self.steps >= self.max_steps:
            return f"step budget spent ({self.max_steps} steps)"
        return f"time budget spent ({int(self.max_seconds)} s)"


@dataclass
class Result:
    state: str                       # finished | cancelled | failed
    verdicts: dict[str, str]
    steps: int
    detail: str = ""


def system_prompt(run: AgentRun) -> str:
    rules = [
        "You are TrustFlow's validator agent. You work in an isolated lab session that a person approved.",
        "Your job: find out, for each technique of the campaign, whether that attack step works in this cluster.",
        "",
        "How to work:",
    ]
    if run.live:
        rules += [
            "- For each technique, call stratus_detonate with its id. It warms the technique up if needed.",
            "- The tool returns the verdict: holds (the attack worked), blocked (the cluster refused it) or error.",
            "  Report the verdict as given; never decide it yourself.",
        ]
    else:
        rules += [
            "- This session is read-only: nothing can be detonated.",
            "- For each technique, call stratus_show to learn what it would do, then answer DONE.",
        ]
    rules += [
        "- Use stratus_show or attack_resolve only when you need to understand a technique.",
        "- Make exactly one tool call per turn. Before it, write one short sentence: what you do next and why.",
        "- Use only the technique ids listed below. Never invent tool names or ids.",
        "- When every technique has a verdict, answer with DONE and a one-line summary. Do not call cleanup: "
        "the runtime does it.",
    ]
    return "\n".join(rules)


def brief(run: AgentRun, verdicts: dict[str, str]) -> str:
    lines = [f"Campaign: {run.title} ({run.campaign_id})", f"Session: {run.session_id}"]
    if run.paths:
        lines.append("Attack paths to prove: " + ", ".join(run.paths))
    lines.append("Techniques to test:")
    lines += [f"- {t}" for t in run.techniques] or ["- (none listed: call session_status)"]
    lines.append(progress(run, verdicts))
    return "\n".join(lines)


def progress(run: AgentRun, verdicts: dict[str, str]) -> str:
    done = ", ".join(f"{t}={v}" for t, v in verdicts.items()) or "none yet"
    todo = [t for t in run.techniques if t not in verdicts]
    return f"[progress] verdicts: {done}. Still to test: {', '.join(todo) if todo else 'nothing: answer DONE'}."


_DONE = re.compile(r"^\W*DONE\b")


def finished(content: str) -> bool:
    """The model ends the run by starting its answer with DONE. A "done" inside a sentence is not that."""
    return bool(_DONE.match(content or ""))


def _assistant(reply: Reply, call) -> dict:
    msg = {"role": "assistant", "content": reply.content or ""}
    if call is not None:
        msg["tool_calls"] = [{"function": {"name": call.name, "arguments": call.arguments}}]
    return msg


def _short(text: str, n: int) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def default_reason(call, run: AgentRun, verdicts: dict[str, str]) -> str:
    """What the technician reads when the model called a tool without saying why."""
    technique = call.arguments.get("technique")
    if call.name == "stratus_detonate" and technique:
        left = len([t for t in run.techniques if t not in verdicts])
        return f"testing {technique} ({left} technique(s) without a verdict)"
    args = " ".join(f"{k}={v}" for k, v in call.arguments.items())
    return f"next: {call.name} {args}".strip()


class ValidatorAgent:
    def __init__(self, llm: LLMProvider, tools: Toolbox, *, on_step: Callable[[int, dict[str, str]], None] = None):
        self.llm, self.tools = llm, tools
        self.on_step = on_step or (lambda steps, verdicts: None)

    async def note(self, text: str) -> None:
        """Shown to the technician in the terminal. Best effort: a missing note must not stop the run."""
        try:
            await self.tools.call(NOTE_TOOL, {"text": _short(text, MAX_NOTE_CHARS)})
        except Exception:
            pass

    async def run(self, run: AgentRun, budget: Budget, cancel: CancelToken) -> Result:
        specs = [s for s in await self.tools.list() if s.name not in HIDDEN]
        offered = {s.name: s for s in specs}
        llm_tools = [s.for_llm() for s in specs]
        verdicts: dict[str, str] = {}
        touched = False                           # anything warmed up or detonated: clean up at the end
        seen: dict[str, int] = {}
        messages = [{"role": "system", "content": system_prompt(run)}, {"role": "user", "content": brief(run, verdicts)}]
        await self.note(f"validator agent started with {self.llm.name}: {len(run.techniques)} technique(s), "
                        f"up to {budget.max_steps} steps")
        detail, state = "", "finished"

        idle = 0                                  # turns in a row where the model chose no usable step
        fallback_tried: set[str] = set()

        while True:
            if cancel.cancelled:
                return Result("cancelled", verdicts, budget.steps, "the session was stopped")
            if run.live and run.techniques and all(t in verdicts for t in run.techniques):
                detail = "every technique has a verdict"
                break
            if not budget.left:
                detail = budget.why_spent()
                await self.note(detail + ": stopping")
                break

            call = None
            next_up = [t for t in run.techniques if t not in verdicts and t not in fallback_tried]
            if run.live and idle >= MAX_IDLE and next_up and "stratus_detonate" in offered:
                # the model is stuck (talking, inventing, repeating): the task is fixed, so take its next step
                call = ToolCall("stratus_detonate", {"technique": next_up[0]})
                fallback_tried.add(next_up[0])
                budget.spend()
                await self.note(f"the model chose no step {idle} times in a row: the runtime tests {next_up[0]} next")
                messages.append(_assistant(Reply(""), call))
            else:
                try:
                    reply = await self.llm.chat(messages, llm_tools)
                except LLMError as exc:
                    state, detail = "failed", str(exc)
                    await self.note(f"the model did not answer: {exc}")
                    break
                budget.spend()
                if cancel.cancelled:
                    return Result("cancelled", verdicts, budget.steps, "the session was stopped")
                call = reply.tool_calls[0] if reply.tool_calls else None
                messages.append(_assistant(reply, call))

                if call is None:
                    if finished(reply.content) or not run.live:
                        detail = _short(reply.content, 200) or "the agent ended the run"
                        break
                    idle += 1
                    if reply.content.strip():
                        await self.note("(no tool call) " + reply.content)
                    messages.append({"role": "user", "content": "Call one tool, or answer DONE. " + progress(run, verdicts)})
                    continue

                await self.note(reply.content if reply.content.strip() else default_reason(call, run, verdicts))
                if call.name not in offered:
                    idle += 1
                    text = f"There is no tool {call.name!r}. Tools: {', '.join(offered)}."
                    messages.append({"role": "tool", "tool_name": call.name, "content": text})
                    continue
                key = call.name + json.dumps(call.arguments, sort_keys=True)
                seen[key] = seen.get(key, 0) + 1
                if seen[key] > 2:
                    idle += 1
                    text = "You already made this exact call twice. Move on. " + progress(run, verdicts)
                    messages.append({"role": "tool", "tool_name": call.name, "content": text})
                    continue

            idle = 0
            outcome: Outcome = await self.tools.call(call.name, call.arguments)
            if offered[call.name].live:
                touched = True
            technique = call.arguments.get("technique")
            if call.name == "stratus_detonate" and outcome.verdict and technique:
                verdicts[technique] = outcome.verdict
            self.on_step(budget.steps, dict(verdicts))
            messages.append({"role": "tool", "tool_name": call.name,
                             "content": _short(outcome.text, MAX_RESULT_CHARS) + "\n" + progress(run, verdicts)})

        if touched and not cancel.cancelled:
            await self.note("cleaning up everything this session warmed up")
            await self.tools.call("stratus_cleanup", {"technique": "all"})
        missing = [t for t in run.techniques if t not in verdicts]
        summary = ", ".join(f"{t}: {v}" for t, v in verdicts.items()) or "no verdict"
        await self.note(f"finished ({detail}). {summary}" + (f". Not tested: {', '.join(missing)}" if missing else "")
                        + ". Stop the session to close it.")
        return Result(state, verdicts, budget.steps, detail)
