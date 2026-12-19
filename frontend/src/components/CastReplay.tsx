import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import SpaceBetween from "@cloudscape-design/components/space-between";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal as XTerm } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { useEffect, useRef, useState } from "react";
import { scoped } from "../api/client";

/** Pauses longer than this are shortened, so a replay does not sit idle while the operator was thinking. */
export const MAX_PAUSE = 1.5;

/** asciicast v2 -> [seconds, kind, data] events, with long pauses shortened. */
export function castEvents(text: string, maxPause = MAX_PAUSE): [number, string, string][] {
  const out: [number, string, string][] = [];
  let shift = 0, last = 0;
  for (const line of text.split("\n").slice(1)) {
    if (!line.trim()) continue;
    try {
      const [t, kind, data] = JSON.parse(line) as [number, string, string];
      shift += Math.max(0, t - last - maxPause);
      last = t;
      out.push([t - shift, kind, data]);
    } catch { /* a cut-off last line */ }
  }
  return out;
}

/** Replays a shell recording of the session in a read-only terminal, at its own pace. */
export default function CastReplay({ url, height = 320 }: { url: string; height?: number }) {
  const box = useRef<HTMLDivElement>(null);
  const [state, setState] = useState("loading");
  const [run, setRun] = useState(0);
  useEffect(() => {
    if (!box.current) return;
    const term = new XTerm({ fontSize: 13, scrollback: 10000, disableStdin: true,
      fontFamily: 'Monaco, Menlo, Consolas, "Courier New", monospace',
      theme: { background: "#0f141a", foreground: "#d5dbdb" } });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(box.current);
    fit.fit();
    let cancelled = false;
    const timers: number[] = [];
    fetch(scoped(url), { credentials: "same-origin" }).then((r) => r.text()).then((text) => {
      if (cancelled) return;
      const events = castEvents(text);
      setState(events.length ? "playing" : "empty");
      for (const [t, kind, data] of events) {
        timers.push(window.setTimeout(() => {
          if (kind === "o") term.write(data);
        }, t * 1000));
      }
      const end = events.length ? events[events.length - 1][0] : 0;
      timers.push(window.setTimeout(() => setState("done"), end * 1000 + 50));
    }).catch(() => setState("failed"));
    return () => { cancelled = true; timers.forEach(clearTimeout); term.dispose(); };
  }, [url, run]);
  return (
    <SpaceBetween size="xs">
      <SpaceBetween direction="horizontal" size="s" alignItems="center">
        <Box variant="small" color="text-body-secondary">{{ loading: "Loading…", playing: "Replaying",
          done: "End of recording", empty: "The recording is empty", failed: "Could not load the recording" }[state]}</Box>
        {state === "done" && <Button variant="inline-link" onClick={() => setRun((n) => n + 1)}>Replay again</Button>}
      </SpaceBetween>
      <div ref={box} className="tf-terminal" style={{ height }} />
    </SpaceBetween>
  );
}
