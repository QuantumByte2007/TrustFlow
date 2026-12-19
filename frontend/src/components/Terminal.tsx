import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import SpaceBetween from "@cloudscape-design/components/space-between";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal as XTerm } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { useEffect, useRef, useState } from "react";
import { wsPath } from "../api/client";

/**
 * The session's terminal.
 *
 * Manual mode: a real bash shell inside the attack box. Every keystroke goes straight to it (tab completion,
 * Ctrl-C, vim, tmux all work) and the terminal's size follows this panel. Leaving the shell (`exit`) keeps the
 * session running: Reconnect opens a new shell. Agentic mode, or anyone but the operator: read-only, the
 * session as it happens. A late viewer gets it from the start (the server replays it).
 *
 * `onSelection` receives the text selected in the terminal, for the Record finding panel.
 */
export default function Terminal({ sessionId, height = 360, onSelection }:
  { sessionId: string; height?: number; onSelection?: (text: string) => void }) {
  const box = useRef<HTMLDivElement>(null);
  const [mode, setMode] = useState("connecting…");
  const [ended, setEnded] = useState(false);
  const [generation, setGeneration] = useState(0);
  const selection = useRef(onSelection);
  selection.current = onSelection;

  useEffect(() => {
    if (!box.current) return;
    setEnded(false);
    const term = new XTerm({
      convertEol: true, cursorBlink: true, fontSize: 13, scrollback: 10000,
      fontFamily: 'Monaco, Menlo, Consolas, "Courier New", monospace',
      theme: { background: "#0f141a", foreground: "#d5dbdb", cursor: "#89bdee", selectionBackground: "#414d5c" },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(box.current);
    fit.fit();
    term.write("\x1b[2mconnecting to the session's attack box…\x1b[0m\r\n");

    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}${wsPath(`/sessions/${encodeURIComponent(sessionId)}/terminal`)}`);
    let canType = false;
    let shell = false;
    const sendSize = () => {
      if (canType && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
    };
    const resize = new ResizeObserver(() => {
      try { fit.fit(); } catch { /* not attached */ }
    });
    resize.observe(box.current);
    const sized = term.onResize(sendSize);

    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.type === "hello") {
        canType = m.canType;
        shell = m.mode === "manual";
        term.options.convertEol = !shell;      // a shell's terminal sends its own carriage returns
        setMode(m.mode === "agentic" ? "Agentic: read-only, the agent is working"
          : canType ? "Manual: your shell in the attack box (tf help for TrustFlow's commands)"
            : `Manual: read-only, ${m.operator} is at the shell`);
        term.write("\x1b[1A\x1b[2K\r");          // replace the 'connecting' line
        term.options.disableStdin = !canType;
        if (canType) { term.focus(); sendSize(); }
      } else if (m.type === "output") term.write(m.data);
      else if (m.type === "end") {
        term.write(shell ? "\r\n\x1b[2m[shell exited: the session is still running; Reconnect opens a new shell]\x1b[0m\r\n"
          : "\r\n\x1b[2m[session ended]\x1b[0m\r\n");
        if (shell) setEnded(true);
      }
    };
    ws.onclose = (ev) => {
      if (ev.code === 4401) term.write("\r\n\x1b[33m[not signed in]\x1b[0m\r\n");
      if (ev.code === 4404) term.write("\r\n\x1b[33m[no such session]\x1b[0m\r\n");
    };
    const input = term.onData((data) => {
      if (canType && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "input", data }));
    });
    const selected = term.onSelectionChange(() => selection.current?.(term.getSelection()));
    return () => {
      input.dispose();
      sized.dispose();
      selected.dispose();
      resize.disconnect();
      try { ws.close(); } catch { /* already closed */ }
      term.dispose();
    };
  }, [sessionId, generation]);

  return (
    <div>
      <SpaceBetween direction="horizontal" size="s" alignItems="center">
        <Box variant="small" color="text-body-secondary" padding={{ bottom: "xs" }}>{mode}</Box>
        {ended && <Button variant="inline-link" onClick={() => setGeneration((g) => g + 1)}>Reconnect</Button>}
      </SpaceBetween>
      <div ref={box} className="tf-terminal" style={{ height }} />
    </div>
  );
}
