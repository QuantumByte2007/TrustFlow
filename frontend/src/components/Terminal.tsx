import Box from "@cloudscape-design/components/box";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal as XTerm } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { useEffect, useRef, useState } from "react";
import { wsPath } from "../api/client";

/**
 * The session's terminal. Manual mode: the operator types console commands; there is no PTY on the other side,
 * so the browser edits the line and sends it whole on Enter. Agentic mode, or anyone but the operator: read-only,
 * the session's events as they happen. A late viewer gets the session from the start (the server replays it).
 */
export default function Terminal({ sessionId, height = 360 }: { sessionId: string; height?: number }) {
  const box = useRef<HTMLDivElement>(null);
  const [mode, setMode] = useState("connecting…");

  useEffect(() => {
    if (!box.current) return;
    const term = new XTerm({
      convertEol: true, cursorBlink: true, fontSize: 13, scrollback: 5000,
      fontFamily: 'Monaco, Menlo, Consolas, "Courier New", monospace',
      theme: { background: "#0f141a", foreground: "#d5dbdb", cursor: "#89bdee", selectionBackground: "#414d5c" },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(box.current);
    fit.fit();
    term.write("\x1b[2mconnecting to the session's sandbox…\x1b[0m\r\n");
    const resize = new ResizeObserver(() => { try { fit.fit(); } catch { /* not attached */ } });
    resize.observe(box.current);

    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}${wsPath(`/sessions/${encodeURIComponent(sessionId)}/terminal`)}`);
    let canType = false;
    let line = "";
    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.type === "hello") {
        canType = m.canType;
        setMode(m.mode === "agentic" ? "Agentic: read-only, the agent is working"
          : canType ? "Manual: type console commands (help)" : `Manual: read-only, ${m.operator} is typing`);
        term.write("\x1b[1A\x1b[2K");          // replace the 'connecting' line
        term.options.disableStdin = !canType;
        if (canType) term.focus();
      } else if (m.type === "output") term.write(m.data);
      else if (m.type === "end") term.write("\r\n\x1b[2m[session ended]\x1b[0m\r\n");
    };
    ws.onclose = (ev) => {
      if (ev.code === 4401) term.write("\r\n\x1b[33m[not signed in]\x1b[0m\r\n");
      if (ev.code === 4404) term.write("\r\n\x1b[33m[no such session]\x1b[0m\r\n");
    };
    const input = term.onData((data) => {
      if (!canType || ws.readyState !== WebSocket.OPEN) return;
      for (const ch of data) {
        if (ch === "\r") { ws.send(JSON.stringify({ type: "input", data: line + "\n" })); term.write("\r\n"); line = ""; }
        else if (ch === "\x7f" || ch === "\b") { if (line) { line = line.slice(0, -1); term.write("\b \b"); } }
        else if (ch === "\x03") { line = ""; term.write("^C\r\n"); }
        else if (ch >= " ") { line += ch; term.write(ch); }
      }
    });
    return () => {
      input.dispose();
      resize.disconnect();
      try { ws.close(); } catch { /* already closed */ }
      term.dispose();
    };
  }, [sessionId]);

  return (
    <div>
      <Box variant="small" color="text-body-secondary" padding={{ bottom: "xs" }}>{mode}</Box>
      <div ref={box} className="tf-terminal" style={{ height }} />
    </div>
  );
}
