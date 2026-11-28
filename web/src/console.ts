import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";

const encoder = new TextEncoder();

// One terminal bound to one console WebSocket. Keystrokes and output travel
// as binary frames; resizes travel as a JSON text frame (see docs/API.md).
export class ConsoleSession {
  private readonly term: Terminal;
  private readonly fit = new FitAddon();
  private readonly ws: WebSocket;
  private readonly observer: ResizeObserver;
  private closedByUs = false;
  ended = false;

  constructor(
    ticket: string,
    private readonly host: HTMLElement,
    private readonly onEnded: (byUser: boolean) => void,
  ) {
    this.term = new Terminal({
      fontFamily: '"JetBrains Mono Variable", ui-monospace, monospace',
      fontSize: 14,
      cursorBlink: true,
      scrollback: 5000,
      theme: { background: "#0a1330", foreground: "#dfe6f3", cursor: "#80d6f6", selectionBackground: "#2a3d78" },
    });
    this.term.loadAddon(this.fit);
    this.term.open(host);

    const scheme = location.protocol === "https:" ? "wss" : "ws";
    this.ws = new WebSocket(`${scheme}://${location.host}/console/${encodeURIComponent(ticket)}`);
    this.ws.binaryType = "arraybuffer";
    this.ws.onopen = () => this.sendSize();
    this.ws.onmessage = (ev) => {
      this.term.write(typeof ev.data === "string" ? ev.data : new Uint8Array(ev.data as ArrayBuffer));
    };
    this.ws.onclose = () => this.finish();
    this.ws.onerror = () => this.term.write("\r\n\x1b[31mCould not reach the console.\x1b[0m\r\n");

    this.term.onData((d) => {
      if (this.ws.readyState === WebSocket.OPEN) this.ws.send(encoder.encode(d));
    });
    this.term.onResize(() => this.sendSize());
    this.observer = new ResizeObserver(() => this.refit());
    this.observer.observe(host);
  }

  private sendSize(): void {
    if (this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(JSON.stringify({ type: "resize", cols: this.term.cols, rows: this.term.rows }));
  }

  // The pane is hidden while another tab is active; fitting a hidden element
  // yields a 0x0 terminal, so only fit when it has a size.
  refit(): void {
    if (this.host.offsetWidth > 0 && this.host.offsetHeight > 0) this.fit.fit();
  }

  focus(): void {
    this.refit();
    this.term.focus();
  }

  private finish(): void {
    if (this.ended) return;
    this.ended = true;
    if (!this.closedByUs) this.term.write("\r\n\x1b[2m[Console closed]\x1b[0m\r\n");
    this.onEnded(this.closedByUs);
  }

  // Closing the socket makes the backend stop the process and revoke the lease.
  close(): void {
    this.closedByUs = true;
    this.ws.close();
    this.observer.disconnect();
    this.term.dispose();
    this.finish();
  }

  notice(text: string): void {
    this.term.write(`\r\n\x1b[33m${text}\x1b[0m\r\n`);
  }
}
