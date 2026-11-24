/** Bounded tail of a child's output, for diagnostics without unbounded memory. */
export class OutputTail {
  private chunks: string[] = [];
  private bytes = 0;

  constructor(private readonly maxBytes = 64 * 1024) {}

  push(chunk: string): void {
    if (chunk === "") return;
    this.chunks.push(chunk);
    this.bytes += chunk.length;
    while (this.bytes > this.maxBytes && this.chunks.length > 1) {
      const removed = this.chunks.shift();
      this.bytes -= removed?.length ?? 0;
    }
  }

  text(): string {
    return this.chunks.join("");
  }
}

/** Drains a child stream from the moment of spawn; nothing is buffered by the OS. */
export async function drainStream(
  stream: ReadableStream<Uint8Array> | undefined,
  sink: (text: string) => void,
): Promise<void> {
  if (!stream) return;
  const decoder = new TextDecoder();
  const reader = stream.getReader();

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      sink(decoder.decode(value, { stream: true }));
    }
    sink(decoder.decode());
  } catch {
    // The stream is cancelled when the child is killed; diagnostics are gone.
  }
}

/** Splits a growing text buffer into complete lines. */
export class LineSplitter {
  private buffer = "";

  push(chunk: string): string[] {
    this.buffer += chunk;
    const lines: string[] = [];
    let newline = this.buffer.indexOf("\n");
    while (newline !== -1) {
      const line = this.buffer.slice(0, newline).trim();
      if (line !== "") lines.push(line);
      this.buffer = this.buffer.slice(newline + 1);
      newline = this.buffer.indexOf("\n");
    }
    return lines;
  }
}
