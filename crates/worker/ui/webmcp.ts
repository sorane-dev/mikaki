// Native WebMCP only. Unsupported browsers keep the ordinary UI.
export type WebMcpTool = {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    untrustedContentHint?: boolean;
    consequentialHint?: boolean;
  };
  execute: (input: unknown, options: { signal: AbortSignal }) => Promise<unknown>;
};
export type WebMcpContext = {
  registerTool: (tool: WebMcpTool, options: { signal: AbortSignal }) => Promise<void> | void;
};
export class WebMcpFailure extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}
export function webMcpContext(document: Document): WebMcpContext | null {
  const context = (document as Document & { modelContext?: WebMcpContext }).modelContext;
  return context && typeof context.registerTool === 'function' ? context : null;
}
export async function registerWebMcpTools(
  context: WebMcpContext,
  tools: WebMcpTool[],
  signal: AbortSignal,
  activity: (name: string, phase: 'running' | 'complete' | 'failed') => void = () => {},
): Promise<void> {
  signal.throwIfAborted();
  let running = false;
  let calls = 0;
  let consecutiveErrors = 0;
  let killed = false;
  const maxCalls = 200;
  const maxConsecutiveErrors = 10;
  for (const tool of tools) {
    await context.registerTool(
      {
        ...tool,
        execute: async (input, options) => {
          if (killed) return { ok: false, error: 'budget_exceeded' };
          if (running) return { ok: false, error: 'busy' };
          calls += 1;
          if (calls > maxCalls) {
            killed = true;
            return { ok: false, error: 'budget_exceeded' };
          }
          running = true;
          let execution: AbortSignal = signal;
          try {
            execution = options?.signal ? AbortSignal.any([signal, options.signal]) : signal;
            execution.throwIfAborted();
            activity(tool.name, 'running');
            const result = await tool.execute(input, { signal: execution });
            execution.throwIfAborted();
            consecutiveErrors = 0;
            activity(tool.name, 'complete');
            return { ok: true, result };
          } catch (error) {
            consecutiveErrors += 1;
            if (consecutiveErrors >= maxConsecutiveErrors) killed = true;
            if (!signal.aborted) activity(tool.name, 'failed');
            return {
              ok: false,
              error: execution.aborted
                ? 'cancelled'
                : error instanceof WebMcpFailure
                  ? error.code
                  : 'unavailable',
            };
          } finally {
            running = false;
          }
        },
      },
      { signal },
    );
    signal.throwIfAborted();
  }
}
