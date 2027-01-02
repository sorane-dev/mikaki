declare module '*.mjs' {
  import { WorkerEntrypoint } from 'cloudflare:workers';
  class RustOp extends WorkerEntrypoint<Env> {
    fetch(request: Request): Promise<Response>;
  }
  export default RustOp;
}
declare module '*.txt' {
  const value: string;
  export default value;
}
declare module '*.html' {
  const value: string;
  export default value;
}
declare module '*.bin' {
  const value: ArrayBuffer;
  export default value;
}
