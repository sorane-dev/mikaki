/** Only the separate named facade supplies the OP's own Env to raw Wasm glue. */
import { WorkerEntrypoint } from 'cloudflare:workers';
type RustOp = new (
  context: ExecutionContext,
  env: Env,
) => WorkerEntrypoint<Env> & {
  fetch(request: Request): Response | Promise<Response>;
  scheduled?(controller: ScheduledController): void | Promise<void>;
  queue?(batch: MessageBatch<unknown>): void | Promise<void>;
  administer_op_authority(request: Request, env: Env): Promise<Response>;
};
function denied() {
  return Promise.resolve(Response.json({ error: 'not_found' }, { status: 404 }));
}
// Use composition over WorkerEntrypoint so new raw Wasm exports on Op are never
// inherited onto narrow service facades or the public default entrypoint.
export function authorityFacades(Op: RustOp) {
  class Closed extends WorkerEntrypoint<Env> {
    protected op() {
      return new Op(this.ctx, this.env);
    }
    administer_op_authority(): Promise<Response> {
      return denied();
    }
  }
  class Admin extends Closed {
    fetch(request: Request): Promise<Response> {
      return this.op().administer_op_authority(request, this.env);
    }
  }
  class Public extends Closed {
    fetch(request: Request): Promise<Response> {
      return Promise.resolve(this.op().fetch(request));
    }
    scheduled(controller: ScheduledController): Promise<void> {
      const target = this.op();
      if (!target.scheduled) return Promise.resolve();
      return Promise.resolve(target.scheduled(controller));
    }
    queue(batch: MessageBatch<unknown>): Promise<void> {
      const target = this.op();
      if (!target.queue) return Promise.resolve();
      return Promise.resolve(target.queue(batch));
    }
  }
  return { Admin, Public };
}
