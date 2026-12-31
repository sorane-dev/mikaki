/** Guard that retired Work copy bindings stay absent while the Phase 4c checkpoint remains enrolled. */
import assert from 'node:assert/strict';
import { PRODUCTION_WORK_TARGET } from './production-work-adoption.ts';

export const CLOSED_OP_COPY_VARS = [
  'WORK_COPY_EXECUTION_ENABLED',
  'WORK_EFFECT_STORE_ENABLED',
  'WORK_MINT_STORE_ENABLED',
  'WORK_GIT_STORE_ENABLED',
  'WORK_GIT_EXECUTION_ENABLED',
  'WORK_PREPARATION_VERIFY_ENABLED',
] as const;

type Service = { binding: string; service: string; entrypoint?: string };
type Config = { vars: Record<string, string>; services?: Service[] };

const checkpoint = {
  binding: 'WORK_AUTHORITY_CHECKPOINT',
  service: PRODUCTION_WORK_TARGET.checkpoint,
  entrypoint: 'WorkCheckpointService',
};

/** Only the enrolled checkpoint edge may remain until Phase 4c decommissioning. */
export function assertClosedProductionCopyGraph(config: Config) {
  const selected = config.vars.WORK_COPY_BINDINGS_STAGED;
  assert.ok(
    selected === undefined || selected === 'false',
    'Retired Work copy bindings must not be staged',
  );
  assert.equal(
    config.vars.WORK_COPY_ACTIVATION_PROFILE,
    'closed',
    'Ordinary copy activation profile must remain closed',
  );
  assert.equal(
    config.vars.WORK_COPY_ACTIVATION_DISCLOSURE_DIGEST,
    undefined,
    'Ordinary promotion must not retain a productive disclosure selector',
  );
  for (const name of CLOSED_OP_COPY_VARS) {
    assert.ok(
      config.vars[name] === undefined || config.vars[name] === 'false',
      'Retired copy gates must remain disabled',
    );
  }
  const expected: Service[] = config.vars.WORK_SCHEMA_ENABLED === 'true' ? [checkpoint] : [];
  const sort = (services: Service[]) =>
    [...services].sort((a, b) => a.binding.localeCompare(b.binding));
  assert.deepEqual(
    sort(config.services?.filter(({ binding }) => binding.startsWith('WORK_')) ?? []),
    sort(expected),
    'Production Work named capability graph differs from the closed selection',
  );
  return false;
}

/** Ordinary CI must not replace an operator's active copy/cleanup configuration. */
export async function closedCopyDeployment(get: (path: string) => Promise<unknown>, path: string) {
  const active = async () => {
    const envelope = (await get(path + '/deployments?page=1&per_page=1')) as {
      result: {
        deployments: { strategy: string; versions: { version_id: string; percentage: number }[] }[];
      };
    };
    const deployments = envelope.result.deployments;
    assert.equal(deployments.length, 1, 'Unambiguous current OP deployment required');
    assert.equal(deployments[0]!.strategy, 'percentage');
    const versions = deployments[0]!.versions;
    assert.equal(versions.length, 1, 'Single current OP version required');
    assert.equal(versions[0]!.percentage, 100);
    assert.match(versions[0]!.version_id, /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
    return versions[0]!.version_id;
  };
  const id = await active();
  const envelope = (await get(path + '/versions/' + id)) as {
    result: {
      id: string;
      resources: { bindings: { type: string; name: string; text?: string }[] };
    };
  };
  assert.equal(envelope.result.id, id);
  const bindings = envelope.result.resources.bindings;
  assert.ok(Array.isArray(bindings) && bindings.length <= 128);
  assert.equal(new Set(bindings.map((b) => b.name)).size, bindings.length);
  for (const name of CLOSED_OP_COPY_VARS) {
    const binding = bindings.find((b) => b.name === name);
    assert.ok(
      !binding || (binding.type === 'plain_text' && binding.text === 'false'),
      'Active Work copy requires separate reviewed deactivation',
    );
  }
  const profile = bindings.find((b) => b.name === 'WORK_COPY_ACTIVATION_PROFILE');
  assert.ok(
    !profile || (profile.type === 'plain_text' && profile.text === 'closed'),
    'Active Work copy requires separate reviewed deactivation',
  );
  assert.ok(
    !bindings.some((b) => b.name === 'WORK_COPY_ACTIVATION_DISCLOSURE_DIGEST'),
    'Active Work copy requires separate reviewed deactivation',
  );
  assert.equal(await active(), id, 'Active OP version changed during preflight');
  return id;
}
