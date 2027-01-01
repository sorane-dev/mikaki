<script lang="ts">
  import { onMount } from 'svelte';
  import type { Locale } from './paraglide/runtime.js';
  import type { OwnerVaultController } from './vault-owner-controller.ts';
  let {
    locale,
    owner,
    onbusy = () => {},
  }: {
    locale: Locale;
    owner?: OwnerVaultController;
    onbusy?: (value: boolean) => void;
  } = $props();
  type Status = {
    email: null | { email: string };
    clients: { client_id: string; released: number }[];
  };
  let available = $state(false),
    busy = $state(false),
    status = $state<Status | null>(null);
  let address = $state(''),
    code = $state(''),
    message = $state('');
  const ja = $derived(locale === 'ja');
  const abort = new AbortController();
  function parseStatus(value: unknown): Status {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('status');
    const obj = value as Record<string, unknown>;
    const rawEmail = obj['email'];
    let email: Status['email'] = null;
    if (rawEmail !== null) {
      if (
        !rawEmail ||
        typeof rawEmail !== 'object' ||
        Array.isArray(rawEmail) ||
        typeof (rawEmail as Record<string, unknown>)['email'] !== 'string'
      )
        throw new Error('status');
      email = { email: (rawEmail as Record<string, unknown>)['email'] as string };
    }
    const rawClients = obj['clients'];
    if (!Array.isArray(rawClients)) throw new Error('status');
    const clients = rawClients.map((entry) => {
      if (
        !entry ||
        typeof entry !== 'object' ||
        Array.isArray(entry) ||
        typeof (entry as Record<string, unknown>)['client_id'] !== 'string' ||
        typeof (entry as Record<string, unknown>)['released'] !== 'number'
      )
        throw new Error('status');
      return {
        client_id: (entry as Record<string, unknown>)['client_id'] as string,
        released: (entry as Record<string, unknown>)['released'] as number,
      };
    });
    return { email, clients };
  }
  function clearSensitive() {
    status = null;
    address = '';
    code = '';
    message = '';
  }
  function requestSignal(): AbortSignal {
    return owner ? AbortSignal.any([abort.signal, owner.scope.signal]) : abort.signal;
  }
  async function scopedFetch(path: string, init: RequestInit): Promise<Response> {
    const options: RequestInit = {
      ...init,
      credentials: 'same-origin',
      cache: 'no-store',
      signal: requestSignal(),
    };
    return owner ? owner.scope.request(path, options) : fetch(path, options);
  }
  async function refresh() {
    const token = owner?.checkpoint();
    const response = await scopedFetch('/account/email', {});
    if (token !== undefined) owner?.assertCurrent(token);
    if (response.status === 404) {
      available = false;
      return;
    }
    if (!response.ok) throw new Error('status');
    status = parseStatus(await response.json());
    available = true;
  }
  async function post(path: string, body: object) {
    const token = owner?.checkpoint();
    if (owner) {
      await owner.verifyAuthority();
      owner.assertCurrent(token!);
    }
    const response = await scopedFetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (token !== undefined) owner?.assertCurrent(token);
    if (!response.ok) throw new Error('request');
  }
  async function run(action: () => Promise<void>, success: string, clearCodeOnError = false) {
    if (busy) return;
    busy = true;
    onbusy(true);
    message = '';
    try {
      await action();
      await refresh();
      message = success;
    } catch {
      if (clearCodeOnError) code = '';
      if (!abort.signal.aborted && !owner?.scope.signal.aborted)
        message = ja
          ? '処理を確認できませんでした。状態を確認して再試行してください。'
          : 'Could not confirm the result. Check the state and try again.';
    } finally {
      busy = false;
      onbusy(false);
    }
  }
  onMount(() => {
    const onScopeAbort = () => clearSensitive();
    const onVisibility = () => {
      if (document.hidden) code = '';
    };
    owner?.scope.signal.addEventListener('abort', onScopeAbort, { once: true });
    document.addEventListener('visibilitychange', onVisibility);
    void refresh().catch(() => {
      available = false;
    });
    return () => {
      owner?.scope.signal.removeEventListener('abort', onScopeAbort);
      document.removeEventListener('visibilitychange', onVisibility);
      abort.abort();
      clearSensitive();
    };
  });
</script>

{#if available && status}
  <details id="owner-email">
    <summary>{ja ? 'メールアドレスと連携先' : 'Email and connected apps'}</summary>
    <p>
      {ja
        ? '確認済みのメールは mikaki に保存され、許可した連携先にだけ提供されます。'
        : 'Mikaki stores your verified email and shares it only with apps you approve.'}
    </p>
    <p>
      {ja
        ? '提供を停止しても、連携先の既存セッションは残る場合があります。'
        : 'Existing app sessions may remain active after sharing stops.'}
    </p>
    <p>{ja ? '確認済み' : 'Verified'}: {status.email?.email ?? (ja ? '未登録' : 'None')}</p>
    {#if status.email}
      <button
        type="button"
        disabled={busy}
        onclick={() => {
          if (
            confirm(
              ja
                ? '確認済みメールを削除し、連携先への提供を停止しますか？'
                : 'Remove the verified email and stop sharing it with apps?',
            )
          )
            void run(
              () => post('/account/email/remove', {}),
              ja ? 'メールを削除しました。' : 'Email removed.',
            );
        }}
      >
        {ja ? '確認済みメールを削除' : 'Remove verified email'}
      </button>
    {/if}
    <form
      onsubmit={(event) => {
        event.preventDefault();
        void run(
          () => post('/account/email/start', { email: address }),
          ja
            ? '確認コードの送信を受け付けました。メールを確認してください。'
            : 'The confirmation email was accepted for sending. Check your inbox.',
        );
      }}
    >
      <label for="owner-email-address">{ja ? 'メールアドレス' : 'Email address'}</label>
      <input
        id="owner-email-address"
        type="email"
        autocomplete="email"
        bind:value={address}
        maxlength="254"
        required
        disabled={busy}
      />
      <button type="submit" disabled={busy}>
        {ja ? '確認コードを送る' : 'Send confirmation code'}
      </button>
    </form>
    <form
      onsubmit={(event) => {
        event.preventDefault();
        void run(
          async () => {
            await post('/account/email/confirm', { token: code });
            code = '';
            address = '';
          },
          ja ? 'メールを確認しました。' : 'Email verified.',
          true,
        );
      }}
    >
      <label for="owner-email-code">{ja ? '確認コード' : 'Confirmation code'}</label>
      <input
        id="owner-email-code"
        type="text"
        autocomplete="one-time-code"
        bind:value={code}
        maxlength="43"
        required
        disabled={busy}
      />
      <button type="submit" disabled={busy}>{ja ? '確認する' : 'Verify'}</button>
    </form>
    {#each status.clients as client (client.client_id)}
      <p>
        {client.client_id}: {client.released
          ? ja
            ? '提供中'
            : 'Sharing'
          : ja
            ? '提供しない'
            : 'Not sharing'}
        <button
          type="button"
          disabled={busy || !status.email}
          onclick={() =>
            void run(
              () =>
                post('/account/email/release', {
                  client_id: client.client_id,
                  action: client.released ? 'revoke' : 'grant',
                }),
              ja ? '連携先の設定を更新しました。' : 'App sharing updated.',
            )}
        >
          {client.released
            ? ja
              ? '提供を取り消す'
              : 'Stop sharing'
            : ja
              ? '提供を許可'
              : 'Allow sharing'}
        </button>
      </p>
    {/each}
    <p role="status" aria-live="polite">{message}</p>
  </details>
{/if}
