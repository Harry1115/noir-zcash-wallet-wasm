import init, * as bindings from './pkg/zcash_wallet_wasm.js';
const { initThreadPool, WebWallet, WebVotingSession } = bindings;

window.sessionResults = { done: false, results: [] };
const results = window.sessionResults.results;
const assert = (condition, message) => { if (!condition) throw new Error(message); };
async function test(name, run) {
  window.sessionResults.current = name;
  console.log(`Starting: ${name}`);
  try { await run(); results.push({ name, passed: true }); }
  catch (error) { results.push({ name, passed: false, error: String(error) }); }
}
async function errorCode(action, expected) {
  try { await action(); throw new Error('operation unexpectedly succeeded'); }
  catch (error) {
    assert(error instanceof Error, 'not a JavaScript Error');
    assert(error.name === expected, `wrong name: ${error.name}`);
    assert(!error.message.includes('HOST_PRIVATE'), 'private host error leaked');
  }
}
try {
  const exports = await init();
  assert(crossOriginIsolated, 'host must serve COOP/COEP headers');
  assert(exports.memory.buffer instanceof SharedArrayBuffer, 'WASM memory must be shared');
  if (initThreadPool) await initThreadPool(2);
  console.log('WASM initialized');
  await test('Lightwalletd retries an unavailable gRPC-Web trailer on a verified fallback', async () => {
    const primary = 'https://primary.example';
    const backup = 'https://backup.example';
    const wallet = new WebWallet('test', primary, undefined, undefined, undefined, undefined, { fallbackUrls: [backup] });
    const original = window.fetch;
    const frame = (flag, bytes) => new Uint8Array([flag, 0, 0, 0, bytes.length, ...bytes]);
    const trailer = status => frame(0x80, new TextEncoder().encode(`grpc-status: ${status}\r\n`));
    const headers = { 'content-type': 'application/grpc-web+proto' };
    let verified = false;
    window.fetch = async request => {
      const url = new URL(request.url);
      if (url.origin === primary && url.pathname.endsWith('/GetLatestBlock')) {
        return new Response(trailer(14), { headers });
      }
      assert(url.origin === backup, 'unexpected Lightwalletd endpoint');
      if (url.pathname.endsWith('/GetLightdInfo')) {
        verified = true;
        const chainName = frame(0, [0x22, 4, ...new TextEncoder().encode('test')]);
        return new Response(new Blob([chainName, trailer(0)]), { headers });
      }
      assert(verified && url.pathname.endsWith('/GetLatestBlock'), 'unexpected fallback request');
      const blockId = frame(0, [0x08, 42]);
      return new Response(new Blob([blockId, trailer(0)]), { headers });
    };
    try {
      assert(await wallet.get_latest_block() === 42n, 'missing fallback height');
    } finally { window.fetch = original; wallet.free(); }
  });
  if (!WebVotingSession) {
    await test('default wallet initializes Rayon and resolves an async read', async () => {
      const wallet = new WebWallet('test', 'https://example.invalid');
      assert((await wallet.db_to_bytes()).length > 0, 'empty wallet export');
      wallet.free();
    });
  } else {
    await test('async vote tree applies one page and finalizes in the browser runtime', async () => {
      const [leaf, root] = bindings.votingTestTreeFixture();
      const round = '03'.repeat(32);
      const base = 'https://tree.example';
      const prefix = `/shielded-vote/v1/commitment-tree/${round}`;
      const hits = [];
      const original = window.fetch;
      window.fetch = async request => {
        const url = new URL(request.url);
        hits.push(`${url.pathname}${url.search}`);
        assert(request.method === 'GET', 'tree sync must use GET');
        assert(request.credentials === 'omit' && request.redirect === 'error', 'unsafe tree Fetch options');
        const tree = {next_index:1,root,height:1};
        if (url.pathname === `${prefix}/latest`) return new Response(JSON.stringify({tree}));
        if (url.pathname === `${prefix}/leaves`) return new Response(JSON.stringify({
          blocks:[{height:1,start_index:0,leaves:[leaf],root}],next_from_height:0,
        }));
        if (url.pathname === `${prefix}/1`) return new Response(JSON.stringify({tree}));
        return new Response('', {status:404});
      };
      try {
        assert(await bindings.votingTestTreeSync(base), 'tree page/finalization failed');
        assert(JSON.stringify(hits) === JSON.stringify([
          `${prefix}/latest`,`${prefix}/leaves?from_height=0&to_height=1`,`${prefix}/1`,
        ]), `unexpected tree request trace: ${JSON.stringify(hits)}`);
      } finally { window.fetch = original; }
    });
  await test('owned proof execution on the initialized global pool and sequential executor', async () => {
    assert(await bindings.votingTestProofExecutor(), 'executor result or worker mismatch');
  });
  await test('browser PIR binds actual root metadata and uses supported clocks through private request generation', async () => {
    const original = window.fetch;
    const layout = {pir_depth:19,tier0_layers:11,tier1_layers:8,poly_len:2048};
    const root = {zcash_network:'test',nullifier_pool:'ironwood',dataset_version:2,circuit_root:'00'.repeat(32),pir_root:'00'.repeat(32),num_ranges:1,pir_layout:layout,pir_depth:19,tier1_rows:2048,tier1_row_bytes:24576,height:100};
    let hits = [];
    window.fetch = async request => {
      const path = new URL(request.url).pathname;
      hits.push(path);
      assert(request.credentials === 'omit' && request.redirect === 'error', 'unsafe Fetch options');
      if (path === '/root') return new Response(JSON.stringify(root));
      if (path === '/tier0') return new Response(new Uint8Array(2047 * 32 + 2048 * 64));
      if (path === '/params/tier1') return new Response(JSON.stringify({num_items:2048,item_size_bits:24576*8,poly_len:2048}));
      assert(request.method === 'POST' && (await request.arrayBuffer()).byteLength > 0, 'missing encoded private query');
      return new Response(new Uint8Array([0]), {status:200});
    };
    try {
      for (const [field,value] of [['zcash_network','main'],['nullifier_pool','orchard'],['dataset_version',1],['pir_layout',{...layout,poly_len:4096}],['circuit_root','01'.repeat(32)],['height',101]]) {
        const saved=root[field]; root[field]=value; hits=[];
        await errorCode(()=>bindings.votingTestPir('https://pir.example',false),'PIR_SNAPSHOT_MISMATCH');
        assert(JSON.stringify(hits) === '["/root"]', 'mismatch reached data or query endpoint');
        root[field]=saved;
      }
      hits=[];
      assert(await bindings.votingTestPir('https://pir.example',true), 'malformed proof response accepted');
      assert(hits.includes('/tier1/query'), 'private request path was not exercised');
    } finally { window.fetch=original; }
  });
  await test('PIR query fallback is ordered, independently bound, and cannot mask corruption', async () => {
    const original = window.fetch;
    const layout = {pir_depth:19,tier0_layers:11,tier1_layers:8,poly_len:2048};
    const root = {zcash_network:'test',nullifier_pool:'ironwood',dataset_version:2,circuit_root:'00'.repeat(32),pir_root:'00'.repeat(32),num_ranges:1,pir_layout:layout,pir_depth:19,tier1_rows:2048,tier1_row_bytes:24576,height:100};
    try {
      for (const mode of ['transport','status','all-fail','identity','malformed','oversized','mixed']) {
        const hits = [];
        const queryCounts = new Map();
        window.fetch = async request => {
          const {hostname, pathname} = new URL(request.url);
          hits.push(`${hostname}${pathname}`);
          assert(request.credentials === 'omit' && request.redirect === 'error', 'unsafe fallback Fetch options');
          if (pathname === '/root') return new Response(JSON.stringify(mode === 'identity' && hostname === 'second.example' ? {...root,height:101} : root));
          if (pathname === '/tier0') return new Response(new Uint8Array(2047 * 32 + 2048 * 64));
          if (pathname === '/params/tier1') return new Response(JSON.stringify({num_items:2048,item_size_bits:24576*8,poly_len:2048}));
          for (const path of ['/root','/tier0','/params/tier1']) assert(hits.includes(`${hostname}${path}`), 'private query before endpoint handshake');
          assert(request.method === 'POST' && (await request.arrayBuffer()).byteLength > 0, 'missing encoded fallback query');
          const count = (queryCounts.get(hostname) || 0) + 1;
          queryCounts.set(hostname, count);
          if (hostname === 'first.example') {
            if (mode === 'transport') throw new TypeError('unavailable');
            if (mode === 'oversized') return new Response('', {headers:{'Content-Length':String(64*1024*1024+1)}});
            if (mode === 'malformed' || (mode === 'mixed' && count === 2)) return new Response(new Uint8Array([0]));
            return new Response('server diagnostic must not escape', {status:503});
          }
          return mode === 'all-fail' ? new Response('', {status:502}) : new Response(new Uint8Array([0]));
        };
        await errorCode(()=>bindings.votingTestPirFallback(['https://first.example','https://second.example'],false), 'PIR_SNAPSHOT_MISMATCH');
        assert(queryCounts.get('first.example') === 2, 'first query batch not completed');
        const stopAtFirst = ['malformed','oversized','mixed'].includes(mode);
        assert(hits.includes('second.example/root') !== stopAtFirst, 'incorrect protocol failure fallback');
        if (mode === 'identity') {
          assert(!hits.includes('second.example/tier0') && !queryCounts.has('second.example'), 'identity mismatch reached private query');
        } else if (!stopAtFirst) {
          assert(queryCounts.get('second.example') === 2, 'validated replacement not queried');
        }
        const replacement = hits.indexOf('second.example/root');
        if (replacement >= 0) assert(hits.slice(replacement).every(hit=>hit.startsWith('second.example/')), 'endpoint order changed');
      }
    } finally { window.fetch = original; }
  });
  await test('PIR public assets complete and permanent errors dominate in either response order', async () => {
    const original = window.fetch;
    const layout = {pir_depth:19,tier0_layers:11,tier1_layers:8,poly_len:2048};
    const root = {zcash_network:'test',nullifier_pool:'ironwood',dataset_version:2,circuit_root:'00'.repeat(32),pir_root:'00'.repeat(32),num_ranges:1,pir_layout:layout,pir_depth:19,tier1_rows:2048,tier1_row_bytes:24576,height:100};
    const paths = ['/tier0','/params/tier1'];
    const valid = index => index === 0 ? new Uint8Array(2047*32+2048*64) : JSON.stringify({num_items:2048,item_size_bits:24576*8,poly_len:2048});
    const cases = [['valid','valid'],['unavailable','unavailable'],['valid','unavailable'],['unavailable','valid']];
    for (const permanent of ['malformed','oversized','protocol']) cases.push([permanent,'unavailable'],['unavailable',permanent]);
    try {
      for (const outcomes of cases) for (const slow of [0,1]) {
        const completed = [], roots = [];
        window.fetch = async request => {
          const {hostname,pathname} = new URL(request.url);
          assert(request.method === 'GET', 'asset handshake dispatched private query');
          if (pathname === '/root') { roots.push(hostname); return new Response(JSON.stringify(root)); }
          const index = paths.indexOf(pathname);
          assert(index >= 0, 'unexpected public path');
          if (hostname === 'second.example') return new Response(valid(index));
          if (index === slow) await new Promise(resolve=>setTimeout(resolve,10));
          completed.push(index);
          switch (outcomes[index]) {
            case 'unavailable': return new Response('diagnostic must not escape',{status:503});
            case 'malformed': return new Response(new Uint8Array([0]));
            case 'oversized': return new Response('',{headers:{'Content-Length':String(64*1024*1024+1)}});
            case 'protocol': {
              if (index === 1) return new Response(JSON.stringify({num_items:0,item_size_bits:24576*8,poly_len:2048}));
              const bytes=valid(index); bytes[0]=1; return new Response(bytes);
            }
            default: return new Response(valid(index));
          }
        };
        const permanent = outcomes.some(value=>!['valid','unavailable'].includes(value));
        const connect=()=>bindings.votingTestPirFallback(['https://first.example','https://second.example'],true);
        if (permanent) await errorCode(connect,'PIR_SNAPSHOT_MISMATCH');
        else assert(await connect(), 'valid public fallback failed');
        assert(JSON.stringify(completed)===JSON.stringify([1-slow,slow]), 'did not complete both public loads');
        assert(roots.length === (permanent || outcomes.every(value=>value==='valid') ? 1 : 2), 'masked permanent public asset failure');
      }
    } finally { window.fetch=original; }
  });
  const bytes = async name => new Uint8Array(await (await fetch(`fixtures/${name}`)).arrayBuffer());
  const metadata = await (await fetch('fixtures/metadata.json')).json();
  const walletBytes = await bytes('wallet.bin');
  const mainnetWalletBytes = await bytes('mainnet-wallet.bin');
  const votingBytes = await bytes('voting.bin');
  const corruptDelegationBytes = await Promise.all(['delegation-mixed-corrupt.bin', 'delegation-confirmed-corrupt.bin'].map(bytes));
  console.log('Constructing synthetic wallet');
  const wallet = new WebWallet('test', 'https://example.invalid', walletBytes);
  console.log('Synthetic wallet constructed');
  const session = (callback, restored = votingBytes) => new WebVotingSession(wallet, metadata.accountId, restored, callback);
  await test('delegation consumes USK once and rejects identity before any Fetch', async () => {
    const original=window.fetch;
    let requests=0;
    window.fetch=()=>{requests++;throw new Error('HOST_PRIVATE');};
    const s=session(()=>{throw new Error('unexpected checkpoint');});
    try {
      for (const [index, fingerprintSeed] of [[0,18],[1,17]]) {
        const key=new bindings.UnifiedSpendingKey('test',new Uint8Array(32).fill(17),index);
        const fingerprint=new bindings.SeedFingerprint(new Uint8Array(32).fill(fingerprintSeed));
        await errorCode(()=>s.submitDelegation(metadata.roundId,key,fingerprint),'RECOVERY_CONFLICT');
        let consumed=false;
        try {key.to_unified_full_viewing_key();} catch (_) {consumed=true;}
        assert(consumed,'USK wrapper was not consumed');
      }
      assert(requests===0,'identity mismatch dispatched HTTP');
    } finally {window.fetch=original;s.free();}
  });
  await test('restored confirmed delegation corruption blocks discovery and dispatch globally', async () => {
    const original = window.fetch;
    let requests = 0;
    let checkpoints = 0;
    window.fetch = () => { requests++; throw new Error('unexpected network'); };
    try {
      for (const restored of corruptDelegationBytes) {
        const s = session(() => { checkpoints++; }, restored);
        try {
          const key = new bindings.UnifiedSpendingKey('test', new Uint8Array(32).fill(17), 0);
          const fingerprint = new bindings.SeedFingerprint(new Uint8Array(32).fill(17));
          await errorCode(() => s.submitDelegation(metadata.roundId, key, fingerprint), 'RECOVERY_CONFLICT');
          assert(requests === 0, 'corrupt confirmed state dispatched HTTP');
          assert(checkpoints === 0, 'corrupt confirmed state checkpointed');
        } finally { s.free(); }
      }
    } finally { window.fetch = original; }
  });
  await test('synchronous constructor and exact hashed storage key', () => {
    let calls = 0;
    const s = session(() => { calls++; });
    assert(!(s instanceof Promise), 'constructor was asynchronous');
    assert(s.storageKey === metadata.storageKey, 'storage key mismatch');
    assert(/^zcash-voting:testnet:[a-f0-9]{64}$/.test(s.storageKey), 'unsafe storage key');
    assert(calls === 0, 'constructor checkpointed');
    s.free();
  });
  await test('account, network, owner and corrupt snapshot errors are safe', async () => {
    await errorCode(() => new WebVotingSession(wallet, 999, undefined, () => {}), 'NOT_ELIGIBLE');
    const main = new WebWallet('main', 'https://example.invalid');
    await errorCode(() => new WebVotingSession(main, 0, undefined, () => {}), 'NOT_ELIGIBLE');
    const other = new WebWallet('test','https://example.invalid',await bytes('other-wallet.bin'));
    await errorCode(() => new WebVotingSession(other,metadata.accountId,votingBytes,()=>{}),'RECOVERY_CONFLICT');
    await errorCode(() => session(()=>{},new Uint8Array([1,2,3])),'RECOVERY_CONFLICT');
    main.free(); other.free();
  });
  await test('mainnet session exports, reopens, and rejects foreign-network state', async () => {
    const main = new WebWallet('main', 'https://example.invalid', mainnetWalletBytes);
    const fresh = new WebVotingSession(main, metadata.mainnetAccountId, undefined, () => {});
    assert(/^zcash-voting:mainnet:[a-f0-9]{64}$/.test(fresh.storageKey), 'unsafe mainnet storage key');
    const exported = fresh.exportState();
    const reopened = new WebVotingSession(main, metadata.mainnetAccountId, exported, () => {});
    assert(reopened.storageKey === fresh.storageKey, 'mainnet storage key changed after reopen');
    assert(reopened.exportState()[0] === 83, 'mainnet state did not reopen as SQLite');
    await errorCode(
      () => new WebVotingSession(main, metadata.mainnetAccountId, votingBytes, () => {}),
      'RECOVERY_CONFLICT',
    );
    await errorCode(
      () => new WebVotingSession(wallet, metadata.accountId, exported, () => {}),
      'RECOVERY_CONFLICT',
    );
    reopened.free(); fresh.free(); main.free();
  });
  await test('exportState owns an independent byte copy', () => {
    const s = session(()=>{});
    const first = s.exportState();
    const second = s.exportState();
    first.fill(0);
    assert(second[0] === 83 && s.exportState()[0] === 83, 'export aliases database');
    s.free();
  });
  await test('roundStatus exposes only the stable camelCase progress DTO', async () => {
    const s = session(()=>{});
    const status = await s.roundStatus(metadata.roundId);
    assert(JSON.stringify(Object.keys(status).sort()) === JSON.stringify([
      'roundId','phase','completedBundles','totalBundles','confirmedVotes','totalVotes',
      'confirmedHelpers','requiredHelpers','nextAction',
    ].sort()),'unexpected status fields');
    assert(status.roundId === metadata.roundId && status.phase === 'expired', 'durable status mismatch');
    s.free();
  });
  for (const kind of ['throw', 'reject', 'value', 'resolve', 'thenable', 'thenable-reject', 'then-getter-throw']) {
    await test(`checkpoint ${kind} uses copied bytes and BigInt revisions`, async () => {
      const revisions = [];
      const snapshots = [];
      const s = session((snapshot, revision) => {
        assert(snapshot instanceof Uint8Array && snapshot[0] === 83, 'invalid SQLite bytes');
        assert(typeof revision === 'bigint','revision is not BigInt');
        revisions.push(revision); snapshots.push(snapshot);
        snapshot.fill(0);
        if (kind === 'throw') throw new Error('HOST_PRIVATE');
        if (kind === 'reject') return Promise.reject(new Error('HOST_PRIVATE'));
        if (kind === 'resolve') return Promise.resolve();
        if (kind === 'thenable') return { then(resolve) { resolve(); } };
        if (kind === 'thenable-reject') return { then(_, reject) { reject(new Error('HOST_PRIVATE')); } };
        if (kind === 'then-getter-throw') return { get then() { throw new Error('HOST_PRIVATE'); } };
        return 7;
      });
      for (let i=0;i<2;i++) {
        if (['throw','reject','thenable-reject','then-getter-throw'].includes(kind)) await errorCode(()=>s.clearRound(metadata.roundId),'PERSISTENCE_FAILED');
        else await s.clearRound(metadata.roundId);
      }
      assert(revisions[0] === 1n && revisions[1] === 2n,'revision reused or did not start at one');
      assert(snapshots[0].buffer !== snapshots[1].buffer,'checkpoint buffers alias');
      assert(s.exportState()[0] === 83,'callback mutated SQLite');
      await errorCode(()=>s.roundStatus(metadata.roundId),'ROUND_UNAUTHENTICATED');
      s.free();
    });
  }
  await test('pending checkpoint rejects second mutation but allows status and export', async () => {
    let resolve;
    let calls = 0;
    const s = session(() => { calls++; return new Promise(done => { resolve = done; }); });
    const clearing = s.clearRound(metadata.roundId);
    await new Promise(done=>setTimeout(done,0));
    await errorCode(()=>s.clearRound(metadata.roundId),'OPERATION_IN_PROGRESS');
    assert(s.exportState()[0] === 83,'export unavailable during mutation');
    await errorCode(()=>s.roundStatus(metadata.roundId),'ROUND_UNAUTHENTICATED');
    assert(calls === 1,'overlap invoked checkpoint');
    resolve(); await clearing;
    s.free();
  });
  await test('invalid and unknown round IDs fail closed without Fetch', async () => {
    let fetched = false;
    const original = window.fetch;
    window.fetch = () => { fetched=true; throw new Error('HOST_PRIVATE'); };
    const s = session(()=>{});
    try {
      await errorCode(()=>s.checkEligibility(metadata.roundId),'ROUND_UNAUTHENTICATED');
      await errorCode(()=>s.prepareRound(metadata.roundId),'ROUND_UNAUTHENTICATED');
      await errorCode(()=>s.clearRound('bad round id'),'ROUND_UNAUTHENTICATED');
      assert(!fetched,'untrusted round reached network');
    } finally { window.fetch=original; s.free(); }
  });
  wallet.free();
  await test('transparent recovery request timing works in the browser', async () => {
    assert(bindings.walletTestRequestTiming(), 'wrong immediate, past or future request timing');
  });
  }
} catch (error) { results.push({name:'harness',passed:false,error:String(error)}); }
window.sessionResults.done = true;
