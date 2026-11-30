// 互通测试:浏览器扩展的真实代码(Coordinator、消息层、UR)⇄ noir-core(手机端,iOS 实际调用的那一层)。
// 用法:  cd noir-core && cargo build --example interop_phone --release && node interop/run.mjs
// 扩展的 TypeScript 由 esbuild 现场打包,不是手抄的副本。

import fs from 'node:fs'
import crypto from 'node:crypto'
import { spawn } from 'node:child_process'
import readline from 'node:readline'
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import { bundleExtension } from './build-ext.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
await bundleExtension('ext-entry.ts', '.build/ext.mjs')

// rayon 的 worker 辅助脚本在加载时会访问 self;Node 里给个空壳。WASM 也从 self.crypto 取随机数
globalThis.self = { crypto: globalThis.crypto, addEventListener() {}, removeEventListener() {}, postMessage() {} }
const WASM_DIR = process.env.NOIR_WASM_DIR ?? '/Users/maoli/noir-wallet/packages/extension/src/lib/wasm-pkg/'
const wasm = await import(WASM_DIR + 'zcash_wallet_wasm.js')
wasm.initSync({ module: fs.readFileSync(WASM_DIR + 'zcash_wallet_wasm_bg.wasm') })
const { MessageSet, DkgRelay } = wasm
const ext = await import('./.build/ext.mjs')

const PHONE_BIN = path.join(here, '../target/release/examples/interop_phone')
const hex = u8 => Buffer.from(u8).toString('hex')
const unhex = s => new Uint8Array(Buffer.from(s, 'hex'))
const sha256 = u8 => crypto.createHash('sha256').update(u8).digest('hex')
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0

let failures = 0
function check(name, cond, detail = '') {
  if (cond) console.log(`  ok   ${name}`)
  else { failures += 1; console.log(`  FAIL ${name} ${detail}`) }
}

class PhoneProc {
  constructor() {
    this.proc = spawn(PHONE_BIN, [], { stdio: ['pipe', 'pipe', 'inherit'] })
    this.lines = readline.createInterface({ input: this.proc.stdout })[Symbol.asyncIterator]()
  }
  async call(line) {
    this.proc.stdin.write(line + '\n')
    const { value } = await this.lines.next()
    const [status, ...rest] = value.split(' ')
    return { ok: status === 'ok', args: rest, text: rest.join(' ') }
  }
  close() { this.proc.stdin.end(); this.proc.kill() }
}

// ── 一、DKG:扩展的 DkgCoordinatorSession 对 noir-core 手机端 ──
async function ceremony(participants, threshold, mainnet, { tamper = null } = {}) {
  console.log(`${threshold}-of-${participants} ${mainnet ? 'mainnet' : 'testnet'}${tamper ? ` [${tamper}]` : ''}`)
  // 协调者现在会把自己的分片封进保险库记录,需要钱包 ID 和助记词(测试里随便给一个固定值)
  const coord = ext.DkgCoordinatorSession.open(
    wasm,
    { participants, threshold, mainnet, walletId: 'interop-wallet', groupId: '11111111-2222-4333-8444-555555555555' },
    () => 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
  )
  const phones = new Map()
  for (let slot = 1; slot < participants; slot += 1) phones.set(slot, new PhoneProc())
  try {
    let round1 = null
    const envelopes = new Map()
    for (const [slot, phone] of phones) {
      const r = await phone.call(`start ${participants} ${threshold} ${slot} ${hex(coord.sessionId)}`)
      check(`slot ${slot} starts`, r.ok, r.text)
      if (!r.ok) return
      envelopes.set(slot, r.args[0])
      const outcome = await coord.acceptRound1(slot, unhex(r.args[0]))
      check(`coordinator accepts slot ${slot}'s DKG_R1`, true)
      if (outcome.complete) round1 = outcome
    }
    check('round 1 completes', round1 !== null)
    if (tamper === 'replay') {
      let rejected = false
      try { await coord.acceptRound1(1, unhex(envelopes.get(1))) } catch { rejected = true }
      check('coordinator rejects a replayed DKG_R1', rejected)
      return
    }

    if (tamper === 'bundle') {
      // 协调者改动手机自己的广播:手机必须拒绝
      const probe = new DkgRelay(coord.sessionId, participants)
      const forged = new MessageSet()
      const real = MessageSet.from_bytes(wasm.EnvelopeCodec.decode(round1.bundles.get(1))[6])
      for (const s of real.slots()) { const c = Uint8Array.from(real.get(s)); if (s === 1) c[c.length - 1] ^= 1; forged.set(s, c) }
      const r = await phones.get(1).call(`bundle ${hex(probe.bundle(1, 1, forged))}`)
      check('phone rejects a bundle that rewrote its own broadcast', !r.ok, r.text)
      return
    }

    let round2 = null
    for (const [slot, phone] of phones) {
      const r = await phone.call(`bundle ${hex(round1.bundles.get(slot))}`)
      check(`slot ${slot} accepts the bundle`, r.ok, r.text)
      if (!r.ok) return
      const [seen, r2env] = r.args
      check(`slot ${slot} round-1 hash equals the coordinator's`, sha256(unhex(seen)) === round1.round1Hash)
      const outcome = await coord.acceptRound2(slot, unhex(r2env))
      if (outcome.complete) round2 = outcome
    }
    check('round 2 completes', round2 !== null)
    if (!round2) return

    for (const [slot, phone] of phones) {
      const r = await phone.call(`inbox ${hex(round2.inboxes.get(slot))}`)
      check(`slot ${slot} finishes round 3`, r.ok, r.text)
      if (!r.ok) return
      const k = await phone.call(`keyset ${hex(round2.sealedQsk.get(slot))} ${mainnet ? 1 : 0}`)
      check(`slot ${slot} opens the sealed qsk`, k.ok, k.text)
      if (!k.ok) return
      check(`slot ${slot} keyset fingerprint equals the coordinator's`, k.args[0] === round2.fingerprint)
    }
  } finally {
    coord.close()
    for (const phone of phones.values()) phone.close()
  }
}

// ── 二、UR:扩展的 bc-ur 编码 ⇄ iOS 的 ur crate ──
async function urInterop() {
  console.log('UR (ur:bytes)')
  const phone = new PhoneProc()
  try {
    const make = ext.createEnvelopeFactory({ groupId: 'g1', sessionId: 's1', senderId: 'device-1' })
    // 一条短的、一条要分很多片的
    const small = make('ROSTER_LOCK', 'device-2', { dkgSessionId: Buffer.alloc(16).toString('base64'), participants: 2, threshold: 2, rosterSlot: 1, mainnet: true })
    const big = make('DKG_R1_BUNDLE', 'device-2', { envelope: Buffer.alloc(1800, 7).toString('base64') })
    for (const [name, envelope] of [['small', small], ['multi-part', big]]) {
      const json = new TextEncoder().encode(JSON.stringify(envelope))

      const encoder = ext.createEnvelopeUREncoder(envelope)
      const parts = []
      const total = encoder.fragments.length
      for (let i = 0; i < total + 3; i += 1) parts.push(encoder.nextPart())
      const decoded = await phone.call(`ur-decode ${parts.join(' ')}`)
      check(`${name}: iOS decodes the extension's UR (${total} fragments)`, decoded.ok && same(unhex(decoded.args[0]), json), decoded.text.slice(0, 80))

      const iosParts = await phone.call(`ur-encode ${hex(json)} 200 0`)
      check(`${name}: iOS encodes`, iosParts.ok, iosParts.text.slice(0, 80))
      const decoder = new ext.URDecoder()
      for (const part of iosParts.args) { decoder.receivePart(part); if (decoder.isComplete()) break }
      const ur = decoder.isComplete() && decoder.isSuccess() ? decoder.resultUR() : null
      const back = ur ? ext.decodeEnvelopeUR(ur) : null
      check(`${name}: the extension decodes iOS's UR into the same envelope`, back !== null && JSON.stringify(back) === JSON.stringify(envelope))
    }
  } finally { phone.close() }
}

for (const [n, t] of [[2, 2], [3, 2], [3, 3]]) await ceremony(n, t, true)
await ceremony(2, 2, false)
await ceremony(2, 2, true, { tamper: 'replay' })
await ceremony(3, 2, true, { tamper: 'bundle' })
await urInterop()

console.log(failures === 0 ? '\nALL OK' : `\n${failures} FAILED`)
process.exit(failures === 0 ? 0 : 1)
