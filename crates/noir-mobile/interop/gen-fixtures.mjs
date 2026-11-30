// 用扩展的真实消息层生成各类消息,写成 Swift 常量,供 iOS 测试解析。
// 用法: node interop/gen-fixtures.mjs   (输出 noir-iosTests/KGExtensionFixtures.swift)
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { bundleExtension } from './build-ext.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
await bundleExtension('ext-entry.ts', '.build/ext.mjs')
const ext = await import('./.build/ext.mjs')

const b64 = (n, v) => Buffer.alloc(n, v).toString('base64')
const hex64 = c => c.repeat(64)
const fromExt = ext.createEnvelopeFactory({ groupId: 'group-1', sessionId: 'session-1', senderId: 'device-1' })
const fromPhone = ext.createEnvelopeFactory({ groupId: 'group-1', sessionId: 'session-1', senderId: 'device-2' })

const messages = [
  fromExt('ROSTER_LOCK', 'device-2', { dkgSessionId: b64(16, 9), participants: 3, threshold: 2, rosterSlot: 1, mainnet: true }),
  fromPhone('DKG_R1', 'device-1', { envelope: b64(200, 1) }),
  fromExt('DKG_R1_BUNDLE', 'device-2', { envelope: b64(500, 2) }),
  fromPhone('DKG_R1_ECHO', 'device-1', { round1Hash: hex64('a') }),
  fromExt('DKG_R1_CERT', 'device-2', {}),
  fromPhone('DKG_R2_BATCH', 'device-1', { envelope: b64(900, 3) }),
  fromExt('DKG_R2_INBOX', 'device-2', { envelope: b64(900, 4) }),
  fromExt('KEYSET_SETUP', 'device-2', { sealedQsk: b64(76, 5) }),
  fromPhone('DKG_FINAL', 'device-1', { fingerprint: hex64('b') }),
  fromExt('SESSION_ABORT', 'device-2', { mock: true }),
]
// 自检:这些消息必须能被扩展自己的解析器接受
for (const m of messages) if (!ext.parseEnvelope(JSON.parse(JSON.stringify(m)))) throw new Error(`extension rejects its own ${m.message_type}`)

const lines = messages.map(m => `    #"""\n${JSON.stringify(m)}\n"""#,`).join('\n')
const out = `//
//  KGExtensionFixtures.swift
//  noir-iosTests
//
//  由 noir-core/interop/gen-fixtures.mjs 生成,请勿手改。内容是浏览器扩展(noir-wallet)的真实消息层产出的 JSON。
//

let kgExtensionFixtures: [String] = [
${lines}
]
`
fs.writeFileSync(path.join(here, '../../noir-iosTests/KGExtensionFixtures.swift'), out)
console.log(`wrote ${messages.length} fixtures`)
