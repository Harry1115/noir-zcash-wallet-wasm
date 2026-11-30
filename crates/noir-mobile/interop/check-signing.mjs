// 扩展真实的信封签名代码 ⇄ 《定稿》3.6 的测试向量(iOS 的 Swift 测试用同一组向量)。
// 用法: node interop/check-signing.mjs
import { bundleExtension } from './build-ext.mjs'

await bundleExtension('ext-entry.ts', '.build/ext.mjs')
const ext = await import('./.build/ext.mjs')

let failures = 0
function check(name, cond, detail = '') {
  if (cond) console.log(`  ok   ${name}`)
  else { failures += 1; console.log(`  FAIL ${name} ${detail}`) }
}

// 向量输入:Ed25519 私钥种子 00 01 02 … 1f
const seed = Uint8Array.from({ length: 32 }, (_, i) => i)
const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed)])
const signingKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign'])
const jwk = await crypto.subtle.exportKey('jwk', signingKey)
const publicKey = Buffer.from(jwk.x, 'base64url')

const head = {
  protocol_version: 1, message_type: 'PAIR_INVITE',
  group_id: '11111111-2222-4333-8444-555555555555', session_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
  sender_id: 'device-1', recipient_id: 'device-2', round: 0, sequence: 1,
  encrypted_payload: '{"identityPublicKey":"AA==","x":1}',
}
const envelope = await ext.signEnvelope(signingKey, head)

console.log('信封签名')
check('payload_hash', envelope.payload_hash === '8a39be861ff813c371bd6b9626c64444c085998c6d814fe3d37c03ab5d2a98d4', envelope.payload_hash)
check('Ed25519 公钥', publicKey.toString('hex') === '03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8')
check('authentication_data', envelope.authentication_data === 'f8H1amJ/lozZnP14jcVPhSxfyYmo6CmoPeO5v2gr0G2UcGOFFdI74bo0z4Zv3L29JVKSeMX7uORUpnTvAQ2JCw==', envelope.authentication_data)
check('扩展自己能验过', await ext.verifyEnvelope(envelope, publicKey))
const tampered = { ...envelope, encrypted_payload: envelope.encrypted_payload.replace('"x":1', '"x":2') }
check('篡改载荷验不过', !(await ext.verifyEnvelope(tampered, publicKey)))
const wrongRound = { ...envelope, round: 1 }
check('改动 round 验不过', !(await ext.verifyEnvelope(wrongRound, publicKey)))

// ── rosterHash:扩展的真实实现 ⇄ 《定稿》6.3 的向量 A、B ──
console.log('rosterHash')
const b64 = bytes => Buffer.from(bytes).toString('base64')
const identity = slot => b64(Buffer.concat([Buffer.from([1]), Buffer.alloc(32, 0xa0 + slot), Buffer.alloc(32, 0xb0 + slot)]))
const rosterFor = (slots, threshold, transport) => ext.buildRoster({
  groupId: '11111111-2222-4333-8444-555555555555', threshold,
  identities: new Map(slots.map(slot => [slot, identity(slot)])),
  transportPublicKeys: transport ? new Map(slots.map(slot => [slot, b64(Buffer.alloc(32, 0xc0 + slot))])) : undefined,
})
check('向量 A(3 台设备,蓝牙)', rosterFor([0, 1, 2], 2, true).rosterHash === 'd99931702edb7a7500ab2980522919f455459118f3c893f4836768ed0fe2d227')
check('向量 B(2 台设备,二维码)', rosterFor([0, 1], 2, false).rosterHash === '6fda07956a4bec07c197095857ce4f83a97aa42cdbd37f922b51dc282aa0ac0a')

console.log(failures === 0 ? '\nALL OK' : `\n${failures} FAILED`)
process.exit(failures === 0 ? 0 : 1)
