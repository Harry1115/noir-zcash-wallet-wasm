// iOS → 扩展:让 Swift 测试把自己产出的消息写到文件,再交给扩展真实的解析器验证。
// 用法: node interop/check-swift.mjs   (会调用 xcodebuild,需要 iOS 模拟器)
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { bundleExtension } from './build-ext.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const repo = path.resolve(here, '../..')
const sim = process.env.NOIR_SIM_ID ?? 'F7AAB819-07B4-469B-B734-FFD7AB50768E'
const out = path.join(os.tmpdir(), `noir-interop-${process.pid}.jsonl`)

execFileSync('xcodebuild', ['test', '-scheme', 'noir-ios', '-destination', `platform=iOS Simulator,id=${sim}`,
  '-only-testing:noir-iosTests/KGExtensionInteropTests'], {
  cwd: repo, stdio: ['ignore', 'ignore', 'inherit'], env: { ...process.env, TEST_RUNNER_NOIR_INTEROP_OUT: out },
})

await bundleExtension('ext-entry.ts', '.build/ext.mjs')
const ext = await import('./.build/ext.mjs')
const lines = fs.readFileSync(out, 'utf8').split('\n').filter(Boolean)
let bad = 0
const payloadParsers = {
  DKG_R1: ext.parseDkgEnvelopePayload, DKG_R2_BATCH: ext.parseDkgEnvelopePayload,
  DKG_R1_ECHO: ext.parseRound1EchoPayload, DKG_FINAL: ext.parseDkgFinalPayload,
}
for (const line of lines) {
  const env = ext.parseEnvelope(JSON.parse(line))
  const parse = env && payloadParsers[env.message_type]
  const ok = env && (!parse || parse(JSON.parse(env.encrypted_payload)))
  console.log(`  ${ok ? 'ok  ' : 'FAIL'} the extension parses iOS's ${env?.message_type ?? '(unparseable)'}`)
  if (!ok) bad += 1
}
if (lines.length === 0) { console.log('  FAIL no messages written'); bad += 1 }
fs.rmSync(out, { force: true })
console.log(bad === 0 ? '\nALL OK' : `\n${bad} FAILED`)
process.exit(bad === 0 ? 0 : 1)
