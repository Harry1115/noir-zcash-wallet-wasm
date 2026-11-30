// 互通测试用到的扩展代码入口(esbuild 打包后给 run.mjs 使用)
export { DkgCoordinatorSession } from '@/core/multisig/dkg-coordinator'
export { createEnvelopeFactory, parseEnvelope, deviceId } from '@/core/multisig/messages'
export {
  parseRosterLockPayload,
  parseDkgEnvelopePayload,
  parseRound1EchoPayload,
  parseKeysetSetupPayload,
  parseDkgFinalPayload,
  round1Hash
} from '@/core/multisig/dkg-protocol'
export { createEnvelopeUREncoder, decodeEnvelopeUR, MULTISIG_UR_TYPE } from '@/lib/multisig-ur'
export { URDecoder } from '@ngraveio/bc-ur'
export { signEnvelope, verifyEnvelope, canonicalEnvelopeBytes, envelopePayloadHash } from '@/core/multisig/envelope-signing'
export { buildRoster, rosterHash } from '@/core/multisig/roster'
