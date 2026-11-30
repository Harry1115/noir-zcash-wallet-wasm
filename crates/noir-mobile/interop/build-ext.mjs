// 把扩展的 TypeScript 源码(消息层、Coordinator、UR 编解码)用 esbuild 打成一个 Node 可运行的 ESM,
// 这样测试跑的是扩展的真实代码,而不是手抄一份。`@/` 指向扩展的 src。
import { build } from 'esbuild'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const SRC = process.env.NOIR_EXT_SRC ?? '/Users/maoli/noir-wallet/packages/extension/src'

export async function bundleExtension(entry, outfile) {
  await build({
    entryPoints: [path.resolve(HERE, entry)],
    outfile: path.resolve(HERE, outfile),
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node22',
    alias: { '@': SRC },
    nodePaths: [path.join(HERE, 'node_modules')],
    banner: { js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" },
    logLevel: 'error',
    // 扩展代码里引用的构建期常量;互通测试用不到
    define: { __FROST_MULTISIG_UI__: 'true' },
  })
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  await bundleExtension(process.argv[2], process.argv[3])
}
