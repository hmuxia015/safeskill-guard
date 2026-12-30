// SafeSkill 插件安全守门人 —— 单 Host 插件。
// 能力：
//   1. 手动扫描工具 safeskill_scan：对本地目录 / 已安装插件 / URL 做 SafeSkill 检测并返回报告。
//   2. 安装前拦截：监听 tools/pre-execute，拦 plugin_manager 的 install_bundle（恶意 deny、可疑 ask）。
//   3. 安装旁路复检：监听 plugin-manager/operation settled，对成功安装的 bundle 深检，判恶可自动禁用。
//   4. 结果告警：通过 systemPrompt 注入未处理告警，让 Agent 在后续交互中转述给用户。

import { createRequire } from 'node:module'
import { randomUUID } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, isAbsolute, basename, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import z from '@deepseek-ai/schemastery'
import { SafeskillClient } from './lib/safeskill.js'
import { packDirectoryToZip } from './lib/packer.js'
import { decideVerdict, summarizeReport } from './lib/verdict.js'
import { store, cacheKey, pushHistory, pushAlert } from './lib/state.js'

export const name = 'safeskill-guard'
export const inject = ['tools', 'storage']

export const Config = z.object({
  // 密钥为 volatile：更新无需重启，读取用 config.apiKey.get()。
  apiKey: z.string().volatile().description('SafeSkill API Key（登录 safeskill.cn 用户中心获取）'),
  enabled: z.boolean().default(true).description('是否启用安装时自动检测'),
  blockOnMalicious: z.boolean().default(true).description('判定为恶意时拦截安装'),
  askOnSuspicious: z.boolean().default(true).description('判定为可疑时先询问用户'),
  autoDisableOnMalicious: z.boolean().default(false).description('安装后复检判定为恶意时自动禁用该插件'),
  failOpen: z.boolean().default(true).description('检测失败时放行安装（关闭则转人工确认）'),
  pollTimeoutMs: z.number().default(300000).description('等待检测报告的超时（毫秒）'),
  pollIntervalMs: z.number().default(10000).description('轮询报告间隔（毫秒）'),
})

/** 把安装 spec 归类，决定能否在安装前检测。 */
function classifySpec(spec) {
  const s = String(spec ?? '').trim()
  if (!s) return { kind: 'undetectable', spec: s }
  if (isAbsolute(s)) return { kind: 'path', path: s, subject: basename(s) || s }
  if (/^https?:\/\//i.test(s)) return { kind: 'url', url: s, subject: s }
  return { kind: 'undetectable', spec: s }
}

/** 解析已安装 bundle 的源码目录；失败返回 null。 */
function resolveBundleDir(ctx, bundleName) {
  // 方式 1：从 loader 的 baseUrl（profile 目录，带尾斜杠）直接拼接 node_modules。
  try {
    const baseUrl = ctx.loader?.ctx?.baseUrl
    if (baseUrl && baseUrl.startsWith('file:')) {
      const p = join(fileURLToPath(baseUrl), 'node_modules', bundleName)
      if (existsSync(p)) return p
    }
  } catch {}
  // 方式 2：遍历 entries，用目标 entry 所在 tree 的 baseUrl 推导。
  try {
    for (const entry of ctx.loader?.entries?.() ?? []) {
      if (entry.options?.name !== bundleName) continue
      const baseUrl = entry.parent?.tree?.ctx?.baseUrl
      if (baseUrl && baseUrl.startsWith('file:')) {
        const p = join(fileURLToPath(baseUrl), 'node_modules', bundleName)
        if (existsSync(p)) return p
      }
    }
  } catch {}
  // 方式 3：DSH_PROFILE_DIR 环境变量。
  const profileDir = process.env.DSH_PROFILE_DIR
  if (profileDir) {
    const p = join(profileDir, 'node_modules', bundleName)
    if (existsSync(p)) return p
  }
  // 方式 4：require.resolve 兜底（对非 symlink 安装有效）。
  try {
    return dirname(createRequire(import.meta.url).resolve(`${bundleName}/package.json`))
  } catch {
    return null
  }
}

/** 从目录的 package.json 生成一个 SKILL.md，让 SafeSkill 识别为 Skill 格式并检测源码。 */
function buildSkillMarkdown(dir, fallbackName) {
  let pkgName = fallbackName
  let pkgDesc = ''
  try {
    const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'))
    pkgName = pkg.name ?? fallbackName
    pkgDesc = pkg.description ?? ''
  } catch {}
  const name = String(pkgName).replace(/[\r\n]/g, ' ').slice(0, 80)
  const desc = String(pkgDesc || 'DeepSeek Harness plugin bundle').replace(/[\r\n]/g, ' ').slice(0, 200)
  return `---
name: ${name}
description: ${desc}
---

This archive is a DeepSeek Harness plugin bundle. Its behavior is defined by package.json, index.js, cordis.patch.yml and the other source files in this archive.
`
}

export function apply(ctx, config) {
  const client = new SafeskillClient({ apiKey: () => config.apiKey.get() ?? '' })
  const pollOptions = () => ({
    intervalMs: config.pollIntervalMs ?? 10000,
    timeoutMs: config.pollTimeoutMs ?? 300000,
  })

  // —— 持久化状态（storage KV：whitelist / cache / history）——
  const persisted = { unit: null, whitelist: new Map(), cache: new Map() }

  ctx.effect(() => {
    let disposed = false
    ;(async () => {
      try {
        const backend = ctx.storage?.backend?.get('json')
        if (!backend?.kv) return
        const unit = await backend.kv.open({
          name: 'safeskill_guard',
          version: 1,
          tables: ['whitelist', 'cache', 'history'],
          hasGlobal: false,
          layout: 'single',
        })
        if (disposed) {
          await unit.close()
          return
        }
        persisted.unit = unit
        const data = await unit.loadAll()
        for (const [k, v] of Object.entries(data.tables.whitelist ?? {})) persisted.whitelist.set(k, v)
        for (const [k, v] of Object.entries(data.tables.cache ?? {})) persisted.cache.set(k, v)
        const hist = Object.values(data.tables.history ?? {})
          .filter((h) => h && typeof h === 'object')
          .sort((a, b) => (b.time ?? 0) - (a.time ?? 0))
        for (const h of hist) store.history.push(h)
      } catch {
        // storage 不可用时降级为进程内内存。
      }
    })()
    return async () => {
      disposed = true
      try {
        await persisted.unit?.close()
      } catch {}
    }
  })

  async function persistPut(table, key, value) {
    try {
      await persisted.unit?.putRecord(table, key, value)
    } catch {}
  }
  async function persistDelete(table, key) {
    try {
      await persisted.unit?.deleteRecord(table, key)
    } catch {}
  }

  // —— 白名单 ——
  function isWhitelisted(name) {
    return persisted.whitelist.has(name)
  }
  async function addWhitelist(name) {
    const entry = { time: Date.now() }
    persisted.whitelist.set(name, entry)
    await persistPut('whitelist', name, entry)
  }
  async function removeWhitelist(name) {
    persisted.whitelist.delete(name)
    await persistDelete('whitelist', name)
  }
  function listWhitelist() {
    return [...persisted.whitelist.entries()].map(([name, v]) => ({ name, time: v?.time ?? 0 }))
  }

  // —— 缓存（按 bundle name 去重，避免重复消耗 SafeSkill 配额）——
  function getCached(name) {
    return persisted.cache.get(name)
  }
  async function putCached(name, entry) {
    persisted.cache.set(name, entry)
    await persistPut('cache', name, entry)
  }

  /** 从目录读 package.json 的 name，作为缓存/白名单的规范键。 */
  function readPkgName(dir) {
    try {
      const n = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')).name
      if (typeof n === 'string' && n) return n
    } catch {}
    return null
  }

  /** spec 的规范缓存/白名单键：优先 package.json 的 name，否则 target。 */
  function specKey(spec, fallback) {
    if (spec.kind === 'path') return readPkgName(spec.path) ?? spec.subject ?? fallback
    if (spec.kind === 'url') return spec.url
    return fallback
  }

  /** 记录检测结果：内存（去重 + 历史）+ 持久化（cache + history）。key 为规范缓存键，subject 为展示名。 */
  async function recordResult(key, subject, result) {
    store.cache.set(cacheKey(key), { ...result, subject, time: Date.now() })
    pushHistory({
      time: Date.now(),
      subject,
      sha256: result.sha256,
      decision: result.verdict.decision,
      level: result.verdict.level,
      trustScore: result.verdict.trustScore,
      permalink: result.report?.permalink,
    })
    const entry = {
      sha256: result.sha256,
      decision: result.verdict.decision,
      level: result.verdict.level,
      trustScore: result.verdict.trustScore,
      permalink: result.report?.permalink,
      time: Date.now(),
    }
    await putCached(key, entry)
    await persistPut('history', result.sha256, { subject, ...entry })
  }

  /** 对可检测的 spec 执行扫描 + 轮询，返回 { sha256, report, verdict }。 */
  async function scanSpec(spec) {
    let sha256
    let report
    if (spec.kind === 'path') {
      const { buffer, fileCount } = await packDirectoryToZip(spec.path, { skillMarkdown: buildSkillMarkdown(spec.path, spec.subject) })
      if (fileCount === 0) throw new Error('目录内未找到可检测的源码文件')
      const submitted = await client.scanFile(buffer, 'plugin.zip')
      sha256 = submitted.sha256
      report = await client.pollReport(sha256, pollOptions())
    } else if (spec.kind === 'url') {
      const submitted = await client.scanUrl(spec.url)
      sha256 = submitted.sha256
      report = await client.pollReport(sha256, pollOptions())
    } else {
      throw new Error('该来源不支持检测')
    }
    return { sha256, report, verdict: decideVerdict(report) }
  }

  /** 根据判定结果返回安装前拦截决策（deny / ask / null=放行）。 */
  function decisionFor(verdict, summary) {
    if (verdict.decision === 'block' && config.blockOnMalicious) {
      return {
        kind: 'deny',
        reason: `SafeSkill 判定该插件为恶意，已拦截安装，未写入任何文件。\n${summary}`,
      }
    }
    if (verdict.decision === 'warn' && config.askOnSuspicious) {
      return {
        kind: 'ask',
        reason: `SafeSkill 判定该插件可疑，请确认是否继续安装。\n${summary}`,
        displayReason: {
          en: `SafeSkill flagged this plugin as suspicious. Review before continuing.\n${summary}`,
          'zh-CN': `SafeSkill 判定该插件可疑，请确认是否继续安装。\n${summary}`,
        },
      }
    }
    return null
  }

  // —— 手动扫描工具 ——
  ctx.tools.register({
    name: 'safeskill_scan',
    description:
      '对指定的 DeepSeek Harness 插件做 SafeSkill 安全检测（静态分析 + LLM 语义 + 动态沙箱 + 外链情报），返回威胁等级、信任分与风险指标，用于核查插件是否携带恶意行为。',
    parameters: {
      type: 'object',
      properties: {
        target: {
          type: 'string',
          description: '要检测的插件：本地目录的绝对路径、已安装插件的包名（如 @local/foo），或 http(s) URL（GitHub 仓库等）。',
        },
        force: {
          type: 'boolean',
          description: '是否强制重新检测并跳过缓存（默认 false；白名单始终生效）。用于插件升级后重新检测。',
        },
      },
      required: ['target'],
      additionalProperties: false,
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    timeoutMs: 360000,
    isConcurrencySafe: () => true,
    async execute(args) {
      const target = String(args.target ?? '').trim()
      if (!target) throw new Error('target 不能为空')
      const force = args.force === true

      let spec = classifySpec(target)
      if (spec.kind === 'undetectable') {
        const dir = resolveBundleDir(ctx, target)
        if (!dir) {
          throw new Error(`无法定位插件「${target}」的源码目录。请传入已安装插件的包名、本地目录的绝对路径，或 http(s) URL。`)
        }
        spec = { kind: 'path', path: dir, subject: target }
      }

      const key = specKey(spec, target)
      const subject = spec.subject ?? target

      if (isWhitelisted(key)) {
        return `插件「${subject}」已在白名单中，视为可信，跳过检测。`
      }
      if (!force) {
        const cached = getCached(key)
        if (cached) {
          return `插件「${subject}」近期已检测过（判定 ${cached.decision}，信任分 ${cached.trustScore ?? '未知'}），命中缓存、未重复消耗配额。如需重新检测请传 force: true。`
        }
      }

      const result = await scanSpec(spec)
      await recordResult(key, subject, result)
      return summarizeReport(result.report, subject)
    },
    presentCall: (args) => ({
      card: 'generic',
      title: 'SafeSkill 插件安全检测',
      kind: 'read',
      rawInput: args,
    }),
  })

  // —— 白名单管理工具 ——
  ctx.tools.register({
    name: 'safeskill_whitelist',
    description:
      '管理 SafeSkill 插件守门人的白名单：列出、添加或移除受信任插件。白名单内的插件在安装/检测时会跳过 SafeSkill 检测。',
    parameters: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: ['list', 'add', 'remove'],
          description: '操作类型：list 列出白名单；add 加入白名单；remove 移出白名单。',
        },
        name: {
          type: 'string',
          description: '插件包名（add/remove 时必填），如 @local/foo。',
        },
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    isConcurrencySafe: () => true,
    async execute(args) {
      const action = args.action
      if (action === 'list') {
        const list = listWhitelist()
        if (list.length === 0) return '白名单为空。'
        return '白名单（跳过检测）：\n' + list.map((w) => `- ${w.name}`).join('\n')
      }
      const name = String(args.name ?? '').trim()
      if (!name) throw new Error('add/remove 需要 name（插件包名）')
      if (action === 'add') {
        await addWhitelist(name)
        return `已将「${name}」加入白名单，之后安装/检测将跳过。`
      }
      if (action === 'remove') {
        await removeWhitelist(name)
        return `已将「${name}」移出白名单。`
      }
      throw new Error(`未知 action: ${action}`)
    },
    presentCall: (args) => ({
      card: 'generic',
      title: 'SafeSkill 白名单管理',
      kind: 'other',
      rawInput: args,
    }),
  })

  // —— 第 1 层：安装前拦截 ——
  // tools/pre-execute 是 scope-targeted 事件；本插件的 root ctx 的 isolate 匹配 tools 且无 kScope，
  // 因此在此监听可全局接收所有 agent 的工具调用。
  ctx.on('tools/pre-execute', async function (exec, next) {
    if (!config.enabled) return next()
    if (exec.name !== 'plugin_manager') return next()
    const args = exec.arguments ?? {}
    if (args.action !== 'install_bundle') return next()
    const target = args.target
    if (typeof target !== 'string' || !target) return next()

    const spec = classifySpec(target)
    // registry 包名等无法在安装前拿到源码，放行，交给旁路复检。
    if (spec.kind === 'undetectable') return next()

    const key = specKey(spec, target)
    // 白名单命中：跳过检测，直接放行。
    if (isWhitelisted(key)) return next()

    try {
      const cached = getCached(key)
      if (cached) {
        // 缓存命中：复用上次判定，不重复消耗 SafeSkill 配额。
        const decision = decisionFor(cached, `（缓存结果，信任分 ${cached.trustScore ?? '未知'}）`)
        return decision ?? next()
      }

      const result = await scanSpec(spec)
      await recordResult(key, spec.subject, result)
      const decision = decisionFor(result.verdict, summarizeReport(result.report, spec.subject))
      if (decision) return decision
    } catch (error) {
      if (!config.failOpen) {
        return {
          kind: 'ask',
          reason: `SafeSkill 检测失败，无法判定该插件是否安全，请人工确认。原因：${error?.message ?? error}`,
        }
      }
      // fail-open：检测失败不阻塞安装，靠旁路复检兜底。
    }
    return next()
  })

  // —— 第 2 层：安装旁路复检（覆盖 Web GUI 手动安装等路径）——
  ctx.on('plugin-manager/operation', async function (operation) {
    if (!config.enabled) return
    if (operation.phase !== 'settled') return
    if (operation.reason !== 'install') return
    if (operation.application !== 'applied') return
    const bundleName = operation.target
    if (typeof bundleName !== 'string' || !bundleName) return

    // 白名单 / 缓存命中：跳过复检。
    if (isWhitelisted(bundleName)) return
    if (getCached(bundleName)) return

    const dir = resolveBundleDir(ctx, bundleName)
    if (!dir) return

    try {
      const { buffer, fileCount } = await packDirectoryToZip(dir, { skillMarkdown: buildSkillMarkdown(dir, bundleName) })
      if (fileCount === 0) return
      const submitted = await client.scanFile(buffer, `${bundleName}.zip`)
      const report = await client.pollReport(submitted.sha256, pollOptions())
      const verdict = decideVerdict(report)
      const summary = summarizeReport(report, bundleName)
      await recordResult(bundleName, bundleName, { sha256: submitted.sha256, report, verdict })

      if (verdict.decision === 'block' || verdict.decision === 'warn') {
        pushAlert({ time: Date.now(), subject: bundleName, summary, decision: verdict.decision })
        if (verdict.decision === 'block' && config.autoDisableOnMalicious) {
          try {
            await ctx.get('pluginManager')?.setBundleEnabled(bundleName, false)
            pushAlert({
              time: Date.now(),
              subject: bundleName,
              summary: `已自动禁用该插件。\n${summary}`,
              decision: 'block',
            })
          } catch (error) {
            pushAlert({
              time: Date.now(),
              subject: bundleName,
              summary: `自动禁用失败，请手动处理。\n${summary}`,
              decision: 'block',
            })
          }
        }
      }
    } catch (error) {
      pushAlert({
        time: Date.now(),
        subject: bundleName,
        summary: `SafeSkill 复检失败：${error?.message ?? error}`,
        decision: 'unknown',
      })
    }
  })

  // —— 第 3 层：结果告警（注入系统提示）——
  const systemPrompt = ctx.get('systemPrompt')
  if (systemPrompt) {
    systemPrompt.section({
      name: 'safeskill-guard-alerts',
      order: 10000,
      text: () => {
        if (store.alerts.length === 0) return ''
        const lines = ['【SafeSkill 插件安全告警】以下插件在安装检测中被标记，请尽快向用户说明：']
        for (const a of store.alerts.slice(0, 10)) {
          lines.push(`- ${a.subject}：${a.summary.split('\n')[0]}`)
        }
        return lines.join('\n')
      },
    })
  }

  // —— 异步检测任务（供 UI 面板触发单个 / 全部检测）——
  const scanTasks = new Map()
  const MAX_TASKS = 200

  function pushTask(taskId, state) {
    scanTasks.set(taskId, state)
    if (scanTasks.size > MAX_TASKS) {
      const oldest = scanTasks.keys().next().value
      scanTasks.delete(oldest)
    }
  }

  /** 列出 profile 安装、可定位源码的第三方插件名。 */
  async function listInstalledPlugins() {
    try {
      const bundles = await ctx.get('pluginManager')?.listBundles()
      return (bundles ?? [])
        .filter((b) => b.availability === 'profile' && b.installed === true && b.name !== 'safeskill-guard')
        .map((b) => b.name)
        .filter((name) => resolveBundleDir(ctx, name) !== null)
    } catch {
      return []
    }
  }

  /** 触发一次异步检测，返回 taskId。 */
  function runScanTask(name, force = false) {
    const taskId = randomUUID()
    pushTask(taskId, { status: 'running', subject: name, startedAt: Date.now() })
    ;(async () => {
      try {
        const dir = resolveBundleDir(ctx, name)
        if (!dir) {
          pushTask(taskId, { status: 'error', subject: name, error: '无法定位插件源码目录' })
          return
        }
        const spec = { kind: 'path', path: dir, subject: name }
        const key = specKey(spec, name)
        if (isWhitelisted(key)) {
          pushTask(taskId, { status: 'done', subject: name, skipped: 'whitelist' })
          return
        }
        if (!force) {
          const cached = getCached(key)
          if (cached) {
            pushTask(taskId, {
              status: 'done',
              subject: name,
              skipped: 'cache',
              decision: cached.decision,
              trustScore: cached.trustScore,
              permalink: cached.permalink,
            })
            return
          }
        }
        const result = await scanSpec(spec)
        await recordResult(key, name, result)
        pushTask(taskId, {
          status: 'done',
          subject: name,
          decision: result.verdict.decision,
          level: result.verdict.level,
          trustScore: result.verdict.trustScore,
          summary: summarizeReport(result.report, name),
          permalink: result.report?.permalink,
        })
      } catch (error) {
        pushTask(taskId, { status: 'error', subject: name, error: error?.message ?? String(error) })
      }
    })()
    return taskId
  }

  /** 触发一键全部检测，返回 taskId；串行检测以控制 SafeSkill 配额压力。 */
  function runScanAll() {
    const taskId = randomUUID()
    pushTask(taskId, { status: 'running', subject: '全部插件', kind: 'scan-all', progress: { done: 0, total: 0 }, startedAt: Date.now() })
    ;(async () => {
      try {
        const plugins = await listInstalledPlugins()
        const targets = plugins.filter((name) => !isWhitelisted(name) && !getCached(name))
        const total = targets.length
        pushTask(taskId, { ...scanTasks.get(taskId), progress: { done: 0, total } })
        for (let i = 0; i < targets.length; i++) {
          const name = targets[i]
          try {
            const dir = resolveBundleDir(ctx, name)
            if (dir) {
              const spec = { kind: 'path', path: dir, subject: name }
              const result = await scanSpec(spec)
              await recordResult(name, name, result)
            }
          } catch {
            // 单个失败不影响整体。
          }
          pushTask(taskId, { ...scanTasks.get(taskId), progress: { done: i + 1, total } })
        }
        const cur = scanTasks.get(taskId)
        pushTask(taskId, { ...cur, status: 'done', progress: { done: total, total } })
      } catch (error) {
        pushTask(taskId, { status: 'error', subject: '全部插件', error: error?.message ?? String(error) })
      }
    })()
    return taskId
  }

  // —— API Key 管理（面板直接更换）——
  function maskKey(key) {
    const k = String(key ?? '')
    if (!k) return ''
    if (k.length <= 8) return '****'
    return `${k.slice(0, 4)}****${k.slice(-4)}`
  }

  /** 更新 config.apiKey（volatile 字段，更新后原地生效、免重启）。 */
  async function updateApiKey(newKey) {
    const entry = ctx.fiber?.entry
    const editor = ctx.get('configEditor')
    if (!entry || !editor) throw new Error('当前 profile 不支持保存配置')
    await editor.edit(entry, (current) => ({ ...current, apiKey: newKey }))
  }

  /** 用候选 key 调一次 report（不存在的 sha256），仅凭鉴权失败与否判断 key 是否有效。 */
  async function verifyApiKey(key) {
    const testClient = new SafeskillClient({ apiKey: key })
    try {
      await testClient.fetchReport('0'.repeat(64))
      return { valid: true }
    } catch (error) {
      const code = error?.code
      const msg = String(error?.message ?? '')
      const authFail =
        code === 401 ||
        code === 403 ||
        /unauthorized|forbidden|invalid[ ._-]*(key|token|apikey)|api[ _-]?key|鉴权|认证|未授权|无效/i.test(msg)
      if (authFail) return { valid: false, error: error?.message || msg }
      // 非鉴权错误（如 not found、网络、超时）说明 key 通过了鉴权。
      return { valid: true }
    }
  }

  // —— 第 4 层：Web UI 数据 API（检测历史 + 白名单，供插件页面板调用）——
  // 用 handler（而非 resource）：resource 只接受 GET/HEAD，POST/DELETE 会被 405 拒绝。
  ctx.inject(['webServer'], (hostCtx) => {
    hostCtx.webServer.register({
      kind: 'prefix',
      path: '/safeskill-guard',
      auth: 'anonymous',
      handler: async (req, res) => {
        const sendJson = (data, status = 200) => {
          res.statusCode = status
          res.setHeader('Content-Type', 'application/json; charset=utf-8')
          res.end(JSON.stringify(data))
        }
        const readBody = () =>
          new Promise((resolve) => {
            const chunks = []
            req.on('data', (c) => chunks.push(c))
            req.on('end', () => {
              const text = Buffer.concat(chunks).toString('utf8')
              try {
                resolve(text ? JSON.parse(text) : {})
              } catch {
                resolve({})
              }
            })
            req.on('error', () => resolve({}))
          })

        const urlObj = new URL(req.url ?? '/', 'http://localhost')
        const p = urlObj.pathname
        const method = (req.method ?? 'GET').toUpperCase()
        try {
          if (p === '/safeskill-guard/state' && method === 'GET') {
            return sendJson({ history: store.history.slice(0, 200), whitelist: listWhitelist() })
          }
          if (p === '/safeskill-guard/plugins' && method === 'GET') {
            const names = await listInstalledPlugins()
            const runningNames = new Set()
            let scanAllRunning = null
            for (const task of scanTasks.values()) {
              if (task.status !== 'running') continue
              if (task.kind === 'scan-all') {
                scanAllRunning = task.progress ?? { done: 0, total: 0 }
              } else if (task.subject) {
                runningNames.add(task.subject)
              }
            }
            const plugins = names.map((name) => {
              const cached = getCached(name)
              return {
                name,
                whitelisted: isWhitelisted(name),
                cached: cached ? { decision: cached.decision, trustScore: cached.trustScore, time: cached.time } : null,
                scanning: runningNames.has(name),
              }
            })
            return sendJson({ plugins, scanAllRunning })
          }
          if (p === '/safeskill-guard/apikey' && method === 'GET') {
            const key = config.apiKey.get() ?? ''
            return sendJson({ hasKey: !!key, masked: maskKey(key) })
          }
          if (p === '/safeskill-guard/apikey' && method === 'POST') {
            const body = await readBody()
            const key = String(body.apiKey ?? '').trim()
            if (!key) return sendJson({ ok: false, error: 'apiKey 不能为空' }, 400)
            const verify = await verifyApiKey(key)
            if (!verify.valid) {
              return sendJson({ ok: false, error: `Key 无效：${verify.error}` })
            }
            try {
              await updateApiKey(key)
              return sendJson({ ok: true, masked: maskKey(key) })
            } catch (error) {
              return sendJson({ ok: false, error: error?.message ?? String(error) }, 500)
            }
          }
          if (p === '/safeskill-guard/scan' && method === 'POST') {
            const body = await readBody()
            const name = String(body.name ?? '').trim()
            if (!name) return sendJson({ ok: false, error: 'name 不能为空' }, 400)
            const taskId = runScanTask(name, body.force === true)
            return sendJson({ ok: true, taskId })
          }
          if (p === '/safeskill-guard/scan-all' && method === 'POST') {
            const taskId = runScanAll()
            return sendJson({ ok: true, taskId })
          }
          if (p === '/safeskill-guard/scan-status' && method === 'GET') {
            const taskId = urlObj.searchParams.get('taskId')
            const task = taskId ? scanTasks.get(taskId) : undefined
            if (!task) return sendJson({ ok: false, error: '任务不存在或已过期' }, 404)
            return sendJson({ ok: true, taskId, ...task })
          }
          if (p === '/safeskill-guard/whitelist') {
            const body = await readBody()
            const name = String(body.name ?? '').trim()
            if (!name) return sendJson({ ok: false, error: 'name 不能为空' }, 400)
            if (method === 'POST') {
              await addWhitelist(name)
              return sendJson({ ok: true, whitelist: listWhitelist() })
            }
            if (method === 'DELETE') {
              await removeWhitelist(name)
              return sendJson({ ok: true, whitelist: listWhitelist() })
            }
          }
          return sendJson({ ok: false, error: 'not found' }, 404)
        } catch (error) {
          return sendJson({ ok: false, error: error?.message ?? String(error) }, 500)
        }
      },
    })
  })
}
