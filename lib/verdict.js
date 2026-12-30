// 威胁判定与报告摘要：把 SafeSkill 报告映射为「拦截 / 告警 / 放行 / 未知」决策与可读中文摘要。

export const THREAT_LABEL = {
  malicious: '恶意',
  suspicious: '可疑',
  unknown: '未知',
  clean: '安全',
}

export const CATEGORY_LABEL = {
  supply_chain: '供应链风险',
  cross_platform: '跨平台攻击',
  social_engineering: '社会工程学',
  prompt_injection: '提示词注入',
  agent_hijack: 'Agent 劫持',
  context_poisoning: '上下文投毒',
  tool_misuse: '工具滥用',
  access_abuse: '权限滥用',
  autonomy_abuse: '能力滥用',
  rce: '远程代码执行',
  persistence: '持久化',
  obfuscation: '代码混淆',
  discovery_abuse: '信息探测',
  data_theft: '数据窃取',
  network_risk: '网络风险',
  resource_abuse: '资源滥用',
  content_risk: '内容风险',
}

export const SEVERITY_LABEL = { high: '高', medium: '中', low: '低' }

/**
 * 综合 threat_level 与 trust_score 给出决策。
 * @returns {{ decision: 'block'|'warn'|'allow'|'unknown', level: string, trustScore: number|null, reason: string }}
 */
export function decideVerdict(report) {
  const summary = report?.summary ?? {}
  const level = typeof summary.threat_level === 'string' ? summary.threat_level : 'unknown'
  const trustScore = typeof summary.trust_score === 'number' ? summary.trust_score : null

  if (level === 'malicious' || (trustScore !== null && trustScore <= 40)) {
    return {
      decision: 'block',
      level,
      trustScore,
      reason: `判定为恶意（threat_level=${level}${trustScore !== null ? `，信任分 ${trustScore}` : ''}）`,
    }
  }
  if (level === 'suspicious' || (trustScore !== null && trustScore <= 70)) {
    return {
      decision: 'warn',
      level,
      trustScore,
      reason: `判定为可疑（threat_level=${level}${trustScore !== null ? `，信任分 ${trustScore}` : ''}）`,
    }
  }
  if (level === 'clean' || (trustScore !== null && trustScore >= 80)) {
    return {
      decision: 'allow',
      level: trustScore !== null && trustScore >= 80 ? 'clean' : level,
      trustScore,
      reason: `判定为安全（threat_level=${level}${trustScore !== null ? `，信任分 ${trustScore}` : ''}）`,
    }
  }
  return {
    decision: 'unknown',
    level,
    trustScore,
    reason: '检测结果未知（未发现明确威胁，但也没有可信度确认），建议人工复核',
  }
}

function pickRiskIndicators(report, max = 8) {
  const list = report?.llm_details?.risk_indicators
  if (!Array.isArray(list)) return []
  return list.slice(0, max).map((item) => ({
    indicator: item.indicator ?? '',
    severity: SEVERITY_LABEL[item.severity] ?? item.severity ?? '',
    category: CATEGORY_LABEL[item.category] ?? item.category ?? '',
    evidence: item.evidence ?? '',
  }))
}

function pickMaliciousUrls(report, max = 5) {
  const list = report?.external_urls_details
  if (!Array.isArray(list)) return []
  return list
    .filter((u) => u.threat_level === 'malicious' || u.threat_level === 'suspicious')
    .slice(0, max)
    .map((u) => ({ url: u.url ?? '', level: THREAT_LABEL[u.threat_level] ?? u.threat_level ?? '' }))
}

/**
 * 生成可读中文摘要字符串。
 * @param {object} report SafeSkill report 的 data 部分
 * @param {string} [subject] 被检测对象的名称
 */
export function summarizeReport(report, subject = '') {
  if (!report) return '未获得有效检测报告。'
  const summary = report.summary ?? {}
  const verdict = decideVerdict(report)
  const lines = []
  const head = subject ? `【${subject}】` : ''
  lines.push(`${head}SafeSkill 检测结果：${THREAT_LABEL[verdict.level] ?? verdict.level}（${verdict.decision}）`)

  if (verdict.trustScore !== null) {
    lines.push(`信任分：${verdict.trustScore}/100`)
  }
  if (summary.multi_engines) lines.push(`多引擎命中：${summary.multi_engines}`)
  if (summary.threat_classify) lines.push(`威胁分类：${summary.threat_classify}`)
  if (summary.threat_name) lines.push(`威胁名称：${summary.threat_name}`)

  const mv = report.multi_verdict
  if (mv) {
    const parts = []
    if (mv.static) parts.push(`静态分析 ${THREAT_LABEL[mv.static] ?? mv.static}`)
    if (mv.llm) parts.push(`LLM 语义 ${THREAT_LABEL[mv.llm] ?? mv.llm}`)
    if (mv.dynamic) parts.push(`动态沙箱 ${THREAT_LABEL[mv.dynamic] ?? mv.dynamic}`)
    if (mv.external_urls) parts.push(`外链 ${THREAT_LABEL[mv.external_urls] ?? mv.external_urls}`)
    if (mv.subfiles) parts.push(`子文件 ${THREAT_LABEL[mv.subfiles] ?? mv.subfiles}`)
    if (parts.length) lines.push(`维度判定：${parts.join('；')}`)
  }

  const indicators = pickRiskIndicators(report)
  if (indicators.length) {
    lines.push('风险指标：')
    for (const it of indicators) {
      const sev = it.severity ? `[${it.severity}]` : ''
      const cat = it.category ? `（${it.category}）` : ''
      lines.push(`  - ${sev}${it.indicator}${cat}${it.evidence ? ` 证据：${it.evidence}` : ''}`)
    }
  }

  const urls = pickMaliciousUrls(report)
  if (urls.length) {
    lines.push('恶意外链：')
    for (const u of urls) lines.push(`  - ${u.url}（${u.level}）`)
  }

  if (report.permalink) lines.push(`在线报告：${report.permalink}`)
  if (summary.sha256) lines.push(`SHA256：${summary.sha256}`)

  return lines.join('\n')
}
