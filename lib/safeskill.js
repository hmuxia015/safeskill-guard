// SafeSkill API 客户端：提交扫描、轮询报告。
// 文档：https://safeskill.cn/docs  Base URL: https://api.safeskill.cn

const DEFAULT_BASE_URL = 'https://api.safeskill.cn'

/** SafeSkill 调用产生的错误，携带 response_code 与 verbose_msg。 */
export class SafeskillError extends Error {
  constructor(message, { code, verboseMsg, cause } = {}) {
    super(message)
    this.name = 'SafeskillError'
    this.code = code
    this.verboseMsg = verboseMsg
    if (cause !== undefined) this.cause = cause
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

export class SafeskillClient {
  /**
   * @param {object} options
   * @param {string | (() => string)} options.apiKey  密钥本身，或返回密钥的函数（便于读最新 Config）
   * @param {string} [options.baseUrl]
   * @param {typeof fetch} [options.fetch]
   */
  constructor({ apiKey, baseUrl = DEFAULT_BASE_URL, fetch = globalThis.fetch }) {
    this._apiKey = typeof apiKey === 'function' ? apiKey : () => apiKey
    this.baseUrl = baseUrl.replace(/\/+$/, '')
    this._fetch = fetch
  }

  _key() {
    const key = (this._apiKey() ?? '').trim()
    if (!key) {
      throw new SafeskillError('SafeSkill API Key 未配置，请先在插件设置中填入 apikey', { code: 'no-api-key' })
    }
    return key
  }

  async _parseJson(resp) {
    const text = await resp.text()
    let json
    try {
      json = JSON.parse(text)
    } catch {
      throw new SafeskillError(`SafeSkill 返回了非 JSON 响应（HTTP ${resp.status}）`, {
        code: 'bad-response',
        cause: String(text).slice(0, 200),
      })
    }
    if (!resp.ok) {
      throw new SafeskillError(
        `SafeSkill 请求失败（HTTP ${resp.status}，response_code=${json.response_code ?? 'n/a'}，${json.verbose_msg ?? ''}）`,
        {
          code: json.response_code ?? resp.status,
          verboseMsg: json.verbose_msg,
        },
      )
    }
    return json
  }

  /** 提交一个文件（zip/tar.gz/单文件）做扫描，返回 { sha256, permalink }。 */
  async scanFile(buffer, filename) {
    const safeName = String(filename || 'scan.tar.gz').replace(/[\\/@:?#]/g, '_')
    const form = new FormData()
    form.append('apikey', this._key())
    form.append('file', new Blob([buffer], { type: 'application/zip' }), safeName)
    const resp = await this._fetch(`${this.baseUrl}/api/v1/scan`, { method: 'POST', body: form })
    const json = await this._parseJson(resp)
    if (json.response_code !== 0) {
      throw new SafeskillError(`SafeSkill 提交扫描失败（response_code=${json.response_code}，${json.verbose_msg}）`, {
        code: json.response_code,
        verboseMsg: json.verbose_msg,
      })
    }
    return json.data ?? {}
  }

  /** 提交一个 URL 做扫描。 */
  async scanUrl(url) {
    const resp = await this._fetch(`${this.baseUrl}/api/v1/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': this._key() },
      body: JSON.stringify({ url }),
    })
    const json = await this._parseJson(resp)
    if (json.response_code !== 0) {
      throw new SafeskillError(`SafeSkill 提交扫描失败（response_code=${json.response_code}，${json.verbose_msg}）`, {
        code: json.response_code,
        verboseMsg: json.verbose_msg,
      })
    }
    return json.data ?? {}
  }

  /** 单次查询报告；分析中返回 { pending: true }。 */
  async fetchReport(sha256) {
    const url = new URL(`${this.baseUrl}/api/v1/report`)
    url.searchParams.set('apikey', this._key())
    url.searchParams.set('sha256', sha256)
    const resp = await this._fetch(url.toString())
    const json = await this._parseJson(resp)
    // response_code 3 = 分析中（文档约定）
    if (json.response_code === 3) return { pending: true, data: json.data ?? null }
    if (json.response_code !== 0) {
      throw new SafeskillError(`SafeSkill 查询报告失败（response_code=${json.response_code}，${json.verbose_msg}）`, {
        code: json.response_code,
        verboseMsg: json.verbose_msg,
      })
    }
    return { pending: false, data: json.data ?? null }
  }

  /** 轮询直到报告就绪或超时。 */
  async pollReport(sha256, { intervalMs = 10000, timeoutMs = 300000 } = {}) {
    const deadline = Date.now() + timeoutMs
    for (;;) {
      const { pending, data } = await this.fetchReport(sha256)
      if (!pending) return data
      if (Date.now() >= deadline) {
        throw new SafeskillError('SafeSkill 检测超时，请稍后凭 SHA256 到官网查看报告', { code: 'timeout', verboseMsg: sha256 })
      }
      await sleep(Math.min(intervalMs, Math.max(1000, deadline - Date.now())))
    }
  }
}
