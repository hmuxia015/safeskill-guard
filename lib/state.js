// 进程内共享状态：主插件与工具 entry 通过 import 共享同一实例。
// 用于去重缓存、检测历史与告警列表。

export const store = {
  /** key -> { sha256, verdict, report, subject, time }，避免同一目标重复检测。 */
  cache: new Map(),
  /** 检测历史（新的在前）。 */
  history: [],
  /** 未处理告警（新的在前）。 */
  alerts: [],
}

const HISTORY_LIMIT = 200
const ALERT_LIMIT = 50

export function cacheKey(target) {
  return String(target)
}

export function pushHistory(entry) {
  // 按 sha256 去重：同一检测结果只保留一条（更新为最新）。
  if (entry.sha256) {
    const idx = store.history.findIndex((h) => h.sha256 === entry.sha256)
    if (idx >= 0) {
      store.history[idx] = entry
      return
    }
  }
  store.history.unshift(entry)
  if (store.history.length > HISTORY_LIMIT) store.history.length = HISTORY_LIMIT
}

export function pushAlert(entry) {
  store.alerts.unshift(entry)
  if (store.alerts.length > ALERT_LIMIT) store.alerts.length = ALERT_LIMIT
}

export function clearAlerts() {
  store.alerts = []
}
