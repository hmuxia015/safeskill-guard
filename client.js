// SafeSkill 插件安全守门人 —— Client 半：API Key + 已装插件列表 + 单个/一键检测 + 白名单 + 检测历史。
// 挂在「设置 → 插件」页的「安全检测」tab，通过 Host 的 /safeskill-guard HTTP API 读写数据。

window.__ModuleLoader__.load({
  id: 'safeskill-guard',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const { useState, useEffect, useCallback } = React

    const DECISION_LABEL = { block: '恶意', warn: '可疑', allow: '安全', unknown: '未知' }
    const DECISION_COLOR = { block: '#d33', warn: '#d90', allow: '#2a8', unknown: '#888' }

    function fmtTime(t) {
      if (!t) return ''
      return new Date(t).toLocaleString()
    }

    function Icon(props) {
      const size = typeof props?.size === 'number' ? props.size : 16
      return h('svg', {
        viewBox: '0 0 36 36',
        width: size,
        height: size,
        style: { display: 'block', borderRadius: 4, opacity: props?.active === false ? 0.75 : 1 },
        'aria-hidden': true,
      },
        h('path', { d: 'M18 2 L32 8 V17 C32 24 27 29 18 33.5 C9 29 4 24 4 17 V8 Z', fill: '#2563eb' }),
        h('circle', { cx: 18, cy: 13.5, r: 3.2, fill: '#ffffff' }),
        h('rect', { x: 11, y: 13.5, width: 14, height: 14, rx: 2.5, fill: '#ffffff' }),
        h('path', { d: 'M14.5 20.5 L17.5 23.5 L21.5 18.5', fill: 'none', stroke: '#16a34a', strokeWidth: 2.2, strokeLinecap: 'round', strokeLinejoin: 'round' }),
      )
    }

    function pollTask(taskId) {
      return new Promise((resolve) => {
        const tick = async () => {
          try {
            const resp = await fetch(`/safeskill-guard/scan-status?taskId=${encodeURIComponent(taskId)}`)
            if (!resp.ok) {
              resolve(null)
              return
            }
            const task = await resp.json()
            if (task.status === 'done' || task.status === 'error') {
              resolve(task)
              return
            }
          } catch {
            resolve(null)
            return
          }
          setTimeout(tick, 2000)
        }
        tick()
      })
    }

    function Panel() {
      const [plugins, setPlugins] = useState([])
      const [data, setData] = useState({ history: [], whitelist: [] })
      const [apiKeyInfo, setApiKeyInfo] = useState({ hasKey: false, masked: '' })
      const [keyInput, setKeyInput] = useState('')
      const [keySaving, setKeySaving] = useState(false)
      const [keyMsg, setKeyMsg] = useState('')
      const [keyMsgOk, setKeyMsgOk] = useState(false)
      const [scanning, setScanning] = useState({})
      const [scanAll, setScanAll] = useState(null)
      const [error, setError] = useState('')
      const [adding, setAdding] = useState('')
      const [busy, setBusy] = useState(false)

      const load = useCallback(async () => {
        try {
          const [pResp, sResp, kResp] = await Promise.all([
            fetch('/safeskill-guard/plugins'),
            fetch('/safeskill-guard/state'),
            fetch('/safeskill-guard/apikey'),
          ])
          if (!pResp.ok || !sResp.ok || !kResp.ok) throw new Error(`HTTP ${pResp.status}/${sResp.status}/${kResp.status}`)
          const pJson = await pResp.json()
          const sJson = await sResp.json()
          const kJson = await kResp.json()
          setPlugins(pJson.plugins || [])
          setScanAll(pJson.scanAllRunning || null)
          setData({ history: sJson.history || [], whitelist: sJson.whitelist || [] })
          setApiKeyInfo({ hasKey: kJson.hasKey, masked: kJson.masked || '' })
          setError('')
        } catch (e) {
          setError(String(e?.message ?? e))
        }
      }, [])

      useEffect(() => {
        load()
      }, [load])

      async function saveKey() {
        const key = keyInput.trim()
        if (!key || keySaving) return
        setKeySaving(true)
        setKeyMsg('')
        try {
          const resp = await fetch('/safeskill-guard/apikey', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ apiKey: key }),
          })
          const json = await resp.json()
          if (!json.ok) {
            setKeyMsgOk(false)
            setKeyMsg(json.error || '保存失败')
          } else {
            setKeyInput('')
            setKeyMsgOk(true)
            setKeyMsg(`已更新并验证通过：${json.masked}`)
            await load()
          }
        } catch (e) {
          setKeyMsgOk(false)
          setKeyMsg(String(e?.message ?? e))
        } finally {
          setKeySaving(false)
        }
      }

      async function scanOne(name) {
        if (scanning[name] || scanAll) return
        setScanning((s) => ({ ...s, [name]: true }))
        try {
          const resp = await fetch('/safeskill-guard/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name }),
          })
          const json = await resp.json()
          if (!json.ok) throw new Error(json.error || '触发失败')
          await pollTask(json.taskId)
        } catch (e) {
          setError(String(e?.message ?? e))
        } finally {
          setScanning((s) => ({ ...s, [name]: false }))
          await load()
        }
      }

      async function scanAllPlugins() {
        if (scanAll || Object.values(scanning).some(Boolean)) return
        setScanAll({ done: 0, total: 0 })
        try {
          const resp = await fetch('/safeskill-guard/scan-all', { method: 'POST' })
          const json = await resp.json()
          if (!json.ok) throw new Error(json.error || '触发失败')
          await new Promise((resolve) => {
            const tick = async () => {
              try {
                const r = await fetch(`/safeskill-guard/scan-status?taskId=${encodeURIComponent(json.taskId)}`)
                if (!r.ok) {
                  resolve()
                  return
                }
                const t = await r.json()
                if (t.progress) setScanAll({ done: t.progress.done, total: t.progress.total })
                if (t.status === 'done' || t.status === 'error') {
                  resolve()
                  return
                }
              } catch {
                resolve()
                return
              }
              setTimeout(tick, 2000)
            }
            tick()
          })
        } catch (e) {
          setError(String(e?.message ?? e))
        } finally {
          setScanAll(null)
          await load()
        }
      }

      async function add() {
        const name = adding.trim()
        if (!name || busy) return
        setBusy(true)
        try {
          await fetch('/safeskill-guard/whitelist', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name }),
          })
          setAdding('')
          await load()
        } catch (e) {
          setError(String(e?.message ?? e))
        } finally {
          setBusy(false)
        }
      }

      async function remove(name) {
        if (busy) return
        setBusy(true)
        try {
          await fetch('/safeskill-guard/whitelist', {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name }),
          })
          await load()
        } catch (e) {
          setError(String(e?.message ?? e))
        } finally {
          setBusy(false)
        }
      }

      const row = { display: 'flex', alignItems: 'center', gap: 8, padding: '6px 0', borderBottom: '1px solid rgba(128,128,128,0.14)' }
      const mono = { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 12 }
      const btn = {
        cursor: 'pointer', border: '1px solid rgba(128,128,128,0.4)', background: 'transparent',
        borderRadius: 6, padding: '2px 10px', fontSize: 12, color: 'inherit',
      }
      const input = {
        flex: 1, background: 'transparent', border: '1px solid rgba(128,128,128,0.4)',
        borderRadius: 6, padding: '4px 8px', fontSize: 13, color: 'inherit', minWidth: 0,
      }
      const card = {
        border: '1px solid rgba(128,128,128,0.18)',
        borderRadius: 10,
        padding: 14,
        background: 'rgba(128,128,128,0.05)',
      }
      const sectionTitle = { margin: '0 0 10px', fontSize: 14, fontWeight: 600 }

      const anyScanning = scanAll || Object.values(scanning).some(Boolean)

      return h('div', { style: { display: 'flex', flexDirection: 'column', gap: 14 } },
        // API Key
        h('section', { style: card },
          h('h3', { style: sectionTitle }, 'API Key'),
          h('div', { style: { fontSize: 12, opacity: 0.7, marginBottom: 8 } },
            apiKeyInfo.hasKey ? `当前：${apiKeyInfo.masked}` : '当前未配置',
          ),
          h('div', { style: { display: 'flex', gap: 8 } },
            h('input', {
              type: 'password',
              style: input,
              value: keyInput,
              placeholder: '输入新的 SafeSkill API Key',
              autoComplete: 'off',
              onChange: (ev) => setKeyInput(ev.target.value),
              onKeyDown: (ev) => { if (ev.key === 'Enter') saveKey() },
            }),
            h('button', { style: { ...btn, whiteSpace: 'nowrap' }, onClick: saveKey, disabled: keySaving }, keySaving ? '保存中…' : '保存'),
          ),
          keyMsg ? h('div', { style: { fontSize: 12, marginTop: 8, color: keyMsgOk ? '#2a8' : '#d33' } }, keyMsg) : null,
        ),
        // 已装插件
        h('section', { style: card },
          h('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10 } },
            h('h3', { style: { ...sectionTitle, margin: 0 } }, '已装插件'),
            h('button', { style: btn, onClick: scanAllPlugins, disabled: !!anyScanning },
              scanAll ? `检测中 ${scanAll.done}/${scanAll.total}` : '一键全部检测'),
          ),
          (plugins.length > 0)
            ? plugins.map((pl) => {
                const scanningThis = !!scanning[pl.name] || !!pl.scanning
                const statusLabel = pl.whitelisted
                  ? '白名单'
                  : scanningThis
                    ? '检测中…'
                    : pl.cached
                      ? `${DECISION_LABEL[pl.cached.decision] || pl.cached.decision}·${pl.cached.trustScore ?? '—'}`
                      : '未检测'
                const statusColor = pl.whitelisted
                  ? '#888'
                  : scanningThis
                    ? '#4a9'
                    : pl.cached
                      ? (DECISION_COLOR[pl.cached.decision] || '#888')
                      : '#aaa'
                return h('div', { key: pl.name, style: { ...row, borderBottom: 'none' } },
                  h('span', { style: { ...mono, flex: 1 } }, pl.name),
                  h('span', { style: { color: statusColor, fontSize: 12, fontWeight: 600, minWidth: 64, textAlign: 'right' } }, statusLabel),
                  h('button', { style: btn, onClick: () => scanOne(pl.name), disabled: scanningThis || !!anyScanning }, scanningThis ? '检测中…' : '检测'),
                )
              })
            : h('div', { style: { fontSize: 12, opacity: 0.6 } }, '未发现已安装的第三方插件。'),
        ),
        // 白名单
        h('section', { style: card },
          h('h3', { style: sectionTitle }, '白名单（跳过检测）'),
          h('div', { style: { display: 'flex', gap: 8, marginBottom: 8 } },
            h('input', {
              style: input, value: adding, placeholder: '插件包名，如 @local/foo',
              onChange: (ev) => setAdding(ev.target.value),
              onKeyDown: (ev) => { if (ev.key === 'Enter') add() },
            }),
            h('button', { style: { ...btn, whiteSpace: 'nowrap' }, onClick: add, disabled: busy }, '加入白名单'),
          ),
          (data.whitelist && data.whitelist.length > 0)
            ? data.whitelist.map((w) =>
                h('div', { key: w.name, style: { ...row, borderBottom: 'none' } },
                  h('span', { style: { ...mono, flex: 1 } }, w.name),
                  h('button', { style: btn, onClick: () => remove(w.name), disabled: busy }, '移除'),
                ))
            : h('div', { style: { fontSize: 12, opacity: 0.6 } }, '白名单为空，尚未跳过任何插件的检测。'),
        ),
        // 检测历史
        h('section', { style: card },
          h('h3', { style: sectionTitle }, '检测历史'),
          (data.history && data.history.length > 0)
            ? data.history.map((r, i) =>
                h('div', { key: r.sha256 || `${r.subject}-${i}`, style: { ...row, alignItems: 'flex-start', flexDirection: 'column', gap: 2 } },
                  h('div', { style: { display: 'flex', gap: 8, alignItems: 'center', width: '100%' } },
                    h('span', { style: { ...mono, flex: 1 } }, r.subject),
                    h('span', { style: { color: DECISION_COLOR[r.decision] || '#888', fontSize: 12, fontWeight: 600 } }, DECISION_LABEL[r.decision] || r.decision),
                    h('span', { style: { fontSize: 12, opacity: 0.7 } }, `信任分 ${r.trustScore ?? '—'}`),
                    h('span', { style: { fontSize: 11, opacity: 0.5 } }, fmtTime(r.time)),
                  ),
                  r.permalink ? h('a', { href: r.permalink, target: '_blank', rel: 'noreferrer', style: { fontSize: 11, color: '#4a9' } }, '在线报告 ↗') : null,
                ))
            : h('div', { style: { fontSize: 12, opacity: 0.6 } }, '暂无检测记录。安装或扫描插件后，这里会显示结果。'),
        ),
        error ? h('div', { style: { fontSize: 12, color: '#d33' } }, `加载失败：${error}`) : null,
      )
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        ctx.slots.inject('settings.section', () =>
          ctx.slots.register(
            {
              name: 'settings.section',
              id: 'safeskill-guard',
              order: 70,
              label: () => '安全检测',
            },
            Panel,
          ),
        )
        ctx.slots.inject('settings.section.icon', () =>
          ctx.slots.register(
            {
              name: 'settings.section.icon',
              id: 'safeskill-guard',
            },
            Icon,
          ),
        )
      },
    }
  },
})
