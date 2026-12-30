// 目录 → tar.gz 打包器（零依赖，手写 ustar tar + node:zlib gzip）。
// 用于把 DSH 插件源码打包后交给 SafeSkill 的 file 接口检测。

import { gzipSync } from 'node:zlib'
import { readdir, readFile, stat } from 'node:fs/promises'
import { join, relative } from 'node:path'

const DEFAULT_EXCLUDE = new Set([
  'node_modules',
  '.git',
  '.svn',
  '.hg',
  '.pnpm',
  '.cache',
  '.DS_Store',
  '.next',
  '.turbo',
  'dist',
  'coverage',
])

const DEFAULT_OPTIONS = {
  exclude: DEFAULT_EXCLUDE,
  maxFiles: 600,
  maxFileBytes: 1024 * 1024, // 单文件 1 MiB
  maxTotalBytes: 6 * 1024 * 1024, // 总计 6 MiB
}

function shouldExclude(rel, entry, exclude) {
  const parts = rel.split(/[\\/]/)
  return parts.some((p) => exclude.has(p))
}

async function collectFiles(root, options) {
  const { exclude, maxFiles, maxFileBytes, maxTotalBytes } = { ...DEFAULT_OPTIONS, ...options }
  const files = []
  let total = 0
  const queue = [root]
  while (queue.length > 0 && files.length < maxFiles) {
    const dir = queue.pop()
    let entries
    try {
      entries = await readdir(dir, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      if (files.length >= maxFiles) break
      const abs = join(dir, entry.name)
      const rel = relative(root, abs)
      if (shouldExclude(rel, entry, exclude)) continue
      if (entry.isDirectory()) {
        queue.push(abs)
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        let s
        try {
          s = await stat(abs)
        } catch {
          continue
        }
        if (!s.isFile()) continue
        if (s.size > maxFileBytes) continue
        if (total + s.size > maxTotalBytes) continue
        total += s.size
        files.push({ abs, rel: rel.split('\\').join('/'), size: s.size, mtimeMs: s.mtimeMs })
      }
    }
  }
  files.sort((a, b) => a.rel.localeCompare(b.rel))
  return { files, truncated: files.length >= maxFiles }
}

function writeOctal(buf, offset, len, value) {
  const str = value.toString(8).padStart(len - 1, '0') + '\0'
  buf.write(str, offset, 'ascii')
}

function writeAscii(buf, offset, len, str) {
  const b = Buffer.from(str, 'utf8')
  b.copy(buf, offset, 0, Math.min(b.length, len - 1))
}

/** 生成单个 512 字节 ustar 头；文件名超长时用 prefix 字段拆分，仍超长返回 null。 */
function tarHeader(name, size, mtimeMs) {
  let namePart = name
  let prefixPart = ''
  const nameBytes = Buffer.byteLength(name, 'utf8')
  if (nameBytes > 100) {
    const parts = name.split('/')
    // 从最长前缀尝试拆分
    let prefix = ''
    let rest = ''
    for (let i = parts.length - 1; i >= 1; i--) {
      const candPrefix = parts.slice(0, i).join('/')
      const candRest = parts.slice(i).join('/')
      if (Buffer.byteLength(candPrefix, 'utf8') <= 155 && Buffer.byteLength(candRest, 'utf8') <= 100) {
        prefix = candPrefix
        rest = candRest
        break
      }
    }
    if (!rest) return null
    prefixPart = prefix
    namePart = rest
  }

  const header = Buffer.alloc(512)
  writeAscii(header, 0, 100, namePart)
  writeOctal(header, 100, 8, 0o644)
  writeOctal(header, 108, 8, 0)
  writeOctal(header, 116, 8, 0)
  writeOctal(header, 124, 12, size)
  writeOctal(header, 136, 12, Math.floor(mtimeMs / 1000))
  header.fill(0x20, 148, 156) // chksum 先填空格
  header[156] = 0x30 // typeflag '0' 普通文件
  writeAscii(header, 157, 100, '') // linkname
  writeAscii(header, 257, 6, 'ustar')
  header[262] = 0x00
  writeAscii(header, 263, 2, '00')
  writeAscii(header, 265, 32, '') // uname
  writeAscii(header, 297, 32, '') // gname
  writeOctal(header, 329, 8, 0) // devmajor
  writeOctal(header, 337, 8, 0) // devminor
  if (prefixPart) {
    writeAscii(header, 345, 155, prefixPart)
  }
  // 计算校验和
  let sum = 0
  for (let i = 0; i < 512; i++) sum += header[i]
  writeAscii(header, 148, 8, sum.toString(8).padStart(6, '0') + '\0 ')
  return header
}

/**
 * 把目录打包成 tar.gz Buffer。
 * @param {object} [options] 支持 skillMarkdown：注入一个 SKILL.md 让 SafeSkill 识别为 Skill 格式。
 * @returns {{ buffer: Buffer, fileCount: number, truncated: boolean }}
 */
export async function packDirectoryToTarGz(root, options) {
  const opts = { ...DEFAULT_OPTIONS, ...options }
  const { files, truncated } = await collectFiles(root, opts)
  const chunks = []
  let fileCount = 0

  const appendFile = (rel, content, mtimeMs) => {
    const header = tarHeader(rel, content.length, mtimeMs)
    if (header === null) return
    chunks.push(header)
    chunks.push(content)
    const pad = (512 - (content.length % 512)) % 512
    if (pad > 0) chunks.push(Buffer.alloc(pad))
    fileCount++
  }

  // SafeSkill 以「AI Agent Skill」为检测对象，需要一个 SKILL.md 作为格式入口。
  if (opts.skillMarkdown) {
    appendFile('SKILL.md', Buffer.from(opts.skillMarkdown, 'utf8'), Date.now())
  }

  for (const f of files) {
    const content = await readFile(f.abs)
    appendFile(f.rel, content, f.mtimeMs)
  }
  chunks.push(Buffer.alloc(1024)) // 两个空块结束
  const tar = Buffer.concat(chunks)
  return { buffer: gzipSync(tar), fileCount, truncated }
}

/* ------------------------------------------------------------------ */
/* zip（stored 模式，零依赖）—— SafeSkill 的示例提交格式是 zip。              */
/* ------------------------------------------------------------------ */

function crc32(buf) {
  let crc = 0xffffffff
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i]
    for (let j = 0; j < 8; j++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0)
  }
  return (crc ^ 0xffffffff) >>> 0
}

/**
 * 把目录打包成 zip Buffer（stored 模式，不压缩）。
 * @param {object} [options] 支持 skillMarkdown。
 * @returns {{ buffer: Buffer, fileCount: number, truncated: boolean }}
 */
export async function packDirectoryToZip(root, options) {
  const opts = { ...DEFAULT_OPTIONS, ...options }
  const { files, truncated } = await collectFiles(root, opts)
  const chunks = []
  const central = []
  let offset = 0
  let fileCount = 0

  const addFile = (name, content) => {
    const nameBuf = Buffer.from(name, 'utf8')
    const crc = crc32(content)
    const lfh = Buffer.alloc(30)
    lfh.writeUInt32LE(0x04034b50, 0)
    lfh.writeUInt16LE(20, 4)
    lfh.writeUInt16LE(0, 6)
    lfh.writeUInt16LE(0, 8) // method 0 = stored
    lfh.writeUInt16LE(0, 10)
    lfh.writeUInt16LE(0x21, 12) // 2001-01-01
    lfh.writeUInt32LE(crc, 14)
    lfh.writeUInt32LE(content.length, 18)
    lfh.writeUInt32LE(content.length, 22)
    lfh.writeUInt16LE(nameBuf.length, 26)
    lfh.writeUInt16LE(0, 28)
    chunks.push(lfh, nameBuf, content)

    const cd = Buffer.alloc(46)
    cd.writeUInt32LE(0x02014b50, 0)
    cd.writeUInt16LE(20, 4)
    cd.writeUInt16LE(20, 6)
    cd.writeUInt16LE(0, 8)
    cd.writeUInt16LE(0, 10)
    cd.writeUInt16LE(0, 12)
    cd.writeUInt16LE(0x21, 14)
    cd.writeUInt32LE(crc, 16)
    cd.writeUInt32LE(content.length, 20)
    cd.writeUInt32LE(content.length, 24)
    cd.writeUInt16LE(nameBuf.length, 28)
    cd.writeUInt16LE(0, 30)
    cd.writeUInt16LE(0, 32)
    cd.writeUInt16LE(0, 34)
    cd.writeUInt16LE(0, 36)
    cd.writeUInt32LE(0, 38)
    cd.writeUInt32LE(offset, 42)
    central.push(Buffer.concat([cd, nameBuf]))

    offset += 30 + nameBuf.length + content.length
    fileCount++
  }

  if (opts.skillMarkdown) addFile('SKILL.md', Buffer.from(opts.skillMarkdown, 'utf8'))
  for (const f of files) {
    const content = await readFile(f.abs)
    addFile(f.rel, content)
  }

  const cdStart = offset
  const cdBuf = Buffer.concat(central)
  chunks.push(cdBuf)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(0, 4)
  eocd.writeUInt16LE(0, 6)
  eocd.writeUInt16LE(fileCount, 8)
  eocd.writeUInt16LE(fileCount, 10)
  eocd.writeUInt32LE(cdBuf.length, 12)
  eocd.writeUInt32LE(cdStart, 16)
  eocd.writeUInt16LE(0, 20)
  chunks.push(eocd)

  return { buffer: Buffer.concat(chunks), fileCount, truncated }
}
