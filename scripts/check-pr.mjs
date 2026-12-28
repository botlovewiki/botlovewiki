import { execFileSync } from "node:child_process"
import fs from "node:fs"
import path from "node:path"

const TRUSTED_OWNERS = new Set(["botlovewiki"])
const ALLOWED_CONTENT_EXTS = new Set([
  ".md",
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".avif",
  ".gif",
  ".canvas",
  ".base",
])
const MAX_FILE_BYTES = 20 * 1024 * 1024 // 20 MB (Cloudflare Pages hard limit is 25 MB)

const prAuthor = (process.env.PR_AUTHOR || "").toLowerCase()
const baseRef = process.env.BASE_SHA || ""
const headRef = process.env.HEAD_SHA || "HEAD"

let changedFiles = []
if (baseRef) {
  const out = execFileSync("git", ["diff", "--name-only", baseRef, headRef], {
    encoding: "utf8",
  })
  changedFiles = out
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean)
} else {
  // Local smoke test mode: scan all files in content/
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) walk(full)
      else changedFiles.push(full.replaceAll("\\", "/"))
    }
  }
  if (fs.existsSync("content")) walk("content")
}

const errors = []

const ALLOWED_IFRAME_SRC = [
  /^https:\/\/player\.bilibili\.com\/player\.html\?[^\s"'<>]+$/i,
  /^https:\/\/www\.youtube-nocookie\.com\/embed\/[a-zA-Z0-9_-]+(\?[^\s"'<>]*)?$/i,
]

const DANGEROUS_PATTERNS = [
  { name: "<script> 标签", re: /<\s*script\b/i },
  { name: "javascript: 伪协议", re: /javascript\s*:/i },
  { name: "data:text/html 注入", re: /data\s*:\s*text\/html/i },
  { name: "内联事件处理器 (on*=)", re: /\bon(?:click|load|error|mouseover|focus|blur|input|submit|animationstart|toggle)\s*=/i },
  { name: "危险嵌入式标签 (<object>/<embed>/<form>/<meta>/<link>/<base>/<svg>/<style>)", re: /<\s*(?:object|embed|form|meta|link|base|svg|style)\b/i },
]

for (const file of changedFiles) {
  const isContent = file.startsWith("content/")
  if (!isContent) {
    if (baseRef && !TRUSTED_OWNERS.has(prAuthor)) {
      errors.push(`越权路径：外部 PR 不允许修改非 content/ 文件 -> ${file}`)
    }
    continue
  }

  if (!fs.existsSync(file)) continue

  const stat = fs.statSync(file)
  if (stat.size > MAX_FILE_BYTES) {
    errors.push(`文件过大（超过 20MB 安全上限）：${file} (${(stat.size / 1024 / 1024).toFixed(2)} MB)`)
  }

  const ext = path.extname(file).toLowerCase()
  if (!ALLOWED_CONTENT_EXTS.has(ext)) {
    errors.push(`禁止的文件类型（含 .svg/脚本/压缩包等高风险后缀）：${file}`)
    continue
  }

  if (ext === ".md") {
    const raw = fs.readFileSync(file, "utf8")
    // Strip fenced code blocks before scanning HTML/XSS so documentation code examples don't false-positive
    const textWithoutCodeBlocks = raw.replace(/```[\s\S]*?```/g, "").replace(/~~~[\s\S]*?~~~/g, "")

    for (const { name, re } of DANGEROUS_PATTERNS) {
      if (re.test(textWithoutCodeBlocks)) {
        errors.push(`检测到高风险内容 [${name}]：${file}`)
      }
    }

    // Validate all <iframe> tags strictly against Bilibili / YouTube-nocookie allowlist
    const iframes = textWithoutCodeBlocks.match(/<\s*iframe\b[^>]*>/gi) || []
    for (const tag of iframes) {
      const srcMatch = tag.match(/\bsrc\s*=\s*["']([^"']+)["']/i)
      if (!srcMatch) {
        errors.push(`检测到缺少合法 src 的 <iframe>：${file}`)
        continue
      }
      const src = srcMatch[1].trim()
      const ok = ALLOWED_IFRAME_SRC.some((re) => re.test(src))
      if (!ok) {
        errors.push(`禁止非白名单来源的 <iframe>（仅允许 B 站 player.bilibili.com 与 youtube-nocookie.com）：${file} -> ${src}`)
      }
    }
  }
}

if (errors.length > 0) {
  console.error("❌ PR 安全门禁未通过：\n" + errors.map((e) => "  - " + e).join("\n"))
  process.exit(1)
}

console.log(`✅ PR 安全门禁检查通过（共检查 ${changedFiles.length} 个文件）。`)
