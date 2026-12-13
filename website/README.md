# FD Claude Guard 官网与下载站

托管 **FD Claude 安全启动器** 官网介绍与下载页（Cloudflare + GitHub Releases，零绑卡、零额外存储）：

| 组件 | 地址 / 源码 | 职责 |
| :--- | :--- | :--- |
| 官网主站 | `https://rookiebird.org`、`https://www.rookiebird.org` | Cloudflare Workers + Static Assets |
| 安装包 | GitHub Releases（`CaesarLastKing/FD-ClaudeGuard`） | 官方产物与原生 SHA-256 指纹 |
| 边缘 API | [`worker.js`](./worker.js) · `GET /api/releases` | Cloudflare 边缘缓存 10 分钟，防 GitHub 匿名 60 次/小时限流 |
| 诊断站 | `diag.rookiebird.org` | 独立 Worker，互不干扰 |

## 发版与本地预览

- **发新安装包**：打 `v*` Tag 触发 `.github/workflows/release.yml` 即可，无需手动同步；官网 ≤10 分钟经 `/api/releases` 自动刷新版本、直链、包体大小、SHA-256 指纹与历史归档。
- **改官网文案 / 同步 `CHANGELOG.md`**（同步日志 + TS 检查 + Vite 构建 + Cloudflare 发布）：
  ```powershell
  cd website
  npm run deploy
  ```
- **本地预览**：
  ```powershell
  cd website
  npm install
  npm run dev
  ```
