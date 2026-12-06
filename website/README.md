# FD Claude Guard 官网与下载站（Cloudflare + GitHub Releases）

本目录托管 **FD Claude 安全启动器（FD Claude Guard）** 的官方介绍与下载页，零绑卡、零额外存储维护：

- **官网主站（Cloudflare Workers + Static Assets）**：`https://rookiebird.org` 与 `https://www.rookiebird.org`
- **安装包来源**：直接使用 GitHub Releases（`CaesarLastKing/FD-ClaudeGuard`）官方构建产物与原生 SHA-256 指纹
- **边缘元数据缓存**：同源 [`worker.js`](./worker.js) 提供 `GET /api/releases`，在 Cloudflare 边缘缓存 GitHub Releases 列表 10 分钟，彻底避免多人访问触发 GitHub 匿名 60 次/小时 API 限流
- **既有诊断日志 Worker**：保留 `diag.rookiebird.org` 独立运行，互不干扰

---

## 日常使用与发版

1. **发新版本安装包**：
   - 你照常打 `v*` Tag 触发 `.github/workflows/release.yml` 发布 GitHub Release 即可，**无需任何手动同步操作**；
   - 官网会在最多 10 分钟内通过 `/api/releases` 自动刷新为最新版本号、安装包直链、包体大小、GitHub 原生 SHA-256 指纹与历史版本归档。
2. **修改官网文案或同步新版 `CHANGELOG.md` 展示**：
   ```powershell
   cd website
   npm run deploy
   ```
   一条命令即可完成更新日志同步、TypeScript 检查、Vite 构建与 Cloudflare 线上发布。

---

## 本地预览

```powershell
cd website
npm install
npm run dev
```
