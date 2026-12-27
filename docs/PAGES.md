# Static Online Demo Portal / 静态在线演示站点指南（v1.1.0）

v1.1.0 新增 `studio.html` 的 RFC 6962 离线包含性/一致性证明检查器，以及双语
`ci-cd-integration.md` 与 GitHub Actions / pre-commit / JUnit / SARIF / Markdown
复制片段。浏览器证明验证不依赖服务器或外部 CDN；其他 Studio 功能需运行本地服务。
`site_manifest.json` 同时记录新增文件的字节数与 SHA-256。

正式静态输出保存在 `site/`，可执行 `python scripts/build_pages_site.py --output-dir site`
重新生成。原有 `_site` 默认输出及已有构建接口保持兼容。

`scripts/build_pages_site.py` 将仓库实测离线审计报告封装为零外部 CDN 依赖的双语静态门户目录（包含架构与指标主页 `index.html`、完整交互式 `visual_audit_dashboard.html`、`.nojekyll` 与 `site_manifest.json`），可直接托管于 **GitHub Pages**（`https://2242575991.github.io/AegisMark/`）或 **Gitee / GitCode Pages** 镜像。

## 1. Local build & preview / 本地构建与预览

```powershell
# 复用已生成的实测 examples/visual_audit_dashboard.html 秒级构建静态目录：
python scripts/build_pages_site.py --output-dir _site

# 或重新运行全量实时基准后再打包静态门户：
python scripts/build_pages_site.py --output-dir _site --regenerate-dashboard
```

所有页面仅使用内联 CSS、内联 SVG 架构图、Base64 PNG 数据 URI 与原生脚本，不请求任何外部字体、图标或第三方 CDN，离线环境与内网评审均可完整打开 `_site/index.html`。

## 2. One-click GitHub Pages / 一键开启 GitHub Pages

仓库内置可选手动工作流 [`.github/workflows/pages.yml`](../.github/workflows/pages.yml)（`workflow_dispatch`）：

1. 打开 GitHub 仓库 `Actions` → 选择左侧 **Pages** 工作流 → 点击 **Run workflow**（默认 `publish_gh_pages: true` 自动构建 `_site/` 并推送到 `gh-pages` 分支，同时上传可下载构件包）。
2. 在仓库 `Settings` → `Pages` → `Build and deployment` 中选择 **Deploy from a branch**，分支设为 `gh-pages` / `/(root)` 并保存。
3. 数十秒后即可通过 [`https://2242575991.github.io/AegisMark/`](https://2242575991.github.io/AegisMark/) 在线访问双语门户与内嵌交互式视觉审计仪表盘。

## 3. Gitee / GitCode Pages 镜像同步

将仓库含 `gh-pages` 分支同步至 Gitee 或 GitCode 镜像仓库后，在对应平台的 Pages 服务中选择部署分支 `gh-pages`（根目录 `/`），即可零改动发布国内高速访问镜像。
