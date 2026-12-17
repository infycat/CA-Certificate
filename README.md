<h1><img src="assets/ca-certificate.png" width="72" height="72" align="absmiddle" alt=""> CA Certificate</h1>

[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-blue.svg?style=flat-square)](https://github.com/infycat/CA-Certificate/releases/latest)
[![Latest release](https://img.shields.io/github/v/release/infycat/CA-Certificate?style=flat-square)](https://github.com/infycat/CA-Certificate/releases)
[![MIT Licensed](https://img.shields.io/badge/license-MIT-brightgreen.svg?style=flat-square)](LICENSE)

Windows 本機 X.509 憑證與私鑰管理器：以圖形介面管理金鑰、憑證簽名請求（CSR）、憑證模板與簽發結果，並可在本機提供 MCP 端點，讓相容的 AI 客戶端查詢憑證資料或執行已配置的憑證工作流程。

[下載 Windows x64 成品（Latest Release）](https://github.com/infycat/CA-Certificate/releases/latest) · [所有版本](https://github.com/infycat/CA-Certificate/releases)

> [!IMPORTANT]
> **安全與免責聲明（下載前請先閱讀）**
> - 這是本機憑證管理與測試工具，**不是**面向公開網際網路的 CA 服務，也不代表任何公開信任機構的背書。
> - 私鑰以**未加密 PEM** 儲存，程式不會替你加密。請限制檔案存取、自行備份，並只匯入你有權管理的憑證與私鑰。
> - MCP 端點預設綁定 `127.0.0.1:8765`，**沒有任何驗證機制**，只應在本機使用；請勿改綁 `0.0.0.0`、公開網路或未受信任的網段。任何能連到端點的客戶端都可呼叫使用目前載入私鑰的簽發操作。
> - 內建鏈檢視不等同瀏覽器或作業系統的完整信任判定，也不會取代即時 OCSP/CRL 狀態查詢。
> - 使用者須自行遵守憑證政策、相關法規及所管理 CA 的授權範圍；因使用本工具造成的憑證、私鑰或資料損失，由使用者自行承擔。

## 系統需求

| 項目 | 下載版 | 從原始碼建置 |
| --- | --- | --- |
| 作業系統 | Windows x64（其他平台目前沒有預建成品） | Windows |
| Python | 不需要另行安裝 | Python 3.14（現行 README 所述；倉庫暫無 manifest 佐證） |
| 相依套件 | 已包含於發行包 | 執行時 `cryptography`、`mcp`、`uvicorn`（見 `requirements.txt`）；建置時另需 `PyInstaller` |
| CA 資料 | 自行提供 CA 憑證與私鑰；發行包不附任何 CA 私鑰或案例憑證資料 | 同左 |

## 快速開始

1. 從 [Latest Release](https://github.com/infycat/CA-Certificate/releases/latest) 下載 `CA-Certificate-v1.0.0-windows-x64.zip`。
2. 解壓縮後執行 `NixGCCertManager.exe`，不需要另行安裝 Python。
3. 將你的 CA 憑證與私鑰放進執行檔旁的 `pki/` 資料夾**第一層**（不掃描子資料夾），重新啟動或重新整理後載入。檔名規則很重要：
   - 憑證：`myca.pem`（或 `.crt`／`.cer` 結尾），檔名不要含 `chain`，含 `chain` 的檔案會被跳過。
   - 私鑰：必須命名為 `myca.key.pem` 或 `myca.key`；單純叫 `myca.pem` 的私鑰不會被當私鑰載入。
   - 內容必須是 PEM 格式（DER 二進位無法載入）；私鑰須為未加密的 EC 或 RSA 私鑰，加密私鑰無法載入。解析失敗的檔案會被靜默略過，不會報錯。
   - 也可以用 GUI 選單「匯入憑證 PEM…／匯入私鑰…」匯入，但 GUI 匯入只在當次工作階段有效，重新整理或重啟後即消失；要持久保存請用上面的 `pki/` 方式。
4. 在介面中選擇簽發者（須有對應 CA 憑證及可用私鑰，工具會以公鑰指紋配對）與模板，設定 Common Name、組織欄位、SAN、有效天數及序號後簽發；或匯入既有 CSR，由選定 CA 簽發。
5. 簽發結果以 PEM 寫入 `issued/`，並重新載入清單供檢視簽章鏈。私鑰檔案未加密，請妥善保管。

## 功能

- **金鑰管理**：匯入及列出 PEM 私鑰，依公鑰指紋與憑證配對。
- **憑證檢視**：查看主體、簽發者、序號、有效期間、CA 約束、用途及 SHA-256 指紋。
- **CSR 建立與簽發**：以現有金鑰建立 CSR，或由選定 CA 簽發 CSR；保留 CSR 的主體、公鑰與 SAN。
- **憑證簽發**：選擇簽發者與模板，設定 Common Name、組織欄位、SAN、有效天數及序號，產生新憑證與金鑰，或依選項沿用既有金鑰。
- **常用模板**：TLS 伺服器、TLS 伺服器與用戶端、用戶端認證、程式碼簽章、中間 CA、根 CA。
- **鏈檢視與匯出**：檢視可建立的簽章鏈，匯出 PEM 憑證或鏈資料。
- **MCP 整合**：GUI 啟動時可在背景提供本機 MCP 服務，包含列出簽發者與模板、建立 CSR、簽發及檢視憑證等工具。

## 憑證簽發流程

```mermaid
flowchart TD
    A[選擇 CA 金鑰與其憑證] --> B{輸入來源}
    B -->|直接建立| C[填寫主體、SAN、有效期與模板]
    B -->|既有 CSR| D[驗證 CSR 簽章並讀取主體、公鑰、SAN]
    C --> E[建立或沿用主體金鑰]
    D --> F[沿用 CSR 公鑰]
    E --> G[組合 X.509 欄位與擴充]
    F --> G
    G --> H[以 CA 私鑰簽署憑證]
    H --> I[寫入 issued 資料夾]
    I --> J[重新載入清單並檢視簽章鏈]
```

生成邏輯要點：模板設定 Basic Constraints、Key Usage、Extended Key Usage 等 X.509 擴充；直接簽發可產生新金鑰或依選項沿用 CA 金鑰，CSR 簽發採用 CSR 內的公鑰並先驗證 CSR 自身簽章；EC 金鑰使用 SHA-384，RSA 金鑰使用 SHA-256 簽署。

## MCP 端點

| 項目 | 值 |
| --- | --- |
| 位址 | `http://127.0.0.1:8765/mcp`（GUI 啟動時自動提供，可在 MCP 對話框改 host／port） |
| 傳輸 | Streamable HTTP（JSON 回應） |
| 驗證 | **無**。任何能連到端點的客戶端都可呼叫全部工具 |
| 可用時機 | 只有程式執行時 |
| 工具（8 個） | `list_issuers`、`list_templates`、`issue_certificate`、`create_csr`、`sign_csr`、`inspect_certificate`、`export_chain_bundle`、`reload_store` |

支援 Streamable HTTP 的 MCP 客戶端可參考以下設定（欄位名稱依客戶端而異）：

```json
{
  "mcpServers": {
    "ca-certificate": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

請勿將端點改綁 `0.0.0.0` 或公開網路；簽發操作使用目前載入的資料與私鑰。另有獨立入口 `nixgc_cert_mcp.py`：預設 stdio 傳輸，加 `--http PORT` 改走 Streamable HTTP（`--host` 預設 `127.0.0.1`）。

## 資料目錄

程式從執行檔旁的資料夾載入使用者資料：

| 目錄 | 用途 |
| --- | --- |
| `csr/` | CSR 檔案 |
| `issued/` | 新簽發的憑證與私鑰 |
| `pki/` | 使用者 CA 憑證與私鑰（放第一層，命名規則見「快速開始」步驟 3） |

發行檔不含本機研究資料、憑證資料庫、私鑰、設定檔或執行日誌。產生的私鑰保存在本機，程式不會替你加密 PEM 私鑰。

## 從原始碼建置

在 Windows、Python 3.14 環境安裝相依套件後，於專案目錄執行：

```powershell
pip install -r requirements.txt pyinstaller
python build_exe.py --only gui
```

執行時相依套件只有 `cryptography`、`mcp`、`uvicorn` 三個（已列入 `requirements.txt`，未固定版本）；`PyInstaller` 只在建置時需要。GUI 另需含 Tk 的 Python 環境。

建置輸出預設為 onedir 模式：`dist/NixGCCertManager/NixGCCertManager.exe`（連同 `_internal` 等相依檔案）；加 `--onefile` 則輸出單檔 `dist/NixGCCertManager.exe`。注意程式從執行檔所在資料夾旁的 `pki/` 載入資料，onedir 模式下 `pki/` 要放在 `dist/NixGCCertManager/` 裡面。建置不會自動帶入你的憑證資料；發行前請確認執行檔目錄不含私人資料。

## 專案結構

```text
cert_manager.py    Tkinter 桌面介面
certstore.py       憑證資料層、CSR、模板、簽發與鏈檢視
mcp_server.py      GUI 共用的 MCP 服務
nixgc_cert_mcp.py  獨立 MCP 啟動入口
build_exe.py       Windows 執行檔建置入口
make_icon.py       應用程式圖示產生
requirements.txt   執行時相依套件
LICENSE            MIT 授權
```

## 限制

- 目前提供 Windows x64 成品；其他平台請由原始碼自行建置及驗證。
- 私鑰以未加密 PEM 儲存；目前沒有 PKCS#12 匯入、HSM 整合或 CRL 產生功能。
- 內建鏈檢視不會進行完整系統信任庫判定或即時撤銷狀態查詢。
- 這是本機憑證管理與測試工具，不是面向公開網際網路的 CA 服務。

## 版本

- **v1.0.0** — 首個 Windows x64 發行包，包含憑證管理 GUI 與內建 MCP 服務。

查看[所有 Releases](https://github.com/infycat/CA-Certificate/releases)取得版本記錄及校驗資訊。

## 授權

本項目以 [MIT License](LICENSE) 開源。授權只涵蓋本倉庫的程式碼與文件，不涵蓋使用者自行匯入的 CA 憑證、私鑰或第三方資產；使用本工具簽發或管理憑證時，仍須遵守相關法規及所管理 CA 的授權範圍，見上方「安全與免責聲明」。
