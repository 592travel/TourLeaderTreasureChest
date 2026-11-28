# 排房系統：網頁佈署（帳號密碼 + 使用者資料庫）

登入畫面輸入帳號與密碼；帳號存在 Cloudflare D1 資料庫，由管理員在 `/admin` 網頁新增、停用、重設密碼、刪除。
免費方案即可（小團隊用量遠低於免費額度，實際以 Cloudflare 官網為準）。

## 資料夾內容
- `index.html`：排房系統（單一檔案）
- `_worker.js`：登入、使用者管理、權限檢查（Cloudflare Pages「Advanced mode」）
- `schema.sql`：資料庫建表語法（貼到 D1 Console 執行一次）
- `README.md`：本說明

## 佈署步驟（約 10 分鐘）
1. 登入 Cloudflare → **Workers & Pages** → **D1 SQL database** → **Create**，名稱例如 `roomplanner-db`。
2. 進入這個資料庫 → **Console**，把 `schema.sql` 的全部內容貼上，執行（Execute）。
3. **Workers & Pages** → **Create** → **Pages** → **Upload assets**，專案名稱自訂，把整個 `web-deploy` 資料夾拖進去，按 **Deploy site**。
4. 進入該 Pages 專案 → **Settings** → **Bindings** → **Add** → **D1 database**：
   - Variable name 填 `DB`（一定要是這個名字）
   - 資料庫選第 1 步建立的那個 → Save
5. 同一頁 **Variables and secrets** 新增（類型選 Secret）：
   - `SESSION_SECRET`：隨機長字串（32 字以上，用密碼產生器產生即可）
   - `ADMIN_PASSWORD`：管理員密碼
   - `ADMIN_USER`（可不填）：管理員帳號，沒填預設 `admin`
6. 設定只對新的部署生效，所以**把資料夾再上傳一次**（Deployments → Create new deployment）。
7. 開啟 `https://專案名稱.pages.dev/login`，用管理員帳號登入，再到 `/admin` 新增使用者，把帳號密碼交給對方。

> Cloudflare 後台選單名稱偶爾會調整，找不到時請以官方 Pages「Direct Upload」「Bindings」文件為準。
> 出現「尚未綁定資料庫」或「尚未設定 SESSION_SECRET」代表第 4～6 步還沒完成。

## 日常管理（/admin）
- **新增使用者**：帳號可用文字、數字與 `. _ @ -`（最多 32 字，不分大小寫）；密碼至少 6 碼；備註可寫是誰。
- **重設密碼**：忘記密碼就重設；系統不儲存明碼，所以無法「查看」密碼。
- **停用／啟用／刪除**：生效立即，對方目前的登入也會馬上失效。
- 管理員帳密放在環境變數（不在資料庫）；想改管理員密碼，改 `ADMIN_PASSWORD` 後重新部署。

## 安全設計
- 密碼用 PBKDF2-SHA256（加鹽、100,000 次）雜湊儲存，資料庫外洩也看不到明碼。
- 登入狀態是簽章 Cookie（HttpOnly、Secure、30 天）；改密碼、停用、刪除後舊登入立即失效。
- 同一帳號 10 分鐘內連續失敗 5 次會暫時鎖定。
- 管理介面需管理員身分，並檢查請求來源，防止被其他網站偷發請求。
- 網址一定是 HTTPS（`pages.dev` 預設如此）。

## 注意
- 排房、名單、抽籤資料只存在每個人**自己的瀏覽器**，不會上傳到資料庫。同一支手機、同一個瀏覽器換帳號登入，會看到同一份本機資料；想分開請用不同瀏覽器或無痕視窗。
- 資料庫只存「帳號與密碼雜湊」，不存任何排房資料。
- 樣式透過網路載入 Tailwind，使用時需要連網。
- 之後更新功能：把新的 `index.html` 覆蓋進資料夾，再上傳一次即可，帳號資料庫與設定都不用重做。
