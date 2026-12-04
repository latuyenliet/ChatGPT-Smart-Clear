# ChatGPT Smart Clear

A Tampermonkey userscript for [chatgpt.com](https://chatgpt.com) that does two things:

- **Sensitive data**: finds real secrets (passwords, API keys, tokens, private keys, seed phrases, `.env` values, CVV) in your conversations, shows them masked, and lets you delete the chats that contain them.
- **Storage**: lists the files in your ChatGPT Library with a size breakdown, image previews, view / download / delete.

Everything runs in your browser. Nothing is sent to any server other than chatgpt.com itself, and message contents are never stored.

> Unofficial. It uses ChatGPT's private web API, which is undocumented and can change at any time. Deleting chats and files is real and cannot be undone.

## Install

1. Install [Tampermonkey](https://www.tampermonkey.net/).
2. Open the [raw script](https://raw.githubusercontent.com/latuyenliet/chatgpt-smart-clear/main/chatgpt-smart-clear.user.js) and click **Install**. Tampermonkey will then update it from this repo.
3. Open chatgpt.com. A small launcher button appears; click it to open the panel (collapsed by default, opens on the Storage tab).

## Storage tab

- Click **Sync Library** to build the index. The script never syncs by itself.
- A usage bar shows total size, size per file type (click a type to filter), the **free space** left for your plan, and the 5 largest files.
- Your plan is read from the ChatGPT session; if it cannot be detected it defaults to **Go (4 GB)**, and you can change it in the selector. Limits used: Free 512 MB, Go 4 GB, Plus / Business 20 GB, Enterprise / Edu 25 GB, Pro 100 GB (from OpenAI's help page). The result is an estimate: files in Trash do not count, and files with unknown size are not added.
- Each row has view, download and delete. Images get a thumbnail. Select several rows for bulk delete.
- Labels help you choose what to delete: *Paste* (generic names like `image.png`), *Temp name*, *Possible duplicate* (same name and size only, so check before deleting), *Large file*.

## Sensitive data tab

- Click **Scan / Resume**. Chats are scanned in batches (50 / 100 / 300 per run) to stay under ChatGPT's rate limit; run it again to continue.
- Findings are grouped per conversation with a severity (Critical, High, Review, Info) and a masked value (first 3 and last 3 characters). The eye icon, or **Show full values**, re-fetches the chat to reveal the value; it is kept in memory only and dropped when hidden.
- Obvious false positives are filtered out (code references such as `os.environ[...]`, placeholders such as `YOUR_API_KEY`, test fixtures, and so on). Emails and bank account numbers are deliberately not reported.
- Delete one chat or select several. Deleting a chat does **not** invalidate a leaked key: revoke or rotate it first.

## Rate limits

ChatGPT limits requests per account, and exceeding it can lock you out of your own chats for a while. To avoid that, the script:

- sends no `/backend-api` request when a page loads (only the session lookup ChatGPT's own page already makes) and never runs in the background;
- sends one request about every 1.5 seconds, scans in batches, and paces itself after large chats;
- stops completely, with a cooldown, when ChatGPT answers HTTP 429.

If you are already rate limited, close all chatgpt.com tabs, disable the script, and wait before trying again.

## Privacy

- Data is stored locally in IndexedDB (`chatgpt-smart-clear-local`): file metadata and masked findings only. Raw secret values and message text are never persisted.
- Preview and download URLs are kept in memory only.
- No analytics, no third-party requests.

## Known limits

- The Library file endpoints (download, delete, thumbnails) are partly inferred and may not work for every file. A file that returns 404 on every endpoint after other deletions succeeded is treated as already gone and removed from the list.
- Detection is regex based with validators; it will miss some secrets and can still flag some harmless text. Labels are matched in English.
