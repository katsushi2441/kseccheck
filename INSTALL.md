# 設置手順

**AIエージェント（Claude Code / Codex など）に、このファイルを渡してください。**手順を読んで設置まで進めます。

## 0. 入手して、手元で試す（任意）

```bash
git clone https://github.com/katsushi2441/kseccheck.git
cd kseccheck
php -v                                    # 8.0 以上
php -m | grep -E 'curl|openssl|gd'        # 3つとも出ること（gd は FreeType 付き）
php scripts/check.php https://www.example.com/          # 判定だけ（Markdown の診断書）
php scripts/check.php https://www.example.com/ --json   # 同じ結果を JSON で
```

画面まで試すなら、`public/` で PHP の組み込みサーバーを起動し、ブラウザで `http://127.0.0.1:8080/kseccheck.php` を開きます。

```bash
cp public/kseccheck_config.php.example public/kseccheck_config.php
cd public && php -S 127.0.0.1:8080
```

**注意**：組み込みサーバーは `.htaccess` を読まないので、`ksc_data/` の結果が誰でも読めます。必ず `127.0.0.1` で起動し、手元の確認だけに使ってください。

## 1. ファイルを上げる

サーバーに、FTPで次のファイルを置きます（配布の zip ならその中身、リポジトリなら `public/` の中身を全部）。

```
kseccheck.php                  入口（URLを入れて診断する画面）
kseccheck_engine.php           判定の中身
kseccheck_pro.php              Pro との接続（Pro を使わなくても必要。無いと画面が開きません）
kseccheck_config.php.example   設定の見本（手順2でコピーする）
ksc_assets/                    カード画像の文字・マスコット・ロゴ
ksc_data/.htaccess             ← 忘れると診断結果が外から読めます
```

`kseccheck_mcp.php` はサーバーには要りません（AI から読むときに手元の PC に置くもの）。

**確認**：`https://あなたのサイト/…/ksc_data/.htaccess` を開いて 403 になること。

## 2. 設定ファイルを作る

`kseccheck_config.php.example` をコピーして `kseccheck_config.php` にします。

- **社外から見える場所に置くなら、パスワードを設定してください**（手元で `php scripts/make_password_hash.php 'パスワード'` を実行してハッシュを作り、`KSC_PASSWORD_HASH` に入れる。パスワードを付けずに実行すると使い方が出るだけです）。ログインは置いたフォルダごとに別で、パスワードを続けて10回間違えると、その接続元からは10分ほど受け付けません
- `KSC_ALLOW_PRIVATE` は、社内サイトを診断するときだけ true にします。公開する場所では絶対に true にしません

- AI から結果を読む窓口（MCP）を使うなら `KSC_API_TOKEN` に32字以上の合言葉を入れる（README「AI に読ませる窓口」）。使わないなら書かない（閉じたまま）

## 3. PHP の版と、書き込めるかを確かめる

- PHP 8.0 以上で動かします。レンタルサーバーで PHP の版を指定する場合、**指定の書き方によっては PHP がファイルの持ち主ではないユーザーで動き、`ksc_data/` に書き込めないことがあります**
- **確認**：自社のサイトを1回診断し、`ksc_data/` に `r-….json` ができ、結果ページ（`?r=…`）とカード画像（`?og=…`）が開くこと
- 診断書（Markdown）は結果ページのダウンロードの欄から取れます（`kseccheck.php?url=…&format=md`）
- `http://127.0.0.1/` など内部のアドレスは「内部ネットワークのアドレスに解決されるURLは診断できません」と断られます。故障ではありません（社内サイトを診断するときだけ `KSC_ALLOW_PRIVATE`）

## 4. 人に伝える

`kseccheck.php` のURLを伝えます。**確認していないものを「できました」と言わないでください。**

## 5. Pro を使う場合（顧問契約のお客様）

1. 当社から受け取った鍵を `kseccheck_config.php` の `KSC_PRO_URL` / `KSC_PRO_KEY` に書く
2. 自社のサイトを1回診断し、結果ページの「Pro の点検」で「所有の確かめを始める」→ 案内どおりにファイルか TXT を置く →「置いたので確かめる」
3. **確認**：「いま測り直す」で Pro の欄に点が出ること
