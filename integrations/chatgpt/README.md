# Windows 版 Sakana Code の認証

この認証ランチャーは Windows フォークで追加しました。

.NET 10 とビルド済みの `cli\target\release\sakana.exe` が必要です。リポジトリ直下の PowerShell で実行します。

```powershell
dotnet build .\integrations\chatgpt\SakanaAuth.csproj -c Release
$auth = '.\integrations\chatgpt\bin\Release\net10.0-windows\sakana-auth.exe'
& $auth login
& $auth run
```

`login` は初回と切り替えに共通です。Sakana AI API キー、Sign in with ChatGPT、Open WebUI から選択します。Sakana AI のキーは Windows に保存済みのものも利用できます。ChatGPT はブラウザで同意すると CLI に戻ります。戻れない場合は CLI で `P` を押し、ブラウザの認可後の URL 全体を貼り付けて Enter を押します。`login --paste-url` で貼り付けを最初から選べます。切り替えは次回の `run` から適用されます。

## Open WebUI を設定する

1. `& $auth login` で `3` を押します。
2. Open WebUI の URL を入力します。例は `http://192.168.9.244:3000` です。ランチャーが `/openai` を補います。
3. Open WebUI で発行した API キーを入力します。入力内容は画面に表示されません。
4. 一覧から既定モデルの番号か ID を入力します。例は `qwen3.5-2b` です。

同じ接続先を設定し直すときは、URL とキーの入力欄で Enter を押すと保存済みの値を使えます。接続先を変えた場合は、その接続先のキーを入力してください。保存したモデルは `run` で使われ、`run --model <モデルID>` でその回だけ上書きできます。対象モデルは Open WebUI の `/openai/responses` で応答できるものを選んでください。

## 応答を確認する

認証後にモデル一覧と応答を確認します。接続先を切り替えた後も同じコマンドで確認できます。

```powershell
& $auth models
& $auth run --permission-mode read-only exec '「接続OK」とだけ答えてください。'
```

別の場所に置いた CLI を使う場合は `SAKANA_EXE` にそのパスを設定します。認証情報は現在の Windows ユーザーの DPAPI で暗号化し、`%LOCALAPPDATA%\SakanaCode\Auth` に保存します。ランチャーから起動した CLI はプロバイダーごとの設定ディレクトリを使用します。

模擬サーバーによる Windows の結合テストは次のコマンドで実行できます。

```powershell
dotnet run --project .\integrations\chatgpt\tests\SakanaAuth.Tests.csproj -c Release
```
