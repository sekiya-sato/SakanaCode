# Windows 版 Sakana Code の認証

この認証ランチャーは Windows フォークで追加しました。

.NET 10 とビルド済みの `cli\target\release\sakana.exe` が必要です。リポジトリ直下の PowerShell で実行します。

```powershell
dotnet build .\integrations\chatgpt\SakanaAuth.csproj -c Release
$auth = '.\integrations\chatgpt\bin\Release\net10.0-windows\sakana-auth.exe'
& $auth login
& $auth run
```

`login` は初回と切り替えに共通です。Sakana AI API キーと Sign in with ChatGPT から選択します。Sakana AI のキーは Windows に保存済みのものも利用できます。ChatGPT はブラウザで同意すると CLI に戻ります。戻れない場合は CLI で `P` を押し、ブラウザの認可後の URL 全体を貼り付けて Enter を押します。`login --paste-url` で貼り付けを最初から選べます。切り替えは次回の `run` から適用されます。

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
