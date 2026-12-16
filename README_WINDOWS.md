# Sakana Code Windows フォーク

sekiya-sato による Windows 対応の変更点と使い方です。ライセンスは [Apache-2.0](LICENSE) です。

## フォーク元からの変更

| 変更 | 内容 |
| --- | --- |
| Windows CLI | MSVC でビルドし、`cli\target\release\sakana.exe` として起動できます。 |
| 認証 | Sakana AI の API キーを Windows 資格情報マネージャーに保存できます。認証ランチャーでは Sakana AI、Sign in with ChatGPT、Open WebUI を初回・切り替え時に選択できます。 |
| PowerShell | Full Access 以外では低整合性レベルで実行し、書き込み先をワークスペースと専用一時フォルダーに制限します。uutils coreutils があれば `ls`、`cp`、`rm` などに GNU オプションを使えます。 |
| ビルド設定 | 埋め込みモジュールの追加パスを Windows ではセミコロンで区切れます。[core の環境変数](core/README.md#environment-variables-excerpt) |
| セッションと CI | Windows でセッションのファイルロックを行い、Windows 固有のビルドとテストを CI で実行します。 |

## Windows 11 でビルド

- Rust の MSVC ツールチェーンと、Visual Studio Build Tools の「C++ によるデスクトップ開発」が必要です。
- Git for Windows を使用します。開発者モードを有効にし、クローン前に `git config --global core.symlinks true` を設定してください。`core/embedded_wasm/` のリンクは `std_modules/` のビルド済みモジュールを指します。
- 必要に応じて [uutils coreutils](https://github.com/uutils/coreutils) を `PATH` に追加します。

リポジトリ直下の PowerShell で実行します。

```powershell
(Get-Item core\embedded_wasm\edit_file.wasm).LinkType   # SymbolicLink
cargo build --release --manifest-path cli/Cargo.toml
.\cli\target\release\sakana.exe doctor
```

## 認証して起動

既存の Sakana AI API キーだけで使う場合は、`sakana.exe login` で認証できます。[Windows のユーザーガイド](docs/USER_GUIDE_JA.md#windows)

Sakana AI、ChatGPT、Open WebUI を選択・切り替えする場合は、[認証ランチャーの手順](integrations/chatgpt/README.md)に従ってください。ChatGPT はブラウザ認証に対応し、Open WebUI は接続先、API キー、モデルを設定できます。

## Windows の実行制限

Full Access 以外では、PowerShell の読み取りは制限されません。書き込みはワークスペースと専用一時フォルダーに限られ、実行にはネットワークを許可する必要があります。プロジェクトフォルダーを開いて使用してください。適用される制限は `sakana.exe doctor` で確認できます。

[トップの README](README.md) · [Windows 対応の作業記録](20261216_windows対応.md) · [ChatGPT 認証の作業記録](20261216_ChatGPT認証対応.md)
