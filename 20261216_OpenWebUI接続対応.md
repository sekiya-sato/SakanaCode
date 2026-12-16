# Windows CLI の Open WebUI 接続

認証ランチャーの初回認証・切り替えメニューに Open WebUI を追加した。接続先の `/openai/models` から既定モデルを選び、URL、API キー、モデルを既存の Windows DPAPI プロファイルに保存する。`run` は保存済みモデルを使い、その回の `--model` 指定を優先する。[操作手順](integrations/chatgpt/README.md)

ランチャー追加前の直接接続では、ユーザーが Open WebUI の `qwen3.5-2b` から「接続 OK」の応答を確認した。

Windows の Release ビルドと模擬サーバーでの結合テストは成功した。旧認証プロファイルの読み込み、Sakana AI → OpenAI → Open WebUI → Sakana AI の切り替え、WebUI の保存モデルと一時上書き、設定変更の成功・失敗を確認した。

## 実機確認

- 記録日時は 2026-12-16 16:40:23 JST（UTC+09:00）。
- Open WebUI の接続先と API キー、既定モデル `qwen3.5-2b` をランチャーに設定した。ユーザーがモデル指定なしで `sakana-auth run --permission-mode read-only exec '接続OKとだけ答えてください'` を実行し、保存したモデルが選ばれることを確認した。
- Windows 版 `sakana.exe` v0.2.1 がランチャーのローカル中継を経由して「接続OK」と応答した。CLI 表示の所要時間は 0.6 秒だった。
