# Sakana Code

<a href="https://sakana.ai/"><img src="https://img.shields.io/badge/by%20sakana.ai-E10600" alt="by sakana.ai" /></a>
<a href="https://crates.io/crates/sakanacode"><img src="https://img.shields.io/crates/v/sakanacode?label=crates.io%20(cli)" alt="sakanacode on crates.io" /></a>
<a href="https://crates.io/crates/sakanacode-core"><img src="https://img.shields.io/crates/v/sakanacode-core?label=crates.io%20(core)" alt="sakanacode-core on crates.io" /></a>
<a href="https://crates.io/crates/sakanacode-sdk"><img src="https://img.shields.io/crates/v/sakanacode-sdk?label=crates.io%20(sdk)" alt="sakanacode-sdk on crates.io" /></a>
<a href="https://github.com/SakanaAI/SakanaCode/blob/main/LICENSE"><img src="https://img.shields.io/github/license/SakanaAI/SakanaCode" alt="license file" /></a>

<p align="center">
  <img src="assets/logo.png" alt="Sakana Code" width="128" />
</p>

## このフォークでの変更

sekiya-sato による [Sakana Code](https://github.com/SakanaAI/SakanaCode) の Windows 対応フォークです。ライセンスは Apache-2.0 です。

- [Windows 11 のビルド手順](#windows-11-build-from-source)。MSVC での CLI ビルド、Windows 資格情報マネージャー、PowerShell の実行制限を追加しました。
- [Windows の認証ランチャー](integrations/chatgpt/README.md)。Sakana AI API キーと Sign in with ChatGPT を選択・切り替えできます。ChatGPT のブラウザ認証は自動コールバックと認可後 URL の貼り付けに対応します。
- [core の埋め込みモジュール設定](core/README.md#environment-variables-excerpt)。追加モジュールのパス区切りを Windows に対応させました。

このフォークの動作は保証されません。

<p align="center">
  <a href="#install">install</a> · <a href="#documentation">docs</a> · <a href="core/README.md">core/</a> · <a href="cli/README.md">cli/</a> 
</p>

An open-source coding agent built for extensibility. This repository contains 
the `sakana` CLI and the `sakanacode-core` Rust library.

<p align="center">
  <img src="assets/cli.png" alt="Sakana Code terminal with the prompt: Create a realistic, interactive 3D school of fish in Three.js." width="640" />
</p>

## Install

### CLI from official releases (macOS, Linux)

```sh
curl -fsSL https://dl.code.sakana.ai/cli/install.sh | sh
```

(This installer requires `curl`, `tar`, `gzip`, `mktemp` and `sha256sum` (or 
`shasum`) to be installed.)

Then sign in and start a session:

```sh
sakana login
sakana
```

On a headless or SSH host, `sakana login --manual` accepts a pasted API key;
setting `SAKANA_API_KEY` skips the login step entirely.

The installer places `sakana` in `~/.local/bin` and adds that directory to
your shell's PATH. The installed CLI keeps itself up to date; see
[Updates](cli/README.md#updates). `sakana doctor` reports whether this machine
can enforce the sandbox (on Linux, Landlock on kernel 6.2+; bubblewrap is used
for extra protection when available).

### CLI from crates.io

```sh
cargo install sakanacode
```

### Build CLI from source

See [cli/README.md](cli/README.md).

### Windows 11 (build from source)

> This section describes the Windows support added in this fork.

There is no Windows installer yet. You need:

- Rust with the MSVC toolchain (`rustup`, plus Visual Studio Build Tools with
  "Desktop development with C++").
- Git for Windows, with symbolic links on: turn on Developer Mode
  (Settings → System → For developers) and run
  `git config --global core.symlinks true` **before** cloning.
  `core/embedded_wasm/` holds links to the prebuilt modules in `std_modules/`;
  without links, the build cannot embed them.
- Optional: [uutils coreutils](https://github.com/uutils/coreutils) on `PATH`.
  The PowerShell tool then runs `ls`, `cp`, `rm` and friends as those programs
  (GNU options) instead of the PowerShell aliases.

```powershell
git clone https://github.com/<you>/SakanaCode; cd SakanaCode
(Get-Item core\embedded_wasm\edit_file.wasm).LinkType   # SymbolicLink
cargo build --release --manifest-path cli/Cargo.toml
.\cli\target\release\sakana.exe login    # yourself, in your own PowerShell
.\cli\target\release\sakana.exe doctor
```

The API key goes to Windows Credential Manager; see the
[User Guide](docs/USER_GUIDE.md#windows) for signing in safely. Outside Full
Access, shell commands run at Low integrity: they can write only inside the
workspace (where `.git/hooks`, `.git/config` and the like stay protected) and
their own temporary folder, but reads are not confined, and the network must
be allowed (`sakana doctor` reports what is enforced). Open a project folder,
not your home folder: the sandbox refuses to make home writable.

To choose or switch between a Sakana AI API key and Sign in with ChatGPT,
see the [Windows authentication launcher](integrations/chatgpt/README.md).

### Desktop app from official releases (macOS)

For official desktop app builds based on this core, see <https://sakana.ai/code>.

## Documentation

- **[User Guide (English)](docs/USER_GUIDE.md#2-interactive-cli-sakana-tui) / [ユーザーガイド (日本語)](docs/USER_GUIDE_JA.md#2-対話型-clisakana-tui):** Setup, interactive CLI, headless scripting, permissions, and configuration.
- **[CLI Reference](cli/README.md):** Commands, slash commands, keybindings, and headless flags.
- **[Core library](core/README.md):** Rust API, build and test instructions, and TypeScript bindings.

## Support & contributing

- **[Support](SUPPORT.md):** Usage questions, bug reports, and where to get help.
- **Contributing Guide:** [English](CONTRIBUTING.md) | [日本語](CONTRIBUTING_JA.md)

## Product status

The Sakana Code core library and CLI are experimental software
from Sakana AI K.K. Features may change, and we do not guarantee support
response times or a fixed release schedule.

Sakana CodeのコアライブラリおよびCLIは、Sakana AI株式会社による実験的なソフトウェア（Experimental Software）です。機能は予告なく変更される場合があり、サポートの応答時間や一定のリリーススケジュールを保証するものではありません。

## Legal & Policies

- **Privacy Policy:** [English](PRIVACY_POLICY.md) | [日本語](PRIVACY_POLICY_JA.md)
- **Security Policy:** [English](SECURITY.md) | [日本語](SECURITY_JA.md)

## License

Copyright 2026 Sakana AI K.K. First-party code in this repository is licensed
under the [Apache License, Version 2.0](LICENSE). Third-party code and assets
keep their own licenses.

The copied Wasmtime WIT files retain their
[upstream license](core/third_party/wasmtime-wasi-http-46.0.1_wit/LICENSE).
With our official binary build, running `sakana show-third-party-licenses`
displays the license terms of all dependent software packages.
