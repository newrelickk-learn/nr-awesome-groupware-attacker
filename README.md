# nr-awesome-groupware-attacker

`nr-awesome-groupware` に対して疑似的な攻撃トラフィックを生成するツール群です。  
New Relic がどのようなデータを検知・記録するかを学習するための演習環境として使用します。

---

## 概要

このリポジトリは、`nr-awesome-groupware` アプリへの攻撃シナリオをスクリプト化したものです。  
実際の攻撃パターンに近いリクエストを発生させることで、New Relic ダッシュボードやアラートが  
どのように反応するかを確認できます。

> **注意**: 本ツールは学習・演習目的専用です。許可されたシステム以外への使用は禁止です。

---

## ディレクトリ構成

```
attacks/                ← 攻撃スクリプト（bash）
  common.sh             ← 共通変数・関数
  run_all.sh            ← 全スクリプト一括実行
  00_recon.sh           ← 偵察
  01_enum_users.sh      ← ユーザー列挙
  02_bruteforce.sh      ← ブルートフォース
  03_sqli.sh            ← SQLインジェクション試行
  04_xss.sh             ← クロスサイトスクリプティング試行
  05_idor.sh            ← IDOR試行
  06_lfi.sh             ← ローカルファイルインクルード試行
  07_ssrf_cmdi.sh       ← SSRF/コマンドインジェクション試行
  08_file_upload.sh     ← ファイルアップロード試行
  09_mass_assign.sh     ← マスアサインメント試行
  10_deserialize.sh     ← デシリアライズ試行
  11_redirect.sh        ← オープンリダイレクト試行
  12_memory_shape.sh    ← メモリシェイプ試行

nr/                     ← New Relic Terraform（ダッシュボード・アラート）
  main.tf
  variables.tf
  dashboard_base.tf
  dashboard_lv1.tf
  dashboard_lv2.tf
  alerts.tf

playwright/             ← Playwright攻撃シナリオ
plans/                  ← 設計ドキュメント
docker/                 ← Docker設定
```

---

## 使用方法

### 攻撃スクリプトの実行

```bash
# ターゲットURLを設定
export TARGET_URL="http://localhost:8080"

# 個別スクリプトの実行
cd attacks
bash 02_bruteforce.sh

# 全スクリプト一括実行
bash run_all.sh
```

### ZAP スキャンの実行

```bash
bash zap-scan-loop.sh
```

### ループ実行

```bash
bash run-loop.sh
```

---

## New Relic ダッシュボード・アラートのセットアップ

`nr/` ディレクトリ配下の Terraform で、攻撃観測用のダッシュボードとアラートを作成します。  
詳細は [`nr/README.md`](nr/README.md) を参照してください。

```bash
cd nr/
terraform init
terraform apply -var="api_key=NRAK-xxxxxxxxxxxx"
```

---

## 開発ルール

- `attacks/` 以下のスクリプトは `common.sh` の共通変数・関数を利用する
- ターゲットURLは環境変数 `TARGET_URL` で制御し、ハードコードしない
- 新しい攻撃パターンを追加する際は、連番（`13_xxx.sh`）でファイルを作成する
- Terraform の変更は `terraform plan` で差分を確認してから `apply` する
