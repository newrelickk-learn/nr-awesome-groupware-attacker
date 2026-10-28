# nr/ — セキュリティ観測 Terraform

セキュリティ攻撃観測用のダッシュボード3つとアラートポリシー1つ（条件8つ）を管理する。

## 前提

- Terraform >= 1.3
- New Relic Terraform Provider ~> 3.0
- New Relic User API Key（`NRAK-...`）

## ファイル構成

```
nr/
  main.tf             # provider設定
  variables.tf        # account_id, api_key, region
  dashboard_base.tf   # baseサービス用ダッシュボード（3ページ）
  dashboard_lv1.tf    # lv1サービス用ダッシュボード（3ページ）
  dashboard_lv2.tf    # lv2サービス用ダッシュボード（4ページ）
  alerts.tf           # アラートポリシー + 条件 × 8
```

## セットアップ

```bash
cd nr/

# 初期化
terraform init

# プラン確認
terraform plan -var="api_key=NRAK-xxxxxxxxxxxx"

# 適用
terraform apply -var="api_key=NRAK-xxxxxxxxxxxx"
```

API Keyを毎回入力したくない場合は `terraform.tfvars`（gitignore済み）に記述する:

```hcl
api_key = "NRAK-xxxxxxxxxxxx"
```

## ダッシュボード構成

| ダッシュボード | 対象サービス | ページ数 | 主なデータソース |
|---|---|---|---|
| Security - nr-awesome-groupware (base) | `nr-awesome-groupware` | 3 | Transaction, TransactionError |
| Security - nr-awesome-groupware-ext-lv1 | `nr-awesome-groupware-ext-lv1` | 3 | Transaction（カスタム属性: user.id, http.route 等） |
| Security - nr-awesome-groupware-ext-lv2 | `nr-awesome-groupware-ext-lv2` | 4 | AppEvent, SecuritySuspiciousRequest, AbnormalPostShape |

## アラート条件

| 条件名 | 閾値 | 対象 |
|---|---|---|
| ブルートフォース検知 | 5分で30回超 | lv1/lv2 |
| 4xxエラーレートスパイク | 20%超（5分） | 全サービス |
| ハニートークンアクセス | 1回以上 | lv2 |
| high severity イベント急増 | 5分で3回超 | lv2 |
| SQLi 検知 | 1回以上 | lv2 |
| Mass Assignment 検知 | 1回以上 | lv2 |
| SecuritySuspiciousRequest 急増 | 5分で10回超 | lv2 |
| AbnormalPostShape 検知 | 1回以上 | lv2 |

通知チャンネルはポリシー `Security - nr-awesome-groupware` に手動で追加する。
