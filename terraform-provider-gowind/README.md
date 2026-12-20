# terraform-provider-gowind

GoWind IAM 的 Terraform Provider（独立 Go 模块，不依赖 backend 目录）。

当前支持：

- **资源** `gowind_application`：接入应用（OIDC 客户端 / SAML SP）。`client_id`
  由服务端签发、`client_secret` 仅创建响应返回一次并写入状态。
- **数据源** `gowind_application`：按 `client_id` 引用已有应用。

## 安装（开发形态）

```sh
go build -o terraform-provider-gowind .
```

`~/.terraformrc` 挂 dev_overrides 后直接 `terraform plan`。

## 用法

```hcl
provider "gowind" {
  endpoint = "http://localhost:5600"
  username = "admin"
  password = var.admin_password   # 或环境变量 GOWIND_PASSWORD
}

resource "gowind_application" "portal" {
  name          = "风行官网站点"
  description   = "managed by terraform"
  redirect_uris = ["https://www.fenghang.dev/auth/callback"]
  grant_types   = ["authorization_code", "refresh_token"]
  scopes        = ["openid", "profile", "email"]
  status        = "ON"
}

resource "gowind_application" "saml_sp" {
  name            = "SAML 接入的合作伙伴"
  grant_types     = ["saml"]
  saml_config_json = jsonencode({
    spEntityId = "https://partner.example.com/saml/metadata"
    acsUrl     = "https://partner.example.com/saml/acs"
  })
}

data "gowind_application" "existing" {
  client_id = "fenghang-portal"
}
```

## 认证说明

密码登录与前端同参数：AES-128-CBC 加密传输（`aes_key` 缺省用部署默认值，
生产请显式配置）；JWT 惰性获取，401 自动重登一次。
