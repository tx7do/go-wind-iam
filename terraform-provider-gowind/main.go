// terraform-provider-gowind：GoWind IAM 的 Terraform Provider（独立模块，
// 不进 backend 依赖树）。管理面走 admin REST（/admin/v1/*），认证用
// 管理员账号密码登录换 JWT（密码经 AES-128-CBC 加密传输，与前端同参数）。
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/tx7do/go-wind-iam/terraform-provider-gowind/internal/provider"
)

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "set to true to run the provider with support for debuggers like delve")
	flag.Parse()

	err := providerserver.Serve(context.Background(), provider.New, providerserver.ServeOpts{
		// 协议版本 5（TF 0.12+ 全兼容）
		Address: "registry.terraform.io/tx7do/gowind",
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err.Error())
	}
}
