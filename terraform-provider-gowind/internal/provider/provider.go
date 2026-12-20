// Package provider 实现 GoWind IAM Terraform Provider。
package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/tx7do/go-wind-iam/terraform-provider-gowind/internal/apiclient"
)

// 环境变量兜底（CI 惯例：配置留空时读环境）。
const (
	EnvEndpoint    = "GOWIND_ENDPOINT"
	EnvUsername    = "GOWIND_USERNAME"
	EnvPassword    = "GOWIND_PASSWORD"
	EnvAESKey      = "GOWIND_AES_KEY"
	DefaultAESKey  = "f51d66a73d8a0927" // 与前端 VITE_AES_KEY 同源的开发默认值
	DefaultEncrypt = true
)

// GowindProviderModel provider 配置块。
type GowindProviderModel struct {
	Endpoint      types.String `tfsdk:"endpoint"`        // 如 http://localhost:5600
	Username      types.String `tfsdk:"username"`        // 管理员账号
	Password      types.String `tfsdk:"password"`        // 管理员密码（明文；传输时 AES 加密）
	AESKey        types.String `tfsdk:"aes_key"`         // AES-128-CBC 密钥（16 字节）；省略用开发默认
	EncryptPassword types.Bool `tfsdk:"encrypt_password"` // 密码是否加密传输（默认 true）
}

func New() provider.Provider {
	return &gowindProvider{}
}

type gowindProvider struct{}

func (p *gowindProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "gowind"
	resp.Version = "0.1.0"
}

func (p *gowindProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "GoWind IAM 统一认证中心 Terraform Provider。管理应用接入（OIDC 客户端 / SAML SP）等资源；" +
			"认证走管理员账号密码登录换 JWT。",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "admin 服务基址，如 `http://localhost:5600`。也可用环境变量 `GOWIND_ENDPOINT`。",
				Optional:            true,
			},
			"username": schema.StringAttribute{
				MarkdownDescription: "管理员账号。也可用环境变量 `GOWIND_USERNAME`。",
				Optional:            true,
			},
			"password": schema.StringAttribute{
				MarkdownDescription: "管理员密码（明文写入配置不推荐，用环境变量 `GOWIND_PASSWORD`）。",
				Optional:            true,
				Sensitive:           true,
			},
			"aes_key": schema.StringAttribute{
				MarkdownDescription: "登录密码 AES-128-CBC 加密密钥（16 字节）。省略用部署默认值。",
				Optional:            true,
				Sensitive:           true,
			},
			"encrypt_password": schema.BoolAttribute{
				MarkdownDescription: "密码是否 AES 加密传输（默认 true；仅当部署关闭加密时设 false）。",
				Optional:            true,
			},
		},
	}
}

func (p *gowindProvider) Configure(
	ctx context.Context,
	req provider.ConfigureRequest,
	resp *provider.ConfigureResponse,
) {
	var cfg GowindProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	endpoint := orEnv(cfg.Endpoint.ValueString(), EnvEndpoint)
	username := orEnv(cfg.Username.ValueString(), EnvUsername)
	password := orEnv(cfg.Password.ValueString(), EnvPassword)
	aesKey := orEnv(cfg.AESKey.ValueString(), EnvAESKey)
	encrypt := DefaultEncrypt
	if !cfg.EncryptPassword.IsNull() {
		encrypt = cfg.EncryptPassword.ValueBool()
	}

	if endpoint == "" || username == "" || password == "" {
		resp.Diagnostics.AddError(
			"缺少连接配置",
			"endpoint / username / password 必须提供（provider 块或 GOWIND_ENDPOINT / GOWIND_USERNAME / GOWIND_PASSWORD 环境变量）",
		)
		return
	}
	if aesKey == "" {
		aesKey = DefaultAESKey
	}

	client, err := apiclient.New(apiclient.Config{
		Endpoint:   endpoint,
		Username:   username,
		Password:   password,
		AESKey:     aesKey,
		EncryptPwd: encrypt,
	})
	if err != nil {
		resp.Diagnostics.AddError("初始化 GoWind IAM 客户端失败", err.Error())
		return
	}
	resp.DataSourceData = client
	resp.ResourceData = client
}

func (p *gowindProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewApplicationResource,
	}
}

func (p *gowindProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewApplicationDataSource,
	}
}

func (p *gowindProvider) ConfigValidators(_ context.Context) []provider.ConfigValidator { return nil }

// orEnv 取配置值；为空回退环境变量。
func orEnv(v, envKey string) string {
	if v != "" {
		return v
	}
	return os.Getenv(envKey)
}
