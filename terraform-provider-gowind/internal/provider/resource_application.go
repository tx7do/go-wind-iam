package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/tx7do/go-wind-iam/terraform-provider-gowind/internal/apiclient"
)

// ApplicationResourceModel gwind_application 资源。
//
// client_id 由服务端签发（apply 后只读输出）；client_secret 仅在创建时产生，
// 写入 Terraform 状态（Sensitive），服务端只存哈希、之后不可再读。
type ApplicationResourceModel struct {
	ID             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	Description    types.String `tfsdk:"description"`
	ClientID       types.String `tfsdk:"client_id"`
	ClientSecret   types.String `tfsdk:"client_secret"`
	RedirectUris   types.List   `tfsdk:"redirect_uris"`
	GrantTypes     types.List   `tfsdk:"grant_types"`
	Scopes         types.List   `tfsdk:"scopes"`
	SamlConfigJson types.String `tfsdk:"saml_config_json"`
	Status         types.String `tfsdk:"status"`
	Remark         types.String `tfsdk:"remark"`
}

func NewApplicationResource() resource.Resource { return &applicationResource{} }

type applicationResource struct {
	client *apiclient.Client
}

func (r *applicationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_application"
}

func (r *applicationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "GoWind IAM 接入应用（OIDC 客户端 / SAML SP）。client_id 服务端签发；" +
			"client_secret 仅创建响应返回一次并写入状态。",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true},
			"name": schema.StringAttribute{
				MarkdownDescription: "应用名称",
				Required:            true,
			},
			"description": schema.StringAttribute{Optional: true, Computed: true},
			"client_id": schema.StringAttribute{
				MarkdownDescription: "协议身份键（服务端签发后不可变）",
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"client_secret": schema.StringAttribute{
				MarkdownDescription: "客户端密钥（仅创建响应返回一次；写入状态）",
				Computed:            true,
				Sensitive:           true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"redirect_uris": schema.ListAttribute{
				MarkdownDescription: "OIDC 回调地址（authorization_code 必填）",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
			},
			"grant_types": schema.ListAttribute{
				MarkdownDescription: "授权类型（authorization_code/refresh_token/client_credentials/device_code/saml）",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
			},
			"scopes": schema.ListAttribute{
				MarkdownDescription: "可申请 scope",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
			},
			"saml_config_json": schema.StringAttribute{
				MarkdownDescription: "SAML SP 配置 JSON（grant_types 含 saml 时必填）",
				Optional:            true,
				Computed:            true,
			},
			"status": schema.StringAttribute{Optional: true, Computed: true},
			"remark": schema.StringAttribute{Optional: true, Computed: true},
		},
	}
}

func (r *applicationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := req.ProviderData.(*apiclient.Client)
	if !ok {
		resp.Diagnostics.AddError("配置类型错误", "ProviderData 不是 *apiclient.Client")
		return
	}
	r.client = client
}

func listToStrings(l types.List) []string {
	out := make([]string, 0, len(l.Elements()))
	for _, e := range l.Elements() {
		if s, ok := e.(types.String); ok {
			out = append(out, s.ValueString())
		}
	}
	return out
}

func stringsToList(ss []string) types.List {
	elements := make([]attr.Value, 0, len(ss))
	for _, s := range ss {
		elements = append(elements, types.StringValue(s))
	}
	l, diags := types.ListValue(types.StringType, elements)
	if diags.HasError() {
		return types.ListNull(types.StringType)
	}
	return l
}

// stringOf raw 值 → String（缺失/非字符串一律落已知空值——apply 后所有
// 属性必须 known，保留 plan 的 unknown 会报 invalid result object）。
func stringOf(raw any) types.String {
	if s, ok := raw.(string); ok && s != "" {
		return types.StringValue(s)
	}
	return types.StringValue("")
}

// listValueOf raw 字符串数组 → List（缺失落空 list）。
func listValueOf(raw any) types.List {
	arr, ok := raw.([]any)
	if !ok {
		return stringsToList(nil)
	}
	ss := make([]string, 0, len(arr))
	for _, e := range arr {
		if s, ok := e.(string); ok {
			ss = append(ss, s)
		}
	}
	return stringsToList(ss)
}

func appPayload(m *ApplicationResourceModel) map[string]any {
	payload := map[string]any{
		"name":        m.Name.ValueString(),
		"description": m.Description.ValueString(),
		"status":      m.Status.ValueString(),
		"remark":      m.Remark.ValueString(),
	}
	if !m.RedirectUris.IsNull() {
		payload["redirectUris"] = listToStrings(m.RedirectUris)
	}
	if !m.GrantTypes.IsNull() {
		payload["grantTypes"] = listToStrings(m.GrantTypes)
	}
	if !m.Scopes.IsNull() {
		payload["scopes"] = listToStrings(m.Scopes)
	}
	if !m.SamlConfigJson.IsNull() && m.SamlConfigJson.ValueString() != "" {
		payload["samlConfigJson"] = m.SamlConfigJson.ValueString()
	}
	return payload
}

// applyAPIToModel API 响应 → 模型（client_secret 不在此回填——读路径拿不到明文）。
func applyAPIToModel(out map[string]any, m *ApplicationResourceModel) {
	m.ID = stringOf(out["id"])
	m.ClientID = stringOf(out["clientId"])
	m.Name = stringOf(out["name"])
	m.Description = stringOf(out["description"])
	m.SamlConfigJson = stringOf(out["samlConfigJson"])
	m.Status = stringOf(out["status"])
	m.Remark = stringOf(out["remark"])
	m.RedirectUris = listValueOf(out["redirectUris"])
	m.GrantTypes = listValueOf(out["grantTypes"])
	m.Scopes = listValueOf(out["scopes"])
}

func (r *applicationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ApplicationResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	out, err := r.client.CreateApplication(appPayload(&plan))
	if err != nil {
		resp.Diagnostics.AddError("创建应用失败", err.Error())
		return
	}
	applyAPIToModel(out, &plan)
	// 一次性 secret：仅创建响应里有
	plan.ClientSecret = stringOf(out["clientSecret"])

	resp.State.Set(ctx, &plan)
}

func (r *applicationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state ApplicationResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, err := r.client.GetApplication(state.ID.ValueString())
	if err != nil {
		if err == apiclient.ErrNotFound {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("读取应用失败", err.Error())
		return
	}
	applyAPIToModel(out, &state)
	resp.State.Set(ctx, &state)
}

func (r *applicationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state ApplicationResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.ID = state.ID
	plan.ClientID = state.ClientID
	plan.ClientSecret = state.ClientSecret

	mask := []string{"name", "description", "redirectUris", "grantTypes", "scopes", "samlConfigJson", "status", "remark"}
	if err := r.client.UpdateApplication(state.ID.ValueString(), appPayload(&plan), mask); err != nil {
		resp.Diagnostics.AddError("更新应用失败", err.Error())
		return
	}
	out, err := r.client.GetApplication(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("读取应用失败", err.Error())
		return
	}
	applyAPIToModel(out, &plan)
	resp.State.Set(ctx, &plan)
}

func (r *applicationResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state ApplicationResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteApplication(state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("删除应用失败", err.Error())
		return
	}
}

// ImportState terraform import gwind_application.<name> <client_id>：
// 协议身份键定位应用行。
func (r *applicationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	app, err := r.client.FindApplicationByClientID(req.ID)
	if err != nil {
		resp.Diagnostics.AddError(
			fmt.Sprintf("未找到 client_id=%s 的应用", req.ID),
			err.Error(),
		)
		return
	}
	id, _ := app["id"].(string)
	resp.State.SetAttribute(ctx, path.Root("id"), id)
	resp.State.SetAttribute(ctx, path.Root("client_id"), req.ID)
}
