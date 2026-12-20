package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/tx7do/go-wind-iam/terraform-provider-gowind/internal/apiclient"
)

// ApplicationDataSourceModel 按 client_id 查询应用（只读引用已有应用）。
type ApplicationDataSourceModel struct {
	ID           types.String `tfsdk:"id"`
	ClientID     types.String `tfsdk:"client_id"`
	Name         types.String `tfsdk:"name"`
	Description  types.String `tfsdk:"description"`
	RedirectUris types.List   `tfsdk:"redirect_uris"`
	GrantTypes   types.List   `tfsdk:"grant_types"`
	Scopes       types.List   `tfsdk:"scopes"`
	Status       types.String `tfsdk:"status"`
}

func NewApplicationDataSource() datasource.DataSource { return &applicationDataSource{} }

type applicationDataSource struct {
	client *apiclient.Client
}

func (d *applicationDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_application"
}

func (d *applicationDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "按 client_id 引用已接入的应用（跨模块共享已存在的应用配置）。",
		Attributes: map[string]schema.Attribute{
			"client_id": schema.StringAttribute{Required: true},
			"id":        schema.StringAttribute{Computed: true},
			"name":      schema.StringAttribute{Computed: true},
			"description": schema.StringAttribute{Computed: true},
			"redirect_uris": schema.ListAttribute{
				ElementType: types.StringType,
				Computed:    true,
			},
			"grant_types": schema.ListAttribute{
				ElementType: types.StringType,
				Computed:    true,
			},
			"scopes": schema.ListAttribute{
				ElementType: types.StringType,
				Computed:    true,
			},
			"status": schema.StringAttribute{Computed: true},
		},
	}
}

func (d *applicationDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	if client, ok := req.ProviderData.(*apiclient.Client); ok {
		d.client = client
	}
}

func (d *applicationDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var state ApplicationDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	app, err := d.client.FindApplicationByClientID(state.ClientID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("查询应用失败", err.Error())
		return
	}

	state.ID = stringOf(app["id"])
	state.Name = stringOf(app["name"])
	state.Description = stringOf(app["description"])
	state.Status = stringOf(app["status"])
	state.RedirectUris = listValueOf(app["redirectUris"])
	state.GrantTypes = listValueOf(app["grantTypes"])
	state.Scopes = listValueOf(app["scopes"])

	resp.State.Set(ctx, &state)
}
