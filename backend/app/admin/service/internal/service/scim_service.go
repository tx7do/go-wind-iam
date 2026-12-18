package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/go-kratos/kratos/v2/transport/http"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminV1 "go-wind-iam/api/gen/go/admin/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/pkg/middleware/auth"
	"go-wind-iam/pkg/scim"
)

// ScimService SCIM 2.0 目录同步 BFF（admin 侧）。
//
// 两块职责：
//   - 令牌管理（ScimTokenService，走平台 JWT + OPA）：嵌入 proto 生成的
//     ScimTokenServiceHTTPServer，端点 /admin/v1/scim/tokens；
//   - SCIM 协议端点（/scim/v2/*，SCIM 客户端带 Bearer SCIM Token，不走平台
//     JWT）：手写路由，由 handler 自己调 core VerifyScimToken 校验。
type ScimService struct {
	adminV1.ScimTokenServiceHTTPServer

	log *log.Helper

	scimClient identityV1.ScimServiceClient
}

func NewScimService(
	ctx *bootstrap.Context,
	scimClient identityV1.ScimServiceClient,
) *ScimService {
	return &ScimService{
		log:        log.NewHelper(log.With(ctx.GetLogger(), "module", "scim/service/admin-service")),
		scimClient: scimClient,
	}
}

// RegisterScimRoutes 把 SCIM 2.0 端点挂到 REST 服务器上。
//
// 路由约定（RFC 7644）：
//
//	GET    /scim/v2/Users        列表（?filter=&startIndex=&count=）
//	POST   /scim/v2/Users        创建
//	GET    /scim/v2/Users/{id}   单条
//	PUT    /scim/v2/Users/{id}   全量替换
//	PATCH  /scim/v2/Users/{id}   局部更新
//	DELETE /scim/v2/Users/{id}   删除
//	GET    /scim/v2/Groups       列表
//	POST   /scim/v2/Groups       创建
//	GET    /scim/v2/Groups/{id}  单条
//	PUT    /scim/v2/Groups/{id}  全量替换
//	PATCH  /scim/v2/Groups/{id}  局部更新
//	DELETE /scim/v2/Groups/{id}  删除
//
// 以及令牌管理（走平台 JWT 鉴权，挂在 /admin/v1/scim/tokens）：
//
//	POST   /admin/v1/scim/tokens
//	GET    /admin/v1/scim/tokens
//	DELETE /admin/v1/scim/tokens/{id}
func (s *ScimService) RegisterScimRoutes(srv *http.Server) {
	r := srv.Route("/")

	// 每个 SCIM 端点都要设置 operation 并进白名单——否则会被平台 JWT 中间件拦下
	// （SCIM 客户端只带 SCIM Token，没有平台 JWT）。
	op := func(name string, h func(http.Context) error) func(http.Context) error {
		return func(ctx http.Context) error {
			http.SetOperation(ctx, name)
			return h(ctx)
		}
	}

	r.GET("scim/v2/Users", op(OperationScimUsersList, s.handleListUsers))
	r.POST("scim/v2/Users", op(OperationScimUsersCreate, s.handleCreateUser))
	r.GET("scim/v2/Users/{id}", op(OperationScimUsersGet, s.handleGetUser))
	r.PUT("scim/v2/Users/{id}", op(OperationScimUsersUpdate, s.handleUpdateUser))
	r.PATCH("scim/v2/Users/{id}", op(OperationScimUsersPatch, s.handlePatchUser))
	r.DELETE("scim/v2/Users/{id}", op(OperationScimUsersDelete, s.handleDeleteUser))

	// 发现端点（Okta / Entra 接入时会先拉这三个）
	r.GET("scim/v2/ServiceProviderConfig", op(OperationScimServiceProviderConfig, s.handleServiceProviderConfig))
	r.GET("scim/v2/ResourceTypes", op(OperationScimResourceTypes, s.handleResourceTypes))
	r.GET("scim/v2/Schemas", op(OperationScimSchemas, s.handleSchemas))

	r.GET("scim/v2/Groups", op(OperationScimGroupsList, s.handleListGroups))
	r.POST("scim/v2/Groups", op(OperationScimGroupsCreate, s.handleCreateGroup))
	r.GET("scim/v2/Groups/{id}", op(OperationScimGroupsGet, s.handleGetGroup))
	r.PUT("scim/v2/Groups/{id}", op(OperationScimGroupsUpdate, s.handleUpdateGroup))
	r.PATCH("scim/v2/Groups/{id}", op(OperationScimGroupsPatch, s.handlePatchGroup))
	r.DELETE("scim/v2/Groups/{id}", op(OperationScimGroupsDelete, s.handleDeleteGroup))
}

// SCIM 端点 operation（进白名单，跳过平台 JWT 鉴权；由 handler 自己校验 SCIM Token）。
const (
	OperationScimUsersList    = "scim.v2.Users/List"
	OperationScimUsersCreate  = "scim.v2.Users/Create"
	OperationScimUsersGet     = "scim.v2.Users/Get"
	OperationScimUsersUpdate  = "scim.v2.Users/Update"
	OperationScimUsersPatch   = "scim.v2.Users/Patch"
	OperationScimUsersDelete  = "scim.v2.Users/Delete"
	OperationScimGroupsList   = "scim.v2.Groups/List"
	OperationScimGroupsCreate = "scim.v2.Groups/Create"
	OperationScimGroupsGet    = "scim.v2.Groups/Get"
	OperationScimGroupsUpdate = "scim.v2.Groups/Update"
	OperationScimGroupsPatch  = "scim.v2.Groups/Patch"
	OperationScimGroupsDelete = "scim.v2.Groups/Delete"

	OperationScimServiceProviderConfig = "scim.v2.ServiceProviderConfig/Get"
	OperationScimResourceTypes         = "scim.v2.ResourceTypes/List"
	OperationScimSchemas               = "scim.v2.Schemas/List"
)

// ────────────────────────── 令牌管理（平台 JWT） ──────────────────────────

// CreateScimToken 创建 SCIM 令牌（POST /admin/v1/scim/tokens）。
func (s *ScimService) CreateScimToken(ctx context.Context, req *adminV1.CreateScimTokenRequest) (*adminV1.CreateScimTokenResponse, error) {
	tenantID := tenantIDFromOperator(ctx)

	resp, err := s.scimClient.CreateScimToken(ctx, &identityV1.CreateScimTokenRequest{
		TenantId:  tenantID,
		Name:      req.GetName(),
		ExpiresAt: req.GetExpiresAt(),
	})
	if err != nil {
		return nil, err
	}

	out := &adminV1.CreateScimTokenResponse{PlainToken: resp.GetPlainToken()}
	if t := resp.GetToken(); t != nil {
		out.Token = &adminV1.ScimToken{
			Id:          t.GetId(),
			Name:        t.GetName(),
			TokenPrefix: t.GetTokenPrefix(),
			Enabled:     t.GetEnabled(),
			LastUsedAt:  t.GetLastUsedAt(),
			ExpiresAt:   t.GetExpiresAt(),
			CreatedAt:   t.GetCreatedAt(),
		}
	}
	return out, nil
}

// ListScimTokens 列出 SCIM 令牌（GET /admin/v1/scim/tokens）。
func (s *ScimService) ListScimTokens(ctx context.Context, _ *emptypb.Empty) (*adminV1.ListScimTokensResponse, error) {
	resp, err := s.scimClient.ListScimTokens(ctx, &emptypb.Empty{})
	if err != nil {
		return nil, err
	}

	items := make([]*adminV1.ScimToken, 0, len(resp.GetItems()))
	for _, t := range resp.GetItems() {
		items = append(items, &adminV1.ScimToken{
			Id:          t.GetId(),
			Name:        t.GetName(),
			TokenPrefix: t.GetTokenPrefix(),
			Enabled:     t.GetEnabled(),
			LastUsedAt:  t.GetLastUsedAt(),
			ExpiresAt:   t.GetExpiresAt(),
			CreatedAt:   t.GetCreatedAt(),
		})
	}
	return &adminV1.ListScimTokensResponse{Items: items}, nil
}

// DeleteScimToken 删除 SCIM 令牌（DELETE /admin/v1/scim/tokens/{id}）。
func (s *ScimService) DeleteScimToken(ctx context.Context, req *adminV1.DeleteScimTokenRequest) (*emptypb.Empty, error) {
	_, err := s.scimClient.DeleteScimToken(ctx, &identityV1.DeleteScimTokenRequest{
		Id:       req.GetId(),
		TenantId: tenantIDFromOperator(ctx),
	})
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// ────────────────────────── SCIM 协议端点 ──────────────────────────

// authenticate 从 Authorization 头解析 SCIM Token，返回租户 ID。
// 失败时向响应写入 SCIM 401 并返回 false。
func (s *ScimService) authenticate(ctx http.Context) (tenantID int64, ok bool) {
	req := ctx.Request()
	token := ""
	if authz := req.Header.Get("Authorization"); authz != "" {
		if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
			token = strings.TrimSpace(authz[7:])
		}
	}
	if token == "" {
		s.writeScimError(ctx, 401, "missing bearer token", scim.ErrTypeInvalidValue)
		return 0, false
	}

	resp, err := s.scimClient.VerifyScimToken(req.Context(), &identityV1.VerifyScimTokenRequest{Token: token})
	if err != nil || !resp.GetValid() {
		s.writeScimError(ctx, 401, "invalid or expired scim token", scim.ErrTypeInvalidValue)
		return 0, false
	}
	return resp.GetTenantId(), true
}

func (s *ScimService) handleListUsers(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	q := ctx.Query()
	startIndex, _ := strconv.Atoi(q.Get("startIndex"))
	count, _ := strconv.Atoi(q.Get("count"))

	resp, err := s.scimClient.ListScimUsers(ctx, &identityV1.ListScimUsersRequest{
		TenantId:   tenantID,
		Filter:     q.Get("filter"),
		StartIndex: int32(startIndex),
		Count:      int32(count),
	})
	if err != nil {
		s.writeScimError(ctx, 500, err.Error(), "")
		return nil
	}

	items := make([]*scim.User, 0, len(resp.GetItems()))
	for _, u := range resp.GetItems() {
		items = append(items, s.toScimUser(u))
	}

	start := int(resp.GetStartIndex())
	if start < 1 {
		start = 1
	}
	return s.writeScimJSON(ctx, 200, scim.NewListResponse(items, int(resp.GetTotal()), start, len(items)))
}

func (s *ScimService) handleGetUser(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	id := ctx.Vars().Get("id")
	resp, err := s.scimClient.GetScimUser(ctx, &identityV1.GetScimUserRequest{
		TenantId: tenantID,
		Id:       id,
	})
	if err != nil {
		s.writeScimError(ctx, 404, "user not found", scim.ErrTypeNoTarget)
		return nil
	}
	return s.writeScimJSON(ctx, 200, s.toScimUser(resp))
}

func (s *ScimService) handleCreateUser(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	in, err := s.decodeScimUser(ctx)
	if err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidSyntax)
		return nil
	}

	resp, err := s.scimClient.CreateScimUser(ctx, &identityV1.CreateScimUserRequest{
		TenantId: tenantID,
		User:     in,
	})
	if err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidValue)
		return nil
	}
	return s.writeScimJSON(ctx, 201, s.toScimUser(resp))
}

func (s *ScimService) handleUpdateUser(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	id := ctx.Vars().Get("id")
	in, err := s.decodeScimUser(ctx)
	if err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidSyntax)
		return nil
	}

	resp, err := s.scimClient.UpdateScimUser(ctx, &identityV1.UpdateScimUserRequest{
		TenantId: tenantID,
		Id:       id,
		User:     in,
	})
	if err != nil {
		s.writeScimError(ctx, 404, err.Error(), scim.ErrTypeNoTarget)
		return nil
	}
	return s.writeScimJSON(ctx, 200, s.toScimUser(resp))
}

func (s *ScimService) handlePatchUser(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	id := ctx.Vars().Get("id")

	// 读当前资源，按 PatchOp 逐项应用
	current, err := s.scimClient.GetScimUser(ctx, &identityV1.GetScimUserRequest{TenantId: tenantID, Id: id})
	if err != nil {
		s.writeScimError(ctx, 404, "user not found", scim.ErrTypeNoTarget)
		return nil
	}

	op, err := s.decodePatchOp(ctx)
	if err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidSyntax)
		return nil
	}

	user := s.toScimUser(current)
	if err = applyUserPatch(user, op); err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidPath)
		return nil
	}

	resp, err := s.scimClient.UpdateScimUser(ctx, &identityV1.UpdateScimUserRequest{
		TenantId: tenantID,
		Id:       id,
		User:     s.fromScimUser(user),
	})
	if err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidValue)
		return nil
	}
	return s.writeScimJSON(ctx, 200, s.toScimUser(resp))
}

func (s *ScimService) handleDeleteUser(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	id := ctx.Vars().Get("id")
	if _, err := s.scimClient.DeleteScimUser(ctx, &identityV1.DeleteScimUserRequest{
		TenantId: tenantID,
		Id:       id,
	}); err != nil {
		s.writeScimError(ctx, 404, err.Error(), scim.ErrTypeNoTarget)
		return nil
	}
	ctx.Response().WriteHeader(204)
	return nil
}

func (s *ScimService) handleListGroups(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	q := ctx.Query()
	startIndex, _ := strconv.Atoi(q.Get("startIndex"))
	count, _ := strconv.Atoi(q.Get("count"))

	resp, err := s.scimClient.ListScimGroups(ctx, &identityV1.ListScimGroupsRequest{
		TenantId:   tenantID,
		Filter:     q.Get("filter"),
		StartIndex: int32(startIndex),
		Count:      int32(count),
	})
	if err != nil {
		s.writeScimError(ctx, 500, err.Error(), "")
		return nil
	}

	items := make([]*scim.Group, 0, len(resp.GetItems()))
	for _, g := range resp.GetItems() {
		items = append(items, s.toScimGroup(g))
	}

	start := int(resp.GetStartIndex())
	if start < 1 {
		start = 1
	}
	return s.writeScimJSON(ctx, 200, scim.NewListResponse(items, int(resp.GetTotal()), start, len(items)))
}

func (s *ScimService) handleGetGroup(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	resp, err := s.scimClient.GetScimGroup(ctx, &identityV1.GetScimGroupRequest{
		TenantId: tenantID,
		Id:       ctx.Vars().Get("id"),
	})
	if err != nil {
		s.writeScimError(ctx, 404, "group not found", scim.ErrTypeNoTarget)
		return nil
	}
	return s.writeScimJSON(ctx, 200, s.toScimGroup(resp))
}

func (s *ScimService) handleCreateGroup(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	in, err := s.decodeScimGroup(ctx)
	if err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidSyntax)
		return nil
	}

	resp, err := s.scimClient.CreateScimGroup(ctx, &identityV1.CreateScimGroupRequest{
		TenantId: tenantID,
		Group:    in,
	})
	if err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidValue)
		return nil
	}
	return s.writeScimJSON(ctx, 201, s.toScimGroup(resp))
}

func (s *ScimService) handleUpdateGroup(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	in, err := s.decodeScimGroup(ctx)
	if err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidSyntax)
		return nil
	}

	resp, err := s.scimClient.UpdateScimGroup(ctx, &identityV1.UpdateScimGroupRequest{
		TenantId: tenantID,
		Id:       ctx.Vars().Get("id"),
		Group:    in,
	})
	if err != nil {
		s.writeScimError(ctx, 404, err.Error(), scim.ErrTypeNoTarget)
		return nil
	}
	return s.writeScimJSON(ctx, 200, s.toScimGroup(resp))
}

func (s *ScimService) handlePatchGroup(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	id := ctx.Vars().Get("id")
	current, err := s.scimClient.GetScimGroup(ctx, &identityV1.GetScimGroupRequest{TenantId: tenantID, Id: id})
	if err != nil {
		s.writeScimError(ctx, 404, "group not found", scim.ErrTypeNoTarget)
		return nil
	}

	op, err := s.decodePatchOp(ctx)
	if err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidSyntax)
		return nil
	}

	group := s.toScimGroup(current)
	if err = applyGroupPatch(group, op); err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidPath)
		return nil
	}

	resp, err := s.scimClient.UpdateScimGroup(ctx, &identityV1.UpdateScimGroupRequest{
		TenantId: tenantID,
		Id:       id,
		Group:    s.fromScimGroup(group),
	})
	if err != nil {
		s.writeScimError(ctx, 400, err.Error(), scim.ErrTypeInvalidValue)
		return nil
	}
	return s.writeScimJSON(ctx, 200, s.toScimGroup(resp))
}

func (s *ScimService) handleDeleteGroup(ctx http.Context) error {
	tenantID, ok := s.authenticate(ctx)
	if !ok {
		return nil
	}

	if _, err := s.scimClient.DeleteScimGroup(ctx, &identityV1.DeleteScimGroupRequest{
		TenantId: tenantID,
		Id:       ctx.Vars().Get("id"),
	}); err != nil {
		s.writeScimError(ctx, 404, err.Error(), scim.ErrTypeNoTarget)
		return nil
	}
	ctx.Response().WriteHeader(204)
	return nil
}

// ────────────────────────── 编解码与转换 ──────────────────────────

func (s *ScimService) decodeScimUser(ctx http.Context) (*identityV1.ScimUser, error) {
	body, err := io.ReadAll(ctx.Request().Body)
	if err != nil {
		return nil, err
	}
	var in scim.User
	if err = json.Unmarshal(body, &in); err != nil {
		return nil, err
	}
	return s.fromScimUser(&in), nil
}

func (s *ScimService) decodeScimGroup(ctx http.Context) (*identityV1.ScimGroup, error) {
	body, err := io.ReadAll(ctx.Request().Body)
	if err != nil {
		return nil, err
	}
	var in scim.Group
	if err = json.Unmarshal(body, &in); err != nil {
		return nil, err
	}
	return s.fromScimGroup(&in), nil
}

func (s *ScimService) decodePatchOp(ctx http.Context) (*scim.PatchOp, error) {
	body, err := io.ReadAll(ctx.Request().Body)
	if err != nil {
		return nil, err
	}
	var op scim.PatchOp
	if err = json.Unmarshal(body, &op); err != nil {
		return nil, err
	}
	return &op, nil
}

// toScimUser proto -> SCIM User 资源。
func (s *ScimService) toScimUser(u *identityV1.ScimUser) *scim.User {
	if u == nil {
		return nil
	}
	out := &scim.User{
		Schemas:     []string{scim.SchemaUser},
		ID:          u.GetId(),
		ExternalID:  u.GetExternalId(),
		UserName:    u.GetUserName(),
		DisplayName: u.GetDisplayName(),
		Title:       u.GetTitle(),
		Active:      &u.Active,
		Locale:      u.GetLocale(),
	}
	if u.GetEmail() != "" {
		out.Emails = []scim.Email{{Value: u.GetEmail(), Type: "work", Primary: true}}
	}
	if u.GetMobile() != "" {
		out.PhoneNumbers = []scim.PhoneNumber{{Value: u.GetMobile(), Type: "mobile", Primary: true}}
	}
	if u.GetGivenName() != "" || u.GetFamilyName() != "" {
		out.Name = &scim.Name{
			GivenName:  u.GetGivenName(),
			FamilyName: u.GetFamilyName(),
			Formatted:  strings.TrimSpace(u.GetGivenName() + " " + u.GetFamilyName()),
		}
	}
	out.Meta = &scim.Meta{
		ResourceType: "User",
		Created:      formatScimTime(u.GetCreatedAt()),
		LastModified: formatScimTime(u.GetUpdatedAt()),
	}
	return out
}

// fromScimUser SCIM User -> proto。
func (s *ScimService) fromScimUser(u *scim.User) *identityV1.ScimUser {
	if u == nil {
		return nil
	}
	out := &identityV1.ScimUser{
		Id:          u.ID,
		ExternalId:  u.ExternalID,
		UserName:    u.UserName,
		DisplayName: u.DisplayName,
		Title:       u.Title,
		Locale:      u.Locale,
		Active:      true,
	}
	if u.Active != nil {
		out.Active = *u.Active
	}
	if u.Name != nil {
		out.GivenName = u.Name.GivenName
		out.FamilyName = u.Name.FamilyName
		if out.DisplayName == "" {
			out.DisplayName = strings.TrimSpace(u.Name.GivenName + " " + u.Name.FamilyName)
		}
	}
	for _, e := range u.Emails {
		if e.Primary || out.Email == "" {
			out.Email = e.Value
		}
	}
	for _, p := range u.PhoneNumbers {
		if p.Primary || out.Mobile == "" {
			out.Mobile = p.Value
		}
	}
	return out
}

// toScimGroup proto -> SCIM Group。
func (s *ScimService) toScimGroup(g *identityV1.ScimGroup) *scim.Group {
	if g == nil {
		return nil
	}
	out := &scim.Group{
		Schemas:     []string{scim.SchemaGroup},
		ID:          g.GetId(),
		ExternalID:  g.GetExternalId(),
		DisplayName: g.GetDisplayName(),
		Meta: &scim.Meta{
			ResourceType: "Group",
			Created:      formatScimTime(g.GetCreatedAt()),
			LastModified: formatScimTime(g.GetUpdatedAt()),
		},
	}
	for _, m := range g.GetMemberIds() {
		out.Members = append(out.Members, scim.GroupMember{Value: m, Type: "User"})
	}
	return out
}

// fromScimGroup SCIM Group -> proto。
func (s *ScimService) fromScimGroup(g *scim.Group) *identityV1.ScimGroup {
	if g == nil {
		return nil
	}
	out := &identityV1.ScimGroup{
		Id:          g.ID,
		ExternalId:  g.ExternalID,
		DisplayName: g.DisplayName,
	}
	for _, m := range g.Members {
		out.MemberIds = append(out.MemberIds, m.Value)
	}
	return out
}

// applyUserPatch 把 SCIM PATCH 操作应用到 User 资源上。
func applyUserPatch(u *scim.User, op *scim.PatchOp) error {
	for _, o := range op.Ops {
		if !o.Supported() {
			return errorf("unsupported patch op: %s", o.Op)
		}
		path := scim.NormalizePath(o.Path)
		var val string
		if len(o.Value) > 0 {
			_ = json.Unmarshal(o.Value, &val)
		}

		switch strings.ToLower(path) {
		case "active":
			var b bool
			if len(o.Value) > 0 && json.Unmarshal(o.Value, &b) == nil {
				u.Active = &b
			} else {
				v := strings.EqualFold(val, "true")
				u.Active = &v
			}
		case "username":
			u.UserName = val
		case "displayname":
			u.DisplayName = val
		case "externalid":
			u.ExternalID = val
		case "name.givenname":
			if u.Name == nil {
				u.Name = &scim.Name{}
			}
			u.Name.GivenName = val
		case "name.familyname":
			if u.Name == nil {
				u.Name = &scim.Name{}
			}
			u.Name.FamilyName = val
		case "emails.value", "emails":
			if len(o.Value) > 0 && strings.HasPrefix(strings.TrimSpace(string(o.Value)), "[") {
				var emails []scim.Email
				if json.Unmarshal(o.Value, &emails) == nil && len(emails) > 0 {
					u.Emails = emails
				}
			} else if val != "" {
				u.Emails = []scim.Email{{Value: val, Type: "work", Primary: true}}
			}
		case "title":
			u.Title = val
		case "locale":
			u.Locale = val
		case "":
			// 无 path：value 是一个对象，按字段逐个应用
			var obj map[string]json.RawMessage
			if json.Unmarshal(o.Value, &obj) == nil {
				for k, raw := range obj {
					_ = applyUserPatch(u, &scim.PatchOp{Ops: []scim.PatchOpOp{{Op: "replace", Path: k, Value: raw}}})
				}
			}
		default:
			return errorf("unsupported patch path: %s", o.Path)
		}
	}
	return nil
}

// applyGroupPatch 把 SCIM PATCH 操作应用到 Group 资源上。
func applyGroupPatch(g *scim.Group, op *scim.PatchOp) error {
	for _, o := range op.Ops {
		if !o.Supported() {
			return errorf("unsupported patch op: %s", o.Op)
		}
		path := scim.NormalizePath(o.Path)
		switch strings.ToLower(path) {
		case "displayname":
			var v string
			_ = json.Unmarshal(o.Value, &v)
			g.DisplayName = v
		case "externalid":
			var v string
			_ = json.Unmarshal(o.Value, &v)
			g.ExternalID = v
		case "members":
			if strings.EqualFold(o.Op, "remove") {
				g.Members = nil
			} else {
				var members []scim.GroupMember
				if json.Unmarshal(o.Value, &members) == nil {
					g.Members = members
				}
			}
		case "":
			var obj map[string]json.RawMessage
			if json.Unmarshal(o.Value, &obj) == nil {
				for k, raw := range obj {
					_ = applyGroupPatch(g, &scim.PatchOp{Ops: []scim.PatchOpOp{{Op: "replace", Path: k, Value: raw}}})
				}
			}
		default:
			return errorf("unsupported patch path: %s", o.Path)
		}
	}
	return nil
}

// ────────────────────────── HTTP 响应工具 ──────────────────────────

func (s *ScimService) writeScimJSON(ctx http.Context, status int, body interface{}) error {
	payload, err := json.Marshal(body)
	if err != nil {
		ctx.Response().WriteHeader(500)
		return err
	}
	rw := ctx.Response()
	rw.Header().Set("Content-Type", scim.ContentType)
	rw.WriteHeader(status)
	_, err = rw.Write(payload)
	return err
}

func (s *ScimService) writeScimError(ctx http.Context, status int, detail, scimType string) {
	payload, _ := json.Marshal(scim.NewError(strconv.Itoa(status), detail, scimType))
	rw := ctx.Response()
	rw.Header().Set("Content-Type", scim.ContentType)
	rw.WriteHeader(status)
	_, _ = rw.Write(payload)
}

// formatScimTime 时间戳转 RFC 3339（SCIM 用）。
func formatScimTime(ts *timestamppb.Timestamp) string {
	if ts == nil {
		return ""
	}
	return ts.AsTime().UTC().Format(time.RFC3339)
}

// emptypbEmpty 是 emptypb.Empty 的别名（保持调用点简洁）。
func errorf(format string, args ...interface{}) error {
	return errors.New(fmt.Sprintf(format, args...))
}

// tenantIDFromOperator 从登录态取租户 ID。
func tenantIDFromOperator(ctx context.Context) int64 {
	if op, err := auth.FromContext(ctx); err == nil && op != nil {
		return op.GetTenantId()
	}
	return 0
}
