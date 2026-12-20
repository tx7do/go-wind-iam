package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

// ────────────────────────── 测试装置 ──────────────────────────

type scimPushFixture struct {
	svc        *ScimService
	client     *ent.Client
	targetRepo *data.ScimProvisionTargetRepo
	userRepo   data.UserRepo
	orgRepo    *data.OrgUnitRepo
	ctx        context.Context
	tenantID   int64
}

func newScimPushFixture(t *testing.T) *scimPushFixture {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:scim_push_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)

	ctx := appViewer.NewSystemViewerContext(context.Background())

	userRoleRepo := data.NewUserRoleRepo(bctx, entClient)
	userOrgRepo := data.NewUserOrgUnitRepo(bctx, entClient)
	userPosRepo := data.NewUserPositionRepo(bctx, entClient)
	userRepo := data.NewUserRepo(bctx, entClient, userRoleRepo, userOrgRepo, userPosRepo)
	orgRepo := data.NewOrgUnitRepo(bctx, entClient)
	targetRepo := data.NewScimProvisionTargetRepo(bctx, entClient)
	tokenRepo := data.NewScimTokenRepo(bctx, entClient)
	externalRepo := data.NewScimExternalIDRepo(bctx, entClient)

	svc := NewScimService(tokenRepo, externalRepo, userRepo, orgRepo, userOrgRepo, targetRepo, log.DefaultLogger)

	return &scimPushFixture{
		svc:        svc,
		client:     client,
		targetRepo: targetRepo,
		userRepo:   userRepo,
		orgRepo:    orgRepo,
		ctx:        ctx,
		tenantID:   1001,
	}
}

// createUserForTest 建一枚测试用户（租户内 NORMAL）。
func (f *scimPushFixture) createUserForTest(t *testing.T, username, email string) {
	t.Helper()
	_, err := f.userRepo.Create(f.ctx, &identityV1.CreateUserRequest{
		Data: &identityV1.User{
			Username: func() *string { s := username; return &s }(),
			Email:    func() *string { s := email; return &s }(),
			Status:   identityV1.User_NORMAL.Enum(),
		},
	})
	require.NoError(t, err)
}

// createOrgForTest 建一枚测试组织单元。
func (f *scimPushFixture) createOrgForTest(t *testing.T, name string) {
	t.Helper()
	err := f.orgRepo.Create(f.ctx, &identityV1.CreateOrgUnitRequest{
		Data: &identityV1.OrgUnit{Name: func() *string { s := name; return &s }()},
	})
	require.NoError(t, err)
}

func (f *scimPushFixture) createTarget(t *testing.T, baseURL string) int64 {
	t.Helper()
	created, err := f.targetRepo.Create(f.ctx, &data.ScimProvisionTarget{
		TenantID: f.tenantID,
		Name:     "e2e-target",
		BaseURL:  baseURL,
		Token:    "token",
		Enabled:  true,
	})
	require.NoError(t, err)
	return created.ID
}

// newDownstreamStub SCIM 下游桩：按 userName/displayName 对账——
// preExistingUsers/preExistingGroups 里的键按 PUT（替换计数）处理，其余 POST（新建计数）。
func newDownstreamStub(t *testing.T, preUsers, preGroups map[string]string) (*httptest.Server, *sync.Map) {
	t.Helper()
	var mu sync.Mutex
	var methods sync.Map

	mux := http.NewServeMux()
	mux.HandleFunc("/Users", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			// filter: userName eq "x" → 命中 preUsers 返回资源，否则空列表
			filter := r.URL.Query().Get("filter")
			name := strings.Trim(strings.TrimPrefix(filter, `userName eq `), `"`)
			mu.Lock()
			id, ok := preUsers[name]
			mu.Unlock()
			if !ok {
				_, _ = w.Write([]byte(`{"totalResults":0,"Resources":[]}`))
				return
			}
			_, _ = w.Write([]byte(fmt.Sprintf(`{"totalResults":1,"Resources":[{"id":%q,"userName":%q}]}`, id, name)))
		case http.MethodPost:
			mu.Lock()
			methods.Store("POST", true)
			mu.Unlock()
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			name, _ := body["userName"].(string)
			_, _ = w.Write([]byte(fmt.Sprintf(`{"id":"new-%s","userName":%q}`, name, name)))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/Users/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		methods.Store("PUT", true)
		mu.Unlock()
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		name, _ := body["userName"].(string)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"id":"upd-%s","userName":%q}`, name, name)))
	})
	mux.HandleFunc("/Groups", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			filter := r.URL.Query().Get("filter")
			name := strings.Trim(strings.TrimPrefix(filter, `displayName eq `), `"`)
			mu.Lock()
			id, ok := preGroups[name]
			mu.Unlock()
			if !ok {
				_, _ = w.Write([]byte(`{"totalResults":0,"Resources":[]}`))
				return
			}
			_, _ = w.Write([]byte(fmt.Sprintf(`{"totalResults":1,"Resources":[{"id":%q,"displayName":%q}]}`, id, name)))
		case http.MethodPost:
			mu.Lock()
			methods.Store("GROUP_POST", true)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"id":"new-group","displayName":"g"}`))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/Groups/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		methods.Store("GROUP_PUT", true)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"id":"upd-group","displayName":"g"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &methods
}

// ────────────────────────── 用例 ──────────────────────────

// TestPushAllToTarget_Reconcile 对账双路径：下游已有的走 PUT、没有的走 POST；
// 全部成功后 target 的 last_error 清空、last_synced_at 更新。
func TestPushAllToTarget_Reconcile(t *testing.T) {
	f := newScimPushFixture(t)

	// 下游已有 admin（对账命中→PUT）、没有 newcomer（POST）
	srv, methods := newDownstreamStub(t,
		map[string]string{"admin": "remote-admin"},
		map[string]string{"ops": "remote-ops"},
	)
	f.createUserForTest(t, "admin", "admin@x.dev")
	f.createUserForTest(t, "newcomer", "new@x.dev")
	f.createOrgForTest(t, "ops-group")
	targetID := f.createTarget(t, srv.URL)

	resp, err := f.svc.PushAllToTarget(f.ctx, &identityV1.PushAllToTargetRequest{
		TenantId: f.tenantID,
		TargetId: targetID,
	})
	require.NoError(t, err)
	if resp.GetFailed() != 0 {
		t.Logf("pushed=%d failed=%d errors=%v", resp.GetPushed(), resp.GetFailed(), resp.GetErrors())
	}
	require.Zero(t, resp.GetFailed())
	require.Empty(t, resp.GetErrors())
	// 2 用户 + 1 组织全部推送
	require.Equal(t, int32(3), resp.GetPushed())

	_, putHit := methods.Load("PUT")
	_, postHit := methods.Load("POST")
	require.True(t, putHit, "existing user should be PUT-replaced")
	require.True(t, postHit, "missing user should be POST-created")

	tgt, err := f.targetRepo.Get(f.ctx, f.tenantID, targetID)
	require.NoError(t, err)
	require.Empty(t, tgt.LastError)
	require.NotNil(t, tgt.LastSyncedAt)
}

// TestPushAllToTarget_FailureCounted 下游 500：failed 计数 + errors 落 target.last_error。
func TestPushAllToTarget_FailureCounted(t *testing.T) {
	f := newScimPushFixture(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"status":"500"}`))
	}))
	defer srv.Close()
	f.createUserForTest(t, "willfail", "w@x.dev")
	targetID := f.createTarget(t, srv.URL)

	resp, err := f.svc.PushAllToTarget(f.ctx, &identityV1.PushAllToTargetRequest{
		TenantId: f.tenantID,
		TargetId: targetID,
	})
	require.NoError(t, err) // 推送失败不报错：计数+errors
	require.Equal(t, int32(1), resp.GetFailed())
	require.Len(t, resp.GetErrors(), 1)

	tgt, err := f.targetRepo.Get(f.ctx, f.tenantID, targetID)
	require.NoError(t, err)
	require.Contains(t, tgt.LastError, "willfail")
}

// TestPushAllToTarget_TargetNotFound 目标不存在：NotFound。
func TestPushAllToTarget_TargetNotFound(t *testing.T) {
	f := newScimPushFixture(t)
	_, err := f.svc.PushAllToTarget(f.ctx, &identityV1.PushAllToTargetRequest{
		TenantId: f.tenantID,
		TargetId: 424242,
	})
	require.Error(t, err)
}
