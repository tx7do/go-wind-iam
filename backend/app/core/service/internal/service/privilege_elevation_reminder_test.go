package service

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
	notificationV1 "go-wind-iam/api/gen/go/notification/service/v1"
	"go-wind-iam/app/core/service/internal/data"
	appViewer "go-wind-iam/pkg/entgo/viewer"
	"go-wind-iam/pkg/task"
)

// TestPrivilegeElevationService_RemindExpiring 到期前 15 分钟提醒本人（只发一次）。
// 复用 login_risk_test.go 的 stubNotifier 与 user_close_account_test.go 的 stubUserRepo。
func TestPrivilegeElevationService_RemindExpiring(t *testing.T) {
	entClient := newPeriodicTestEntClient(t, "periodic_remind_test")
	ctx := appViewer.NewSystemViewerContext(context.Background())

	now := time.Now()
	// 即将到期（10 分钟）：应提醒。
	dueID, err := entClient.Client().PrivilegeElevation.Create().
		SetTenantID(1).SetUserID(1001).SetRoleID(2001).
		SetStatus("APPROVED").
		SetExpiresAt(now.Add(10 * time.Minute)).
		Save(ctx)
	require.NoError(t, err)
	// 尚早（1 小时）：不提醒。
	_, err = entClient.Client().PrivilegeElevation.Create().
		SetTenantID(1).SetUserID(1001).SetRoleID(2002).
		SetStatus("APPROVED").
		SetExpiresAt(now.Add(time.Hour)).
		Save(ctx)
	require.NoError(t, err)
	// 已提醒过：不重复提醒。
	_, err = entClient.Client().PrivilegeElevation.Create().
		SetTenantID(1).SetUserID(1001).SetRoleID(2003).
		SetStatus("APPROVED").
		SetExpiresAt(now.Add(5 * time.Minute)).
		SetNotifiedAt(now.Add(-5 * time.Minute)).
		Save(ctx)
	require.NoError(t, err)

	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	elevationRepo := data.NewPrivilegeElevationRepo(bctx, entClient)

	notifier := &stubNotifier{}
	svc := &PrivilegeElevationService{
		log:           log.NewHelper(log.DefaultLogger),
		elevationRepo: elevationRepo,
		userRepo:      &stubUserRepo{user: &identityV1.User{Id: trans.Ptr(int64(1001)), Email: trans.Ptr("u1001@example.com")}},
		notifier:      notifier,
	}

	svc.remindExpiring(ctx)

	// 只发一条，事件/渠道/目标/收件人正确。
	require.Len(t, notifier.reqs, 1)
	req := notifier.reqs[0]
	require.Equal(t, notificationV1.EventType_PRIVILEGE_EXPIRING, req.GetEventType())
	require.Equal(t, notificationV1.Channel_EMAIL, req.GetChannel())
	require.Equal(t, "u1001@example.com", req.GetTarget())
	require.Equal(t, int64(1001), req.GetRecipientUserId())
	require.Equal(t, dueID.ID, req.GetRelatedId())

	// notified_at 已落库：第二次扫描不再提醒。
	row, err := entClient.Client().PrivilegeElevation.Get(ctx, dueID.ID)
	require.NoError(t, err)
	require.NotNil(t, row.NotifiedAt)

	svc.remindExpiring(ctx)
	require.Len(t, notifier.reqs, 1)
}

// TestPrivilegeElevationService_RemindExpiring_FailOpen 发送失败不落 notified_at（下个周期重试）。
func TestPrivilegeElevationService_RemindExpiring_FailOpen(t *testing.T) {
	entClient := newPeriodicTestEntClient(t, "periodic_remind_fail_test")
	ctx := appViewer.NewSystemViewerContext(context.Background())

	now := time.Now()
	dueID, err := entClient.Client().PrivilegeElevation.Create().
		SetTenantID(1).SetUserID(1001).SetRoleID(2001).
		SetStatus("APPROVED").
		SetExpiresAt(now.Add(10 * time.Minute)).
		Save(ctx)
	require.NoError(t, err)

	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	elevationRepo := data.NewPrivilegeElevationRepo(bctx, entClient)

	svc := &PrivilegeElevationService{
		log:           log.NewHelper(log.DefaultLogger),
		elevationRepo: elevationRepo,
		userRepo:      &stubUserRepo{user: &identityV1.User{Id: trans.Ptr(int64(1001)), Email: trans.Ptr("u1001@example.com")}},
		notifier:      &stubNotifier{err: context.DeadlineExceeded},
	}

	svc.remindExpiring(ctx)

	row, err := entClient.Client().PrivilegeElevation.Get(ctx, dueID.ID)
	require.NoError(t, err)
	require.Nil(t, row.NotifiedAt, "发送失败不应落提醒时间")
}

// TestPrivilegeElevationService_AsyncExpire_DisabledByConfig 周期任务被配置停用后 handler 空转。
func TestPrivilegeElevationService_AsyncExpire_DisabledByConfig(t *testing.T) {
	entClient := newPeriodicTestEntClient(t, "periodic_disabled_test")
	ctx := appViewer.NewSystemViewerContext(context.Background())

	now := time.Now()
	expiredID, err := entClient.Client().PrivilegeElevation.Create().
		SetTenantID(1).SetUserID(1001).SetRoleID(2001).
		SetStatus("APPROVED").
		SetExpiresAt(now.Add(-time.Minute)).
		Save(ctx)
	require.NoError(t, err)

	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	elevationRepo := data.NewPrivilegeElevationRepo(bctx, entClient)

	// 临时 yaml 落一份「停用」配置：handler 现读现判 → 空转，不回收。
	cfg := task.DefaultPeriodicConfig()
	cfg.PrivilegeExpireEnabled = false
	store := task.NewPeriodicConfigStore(filepath.Join(t.TempDir(), "authenticator.yaml"))
	require.NoError(t, store.Save(cfg))

	svc := &PrivilegeElevationService{
		log:           log.NewHelper(log.DefaultLogger),
		elevationRepo: elevationRepo,
		periodicStore: store,
	}
	require.NoError(t, svc.AsyncExpire(task.PrivilegeElevationExpireTaskType, &task.PrivilegeElevationExpireTaskData{}))

	row, err := entClient.Client().PrivilegeElevation.Get(ctx, expiredID.ID)
	require.NoError(t, err)
	require.Equal(t, "APPROVED", string(*row.Status), "停用后不应回收")
}
