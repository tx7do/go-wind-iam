package data

import (
	"context"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	"entgo.io/ent/privacy"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
	"github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	conf "github.com/tx7do/kratos-bootstrap/api/gen/go/conf/v1"
	notificationV1 "go-wind-iam/api/gen/go/notification/service/v1"
	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/enttest"
	"go-wind-iam/app/core/service/internal/data/ent/notificationdelivery"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

func newDeliveryRepoForTest(t *testing.T) (*NotificationDeliveryRepo, context.Context, *ent.Client) {
	t.Helper()
	client := enttest.Open(t, dialect.SQLite, "file:notification_delivery_state_test?mode=memory&cache=shared&_fk=1")
	t.Cleanup(func() { _ = client.Close() })

	drv := entsql.OpenDB(dialect.SQLite, nil)
	entClient := entgo.NewEntClient[*ent.Client](client, drv)
	bctx := bootstrap.NewContextWithParam(context.Background(), nil, &conf.Bootstrap{}, log.DefaultLogger)
	_ = bctx
	repo := NewNotificationDeliveryRepoForTest(entClient)

	// 台账表挂在租户隐私层下：与生产路径一致走系统 viewer + Allow
	ctx := privacy.DecisionContext(
		appViewer.NewSystemViewerContext(context.Background()),
		privacy.Allow,
	)
	return repo, ctx, client
}

func createSendingRow(t *testing.T, repo *NotificationDeliveryRepo, ctx context.Context, req *notificationV1.NotificationDelivery) *notificationV1.NotificationDelivery {
	t.Helper()
	row, err := repo.Create(ctx, req)
	require.NoError(t, err)
	require.NotNil(t, row)
	return row
}

// TestDeliveryLifecycle_SendingToSent 生命周期主链：Create(SENDING) → MarkAttempted →
// MarkResult(SENT)，结果字段落位、意图快照字段（target/related_id）不被结果回写篡改。
func TestDeliveryLifecycle_SendingToSent(t *testing.T) {
	repo, ctx, _ := newDeliveryRepoForTest(t)

	row := createSendingRow(t, repo, ctx, &notificationV1.NotificationDelivery{
		EventType:      notificationV1.EventType_MONITOR_ALERT.Enum(),
		Channel:        notificationV1.Channel_INTERNAL.Enum(),
		RecipientUserId: func() *int64 { v := int64(100); return &v }(),
		RelatedId:      func() *int64 { v := int64(1001); return &v }(),
		Target:         func() *string { s := "user:100"; return &s }(),
	})
	require.NotZero(t, row.GetId())

	// 新建后默认 SENDING、attempts 为 0（Create 的 req 即使带 attempts 也不落）
	require.Equal(t, notificationV1.DeliveryStatus_SENDING, row.GetStatus())

	sentAt := time.Now().UTC()
	channelID := int64(42)
	require.NoError(t, repo.MarkAttempted(ctx, row.GetId(), 1))
	require.NoError(t, repo.MarkResult(ctx, row.GetId(), &DeliveryOutcome{
		Status:    notificationV1.DeliveryStatus_SENT,
		ChannelID: &channelID,
		Attempts:  func() *int64 { v := int64(2); return &v }(),
		SentAt:    &sentAt,
	}))

	got, err := repo.Get(ctx, row.GetId())
	require.NoError(t, err)
	require.Equal(t, notificationV1.DeliveryStatus_SENT, got.GetStatus())
	require.Equal(t, int64(42), got.GetChannelId())
	require.Equal(t, uint32(2), got.GetAttempts())
	require.NotNil(t, got.GetSentAt())
	// 意图快照保持
	require.Equal(t, int64(1001), got.GetRelatedId())
	require.Equal(t, "user:100", got.GetTarget())
}

// TestDeliveryLifecycle_FailedKeepsLastError FAILED 落 last_error、sent_at 留空。
func TestDeliveryLifecycle_FailedKeepsLastError(t *testing.T) {
	repo, ctx, _ := newDeliveryRepoForTest(t)

	row := createSendingRow(t, repo, ctx, &notificationV1.NotificationDelivery{
		EventType: notificationV1.EventType_MONITOR_ALERT.Enum(),
		Channel:   notificationV1.Channel_EMAIL.Enum(),
	})

	require.NoError(t, repo.MarkResult(ctx, row.GetId(), &DeliveryOutcome{
		Status:    notificationV1.DeliveryStatus_FAILED,
		LastError: "dial tcp: connection refused",
	}))

	got, err := repo.Get(ctx, row.GetId())
	require.NoError(t, err)
	require.Equal(t, notificationV1.DeliveryStatus_FAILED, got.GetStatus())
	require.Equal(t, "dial tcp: connection refused", got.GetLastError())
	require.Nil(t, got.GetSentAt())
}

// TestDeliveryLifecycle_ReqAttemptsIgnored attempts 是结果列：Create 的 req 即便
// 带值也不落库（否则「台账不提供 Update」的约束从旁边漏洞）。
func TestDeliveryLifecycle_ReqAttemptsIgnored(t *testing.T) {
	repo, ctx, _ := newDeliveryRepoForTest(t)

	row := createSendingRow(t, repo, ctx, &notificationV1.NotificationDelivery{
		EventType: notificationV1.EventType_MONITOR_ALERT.Enum(),
		Channel:   notificationV1.Channel_SMS.Enum(),
		Attempts:  func() *uint32 { v := uint32(9); return &v }(),
	})
	require.Equal(t, uint32(0), row.GetAttempts())
}

// TestSweepStaleSending 只有超期 SENDING 落 FAILED：终态行与新增行不被扫
// （status 谓词在 DB 侧比较，异步收尾竞态下的行不命中）。
func TestSweepStaleSending(t *testing.T) {
	repo, ctx, client := newDeliveryRepoForTest(t)

	// 超期 SENDING：创建时直接带过期 created_at（repo.Create 支持 SetNillableCreatedAt；
	// ent 的 Update builder 没有 SetCreatedAt，走不了回写）
	stale := createSendingRow(t, repo, ctx, &notificationV1.NotificationDelivery{
		EventType: notificationV1.EventType_MONITOR_ALERT.Enum(),
		Channel:   notificationV1.Channel_WEBHOOK.Enum(),
		CreatedAt: timestamppb.New(time.Now().Add(-2 * time.Hour)),
	})

	// 新鲜 SENDING（不超期）
	fresh := createSendingRow(t, repo, ctx, &notificationV1.NotificationDelivery{
		EventType: notificationV1.EventType_MONITOR_ALERT.Enum(),
		Channel:   notificationV1.Channel_WEBHOOK.Enum(),
	})

	// 已终态（SENT）但 created_at 超期：不扫
	sentOld := createSendingRow(t, repo, ctx, &notificationV1.NotificationDelivery{
		EventType: notificationV1.EventType_MONITOR_ALERT.Enum(),
		Channel:   notificationV1.Channel_WEBHOOK.Enum(),
		CreatedAt: timestamppb.New(time.Now().Add(-2 * time.Hour)),
	})
	require.NoError(t, repo.MarkResult(ctx, sentOld.GetId(), &DeliveryOutcome{
		Status: notificationV1.DeliveryStatus_SENT,
		SentAt: func() *time.Time { t := time.Now().UTC(); return &t }(),
	}))

	before := time.Now().Add(-1 * time.Hour)
	count, err := repo.SweepStaleSending(ctx, before, "test sweep", 100)
	require.NoError(t, err)
	require.Equal(t, 1, count)

	staleGot, err := repo.Get(ctx, stale.GetId())
	require.NoError(t, err)
	require.Equal(t, notificationV1.DeliveryStatus_FAILED, staleGot.GetStatus())

	freshGot, err := repo.Get(ctx, fresh.GetId())
	require.NoError(t, err)
	require.Equal(t, notificationV1.DeliveryStatus_SENDING, freshGot.GetStatus())

	sentGot, err := repo.Get(ctx, sentOld.GetId())
	require.NoError(t, err)
	require.Equal(t, notificationV1.DeliveryStatus_SENT, sentGot.GetStatus())

	// 再扫一次：已落 FAILED 的不重复计
	count, err = repo.SweepStaleSending(ctx, before, "test sweep", 100)
	require.NoError(t, err)
	require.Equal(t, 0, count)

	// 谓词形态核对：SQLite 与生产同走 status==SENDING 过滤
	rows, err := client.NotificationDelivery.Query().
		Where(notificationdelivery.StatusEQ(notificationdelivery.StatusSending)).All(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, fresh.GetId(), rows[0].ID)
}
