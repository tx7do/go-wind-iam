package data

import (
	"context"
	"strconv"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
)

// 目录同步的增量水位（P20 补强）。
//
// 上次成功同步的时间存在 Redis（目录同步属运行状态,不宜写回 provider
// 的静态 config）;缺失/过期回退零值时间（全量语义,与连接器约定一致——
// Connector 可忽略 since 返回全量,保证快照自洽）。

const (
	// directoryWatermarkKeyFmt 增量水位：directory:watermark:<providerID>（unix 秒）。
	directoryWatermarkKeyFmt = "directory:watermark:%d"
	// directoryWatermarkTTL 水位保留时长（兜底过期,过期即回退全量）。
	directoryWatermarkTTL = 30 * 24 * time.Hour
)

// DirectoryWatermarkCache 目录同步增量水位缓存（Redis）。
type DirectoryWatermarkCache struct {
	log *log.Helper
	rdb *redis.Client
}

func NewDirectoryWatermarkCache(ctx *bootstrap.Context, rdb *redis.Client) *DirectoryWatermarkCache {
	return &DirectoryWatermarkCache{
		log: ctx.NewLoggerHelper("directory-watermark/cache"),
		rdb: rdb,
	}
}

// Get 读取水位；缺失/异常返回零值时间（全量语义,fail-open）。
func (c *DirectoryWatermarkCache) Get(ctx context.Context, providerID int64) time.Time {
	if c == nil || c.rdb == nil || providerID <= 0 {
		return time.Time{}
	}
	raw, err := c.rdb.Get(ctx, keyOf(providerID)).Result()
	if err != nil {
		return time.Time{}
	}
	sec, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

func keyOf(providerID int64) string {
	return "directory:watermark:" + strconv.FormatInt(providerID, 10)
}

// Set 记录水位（同步成功后调用;失败只记日志,不影响主流程）。
func (c *DirectoryWatermarkCache) Set(ctx context.Context, providerID int64, at time.Time) {
	if c == nil || c.rdb == nil || providerID <= 0 || at.IsZero() {
		return
	}
	if err := c.rdb.Set(ctx, keyOf(providerID), strconv.FormatInt(at.Unix(), 10), directoryWatermarkTTL).Err(); err != nil {
		c.log.Warnf("set directory watermark failed: %s", err.Error())
	}
}
