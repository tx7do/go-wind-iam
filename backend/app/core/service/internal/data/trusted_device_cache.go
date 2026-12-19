package data

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/timestamppb"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

const (
	// TrustedDeviceTTL 信任设备令牌的有效期（记住本设备 30 天）。
	TrustedDeviceTTL = 30 * 24 * time.Hour

	// trustedDeviceKeyFmt 信任设备令牌 -> 用户主体（tenant_id:user_id）。
	trustedDeviceKeyFmt = "mfa:trusted:%s"
	// trustedDeviceMetaKeyFmt 设备令牌 -> 签发元数据（device_id / ip / issued_at / last_used_at）。
	trustedDeviceMetaKeyFmt = "mfa:trusted:meta:%s"
	// trustedDeviceUserIndexKeyFmt 用户主体 -> 该用户全部设备令牌集合（管理面按用户列举用）。
	trustedDeviceUserIndexKeyFmt = "mfa:trusted:user:%d:%d"

	// trustedDeviceIndexTTL 用户索引的兜底过期时间，比令牌多留一天；集合本身会在
	// 列举时惰性清理（已过期的令牌从集合里剔除）。
	trustedDeviceIndexTTL = TrustedDeviceTTL + 24*time.Hour
)

// ErrTrustedDeviceNotFound 设备令牌不存在或已过期。
var ErrTrustedDeviceNotFound = errors.New("trusted device not found or expired")

// TrustedDeviceCache 信任设备（记住本设备）缓存。
//
// 登录成功且用户显式勾选「记住本设备」时签发一个随机设备令牌，
// 写入 Redis 并映射到用户主体；后续同一设备登录时携带该令牌，
// 命中即跳过 MFA 挑战（二次登录免验证码）。令牌与主体绑定，
// 换账号登录不会互相命中。
//
// 除令牌主键外还维护两份派生数据，供管理面「信任设备」列表使用：
//   - meta 哈希：device_id / ip / issued_at / last_used_at；
//   - 用户索引集合：主体 -> 全部令牌（SADD，惰性清理已过期成员）。
type TrustedDeviceCache struct {
	log *log.Helper
	rdb *redis.Client
}

func NewTrustedDeviceCache(ctx *bootstrap.Context, rdb *redis.Client) *TrustedDeviceCache {
	return &TrustedDeviceCache{
		log: ctx.NewLoggerHelper("trusted-device/cache"),
		rdb: rdb,
	}
}

// Issue 为指定用户签发一个信任设备令牌，返回明文令牌。
// deviceID / clientIP 为签发时上报的设备标识与来源 IP，可空；仅用于管理面展示。
func (c *TrustedDeviceCache) Issue(ctx context.Context, tenantID, userID int64, deviceID, clientIP string) (string, error) {
	if c == nil || c.rdb == nil {
		return "", errors.New("trusted device cache not configured")
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate trusted device token failed: %w", err)
	}
	token := hex.EncodeToString(buf)
	now := time.Now()
	key := fmt.Sprintf(trustedDeviceKeyFmt, token)
	pipe := c.rdb.Pipeline()
	pipe.Set(ctx, key, fmt.Sprintf("%d:%d", tenantID, userID), TrustedDeviceTTL)
	pipe.HSet(ctx, fmt.Sprintf(trustedDeviceMetaKeyFmt, token), map[string]any{
		"tenant_id":    tenantID,
		"user_id":      userID,
		"device_id":    deviceID,
		"ip":           clientIP,
		"issued_at":    now.Unix(),
		"last_used_at": now.Unix(),
	})
	pipe.SAdd(ctx, fmt.Sprintf(trustedDeviceUserIndexKeyFmt, tenantID, userID), token)
	pipe.Expire(ctx, fmt.Sprintf(trustedDeviceUserIndexKeyFmt, tenantID, userID), trustedDeviceIndexTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		c.log.Errorf("set trusted device failed: %s", err.Error())
		return "", fmt.Errorf("set trusted device failed")
	}
	return token, nil
}

// Match 校验设备令牌是否属于该用户主体（租户 + 用户）。
// 命中时顺带刷新 meta 的 last_used_at（失败不影响判定）。
func (c *TrustedDeviceCache) Match(ctx context.Context, token string, tenantID, userID int64) bool {
	if c == nil || c.rdb == nil || token == "" {
		return false
	}
	key := fmt.Sprintf(trustedDeviceKeyFmt, token)
	val, err := c.rdb.Get(ctx, key).Result()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			c.log.Errorf("get trusted device failed: %s", err.Error())
		}
		return false
	}
	if val != fmt.Sprintf("%d:%d", tenantID, userID) {
		return false
	}
	// 尽力刷新最近使用时间；meta 缺失（历史数据）也不回填其它字段。
	_ = c.rdb.HSet(ctx, fmt.Sprintf(trustedDeviceMetaKeyFmt, token),
		"last_used_at", time.Now().Unix()).Err()
	return true
}

// ListByUser 列出用户全部未过期的信任设备（签发时间倒序）。
// 顺带从用户索引里清理已过期的令牌。
func (c *TrustedDeviceCache) ListByUser(ctx context.Context, tenantID, userID int64) ([]*authenticationV1.TrustedDeviceItem, error) {
	if c == nil || c.rdb == nil {
		return nil, nil
	}
	indexKey := fmt.Sprintf(trustedDeviceUserIndexKeyFmt, tenantID, userID)
	tokens, err := c.rdb.SMembers(ctx, indexKey).Result()
	if err != nil {
		c.log.Errorf("list trusted devices failed: %s", err.Error())
		return nil, fmt.Errorf("list trusted devices failed")
	}

	items := make([]*authenticationV1.TrustedDeviceItem, 0, len(tokens))
	var dead []any
	for _, token := range tokens {
		ttl, err := c.rdb.TTL(ctx, fmt.Sprintf(trustedDeviceKeyFmt, token)).Result()
		if err != nil || ttl <= 0 || ttl == -1*time.Second {
			// 令牌不存在或无过期时间（脏数据）：从索引剔除。
			dead = append(dead, token)
			continue
		}
		meta, err := c.rdb.HGetAll(ctx, fmt.Sprintf(trustedDeviceMetaKeyFmt, token)).Result()
		if err != nil {
			c.log.Errorf("get trusted device meta failed: %s", err.Error())
		}
		item := &authenticationV1.TrustedDeviceItem{
			Token:       token,
			TokenPrefix: trustedDevicePrefix(token),
			DeviceId:    meta["device_id"],
			Ip:          meta["ip"],
			IssuedAt:    unixMetaToTs(meta["issued_at"]),
			ExpiresAt:   timestamppb.New(time.Now().Add(ttl)),
		}
		if v, ok := meta["last_used_at"]; ok {
			item.LastUsedAt = unixMetaToTs(v)
		}
		items = append(items, item)
	}
	if len(dead) > 0 {
		pipe := c.rdb.Pipeline()
		pipe.SRem(ctx, indexKey, dead...)
		_, _ = pipe.Exec(ctx)
	}

	// 签发时间倒序（meta 缺失的排最后）。
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && trustedDeviceIssuedAt(items[j-1]) < trustedDeviceIssuedAt(items[j]); j-- {
			items[j-1], items[j] = items[j], items[j-1]
		}
	}
	return items, nil
}

// Revoke 注销一个设备令牌（用户主动「不再信任本设备」或管理面撤销时调用）。
// 同时清理 meta 与用户索引成员。
func (c *TrustedDeviceCache) Revoke(ctx context.Context, token string) error {
	if c == nil || c.rdb == nil || token == "" {
		return nil
	}
	key := fmt.Sprintf(trustedDeviceKeyFmt, token)
	// 先读主体（用于从用户索引剔除），令牌不存在视为撤销成功（幂等）。
	val, err := c.rdb.Get(ctx, key).Result()
	pipe := c.rdb.Pipeline()
	pipe.Del(ctx, key)
	pipe.Del(ctx, fmt.Sprintf(trustedDeviceMetaKeyFmt, token))
	if err == nil && val != "" {
		if tenantID, userID, ok := parsePrincipal(val); ok {
			pipe.SRem(ctx, fmt.Sprintf(trustedDeviceUserIndexKeyFmt, tenantID, userID), token)
		}
	}
	if _, err := pipe.Exec(ctx); err != nil {
		c.log.Errorf("revoke trusted device failed: %s", err.Error())
		return fmt.Errorf("revoke trusted device failed")
	}
	return nil
}

// RevokeAllForUser 撤销用户全部信任设备，返回撤销数量。
func (c *TrustedDeviceCache) RevokeAllForUser(ctx context.Context, tenantID, userID int64) (int, error) {
	items, err := c.ListByUser(ctx, tenantID, userID)
	if err != nil {
		return 0, err
	}
	for _, it := range items {
		if err := c.Revoke(ctx, it.GetToken()); err != nil {
			return 0, err
		}
	}
	// 兜底：索引可能残留 ListByUser 未清理到的成员（如令牌键已过期但仍在集合里）。
	if c.rdb != nil {
		_ = c.rdb.Del(ctx, fmt.Sprintf(trustedDeviceUserIndexKeyFmt, tenantID, userID)).Err()
	}
	return len(items), nil
}

// trustedDevicePrefix 展示用令牌前缀。
func trustedDevicePrefix(token string) string {
	if len(token) <= 8 {
		return token
	}
	return token[:8]
}

// parsePrincipal 解析 "tenant_id:user_id"。
func parsePrincipal(val string) (int64, int64, bool) {
	parts := strings.SplitN(val, ":", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	tenantID, err1 := strconv.ParseInt(parts[0], 10, 64)
	userID, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return tenantID, userID, true
}

// unixMetaToTs meta 里的 unix 秒转 Timestamp；缺失/非法返回 nil。
func unixMetaToTs(v string) *timestamppb.Timestamp {
	if v == "" {
		return nil
	}
	sec, err := strconv.ParseInt(v, 10, 64)
	if err != nil || sec <= 0 {
		return nil
	}
	return timestamppb.New(time.Unix(sec, 0))
}

// trustedDeviceIssuedAt 排序键；缺失视为 0。
func trustedDeviceIssuedAt(it *authenticationV1.TrustedDeviceItem) int64 {
	if ts := it.GetIssuedAt(); ts != nil {
		return ts.AsTime().Unix()
	}
	return 0
}
