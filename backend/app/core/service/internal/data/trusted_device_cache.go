package data

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
)

const (
	// TrustedDeviceTTL 信任设备令牌的有效期（记住本设备 30 天）。
	TrustedDeviceTTL = 30 * 24 * time.Hour

	// trustedDeviceKeyFmt 信任设备令牌 -> 用户主体（tenant_id:user_id）。
	trustedDeviceKeyFmt = "mfa:trusted:%s"
)

// ErrTrustedDeviceNotFound 设备令牌不存在或已过期。
var ErrTrustedDeviceNotFound = errors.New("trusted device not found or expired")

// TrustedDeviceCache 信任设备（记住本设备）缓存。
//
// 登录成功且用户显式勾选「记住本设备」时签发一个随机设备令牌，
// 写入 Redis 并映射到用户主体；后续同一设备登录时携带该令牌，
// 命中即跳过 MFA 挑战（二次登录免验证码）。令牌与主体绑定，
// 换账号登录不会互相命中。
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
func (c *TrustedDeviceCache) Issue(ctx context.Context, tenantID, userID int64) (string, error) {
	if c == nil || c.rdb == nil {
		return "", errors.New("trusted device cache not configured")
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate trusted device token failed: %w", err)
	}
	token := hex.EncodeToString(buf)
	key := fmt.Sprintf(trustedDeviceKeyFmt, token)
	if err := c.rdb.Set(ctx, key, fmt.Sprintf("%d:%d", tenantID, userID), TrustedDeviceTTL).Err(); err != nil {
		c.log.Errorf("set trusted device failed: %s", err.Error())
		return "", fmt.Errorf("set trusted device failed")
	}
	return token, nil
}

// Match 校验设备令牌是否属于该用户主体（租户 + 用户）。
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
	return val == fmt.Sprintf("%d:%d", tenantID, userID)
}

// Revoke 注销一个设备令牌（用户主动「不再信任本设备」时调用）。
func (c *TrustedDeviceCache) Revoke(ctx context.Context, token string) error {
	if c == nil || c.rdb == nil || token == "" {
		return nil
	}
	key := fmt.Sprintf(trustedDeviceKeyFmt, token)
	if err := c.rdb.Del(ctx, key).Err(); err != nil {
		c.log.Errorf("revoke trusted device failed: %s", err.Error())
		return fmt.Errorf("revoke trusted device failed")
	}
	return nil
}
