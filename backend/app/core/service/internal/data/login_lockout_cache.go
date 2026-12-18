package data

import (
	"context"
	"fmt"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
)

// 登录失败锁定按账号 + IP 双维度计数。
//
// 两个维度各自独立计数、任一维度达阈值即锁定：
//   - 账号维度挡住「换 IP 猜同一账号密码」；
//   - IP 维度挡住「同一台机器撞多个账号」（含撞库/枚举）。
//
// 计数与锁定标记共用同一个 TTL 窗口：窗口内没有新的失败，计数自动归零，
// 不需要定时清理任务。锁定状态是独立的 key，到期即自动解锁（自助解锁的天然实现）。
const (
	// lockoutAccountKeyFmt 账号维度失败计数：login:fail:acct:<tenant>:<username>
	lockoutAccountKeyFmt = "login:fail:acct:%d:%s"
	// lockoutIPKeyFmt IP 维度失败计数：login:fail:ip:<ip>
	lockoutIPKeyFmt = "login:fail:ip:%s"
	// lockoutAccountLockKeyFmt 账号锁定标记：login:lock:acct:<tenant>:<username>
	lockoutAccountLockKeyFmt = "login:lock:acct:%d:%s"
	// lockoutIPLockKeyFmt IP 锁定标记：login:lock:ip:<ip>
	lockoutIPLockKeyFmt = "login:lock:ip:%s"
)

// DefaultLockoutDuration 未配置锁定时长时的默认值。
const DefaultLockoutDuration = 15 * time.Minute

// DefaultLockoutWindow 未配置计数窗口时的默认值。
const DefaultLockoutWindow = 15 * time.Minute

// LockoutPolicy 登录失败锁定策略。MaxFailures 为 0 表示关闭锁定。
type LockoutPolicy struct {
	MaxFailures uint32
	Duration    time.Duration
	Window      time.Duration
}

// normalize 补齐零值，保证调用方可以只配 MaxFailures。
func (p LockoutPolicy) normalize() LockoutPolicy {
	if p.Duration <= 0 {
		p.Duration = DefaultLockoutDuration
	}
	if p.Window <= 0 {
		p.Window = DefaultLockoutWindow
	}
	return p
}

// Enabled 是否启用锁定。
func (p LockoutPolicy) Enabled() bool {
	return p.MaxFailures > 0
}

// LoginLockoutCache 登录失败计数与锁定状态。
type LoginLockoutCache struct {
	log *log.Helper
	rdb *redis.Client
}

func NewLoginLockoutCache(ctx *bootstrap.Context, rdb *redis.Client) *LoginLockoutCache {
	return &LoginLockoutCache{
		rdb: rdb,
		log: ctx.NewLoggerHelper("login-lockout/cache"),
	}
}

// Locked 查询账号或 IP 是否处于锁定状态。
// 返回被锁定的剩余时长（取两者中较长者）与是否锁定。
// Redis 异常时放行（fail-open）：锁定是抗爆破的加固，不该在缓存故障时把所有人拒之门外。
func (c *LoginLockoutCache) Locked(ctx context.Context, tenantID int64, username, ip string) (time.Duration, bool) {
	if c.rdb == nil {
		return 0, false
	}

	var remain time.Duration
	locked := false

	if username != "" {
		if ttl, ok := c.keyTTL(ctx, fmt.Sprintf(lockoutAccountLockKeyFmt, tenantID, username)); ok && ttl > remain {
			remain, locked = ttl, true
		}
	}
	if ip != "" {
		if ttl, ok := c.keyTTL(ctx, fmt.Sprintf(lockoutIPLockKeyFmt, ip)); ok && ttl > remain {
			remain, locked = ttl, true
		}
	}

	return remain, locked
}

func (c *LoginLockoutCache) keyTTL(ctx context.Context, key string) (time.Duration, bool) {
	ttl, err := c.rdb.TTL(ctx, key).Result()
	if err != nil {
		c.log.Errorf("read lockout ttl failed, key=%s, err=%s", key, err.Error())
		return 0, false
	}
	// redis.Nil / -2（不存在）/ -1（无过期）都视为未锁定
	if ttl <= 0 {
		return 0, false
	}
	return ttl, true
}

// FailureCount 查询账号在当前窗口内的连续失败次数（未锁定时的「还剩几次机会」）。
// 锁定后计数已被清零，故锁定期间返回 0。
func (c *LoginLockoutCache) FailureCount(ctx context.Context, tenantID int64, username string) int {
	if c.rdb == nil || username == "" {
		return 0
	}
	n, err := c.rdb.Get(ctx, fmt.Sprintf(lockoutAccountKeyFmt, tenantID, username)).Int()
	if err != nil {
		return 0
	}
	return n
}

// RecordFailure 记录一次登录失败，返回是否因此触发锁定。
// 账号与 IP 两个维度分别计数，任一达阈值即写入对应锁定标记。
func (c *LoginLockoutCache) RecordFailure(ctx context.Context, tenantID int64, username, ip string, policy LockoutPolicy) bool {
	if c.rdb == nil || !policy.Enabled() {
		return false
	}
	policy = policy.normalize()

	triggered := false

	if username != "" {
		if c.incrAndLock(ctx,
			fmt.Sprintf(lockoutAccountKeyFmt, tenantID, username),
			fmt.Sprintf(lockoutAccountLockKeyFmt, tenantID, username),
			policy,
		) {
			triggered = true
		}
	}
	if ip != "" {
		if c.incrAndLock(ctx,
			fmt.Sprintf(lockoutIPKeyFmt, ip),
			fmt.Sprintf(lockoutIPLockKeyFmt, ip),
			policy,
		) {
			triggered = true
		}
	}

	return triggered
}

// incrAndLock 计数 +1，达阈值则写入锁定标记，返回是否触发锁定。
func (c *LoginLockoutCache) incrAndLock(ctx context.Context, countKey, lockKey string, policy LockoutPolicy) bool {
	n, err := c.rdb.Incr(ctx, countKey).Result()
	if err != nil {
		c.log.Errorf("incr login fail count failed, key=%s, err=%s", countKey, err.Error())
		return false
	}
	// 计数窗口：每次失败都续期，连续失败期间不会中途归零
	c.rdb.Expire(ctx, countKey, policy.Window)

	if uint32(n) < policy.MaxFailures {
		return false
	}

	// 达阈值：写锁定标记并清计数，解锁后从 0 重新计数
	c.rdb.Set(ctx, lockKey, 1, policy.Duration)
	c.rdb.Del(ctx, countKey)
	return true
}

// Reset 登录成功后清空账号维度的失败计数与锁定标记。
// IP 维度不重置：同一台机器可能交替登录多个账号，只在窗口到期时自然归零。
func (c *LoginLockoutCache) Reset(ctx context.Context, tenantID int64, username string) {
	if c.rdb == nil || username == "" {
		return
	}
	c.rdb.Del(ctx,
		fmt.Sprintf(lockoutAccountKeyFmt, tenantID, username),
		fmt.Sprintf(lockoutAccountLockKeyFmt, tenantID, username),
	)
}

// Unlock 手动解锁账号（管理员解锁 / 用户自助解锁）。
// 只清账号维度；IP 维度若也锁定，需要解 IP 才能继续从该机器登录。
func (c *LoginLockoutCache) Unlock(ctx context.Context, tenantID int64, username string) {
	if c.rdb == nil || username == "" {
		return
	}
	c.rdb.Del(ctx,
		fmt.Sprintf(lockoutAccountKeyFmt, tenantID, username),
		fmt.Sprintf(lockoutAccountLockKeyFmt, tenantID, username),
	)
}

// UnlockIP 手动解锁 IP 维度。
func (c *LoginLockoutCache) UnlockIP(ctx context.Context, ip string) {
	if c.rdb == nil || ip == "" {
		return
	}
	c.rdb.Del(ctx,
		fmt.Sprintf(lockoutIPKeyFmt, ip),
		fmt.Sprintf(lockoutIPLockKeyFmt, ip),
	)
}
