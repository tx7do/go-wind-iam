package data

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
)

// InvitationTTL 邀请链接默认有效期。
const InvitationTTL = 7 * 24 * time.Hour

// Invitation 成员邀请事实（存 Redis，消费后即删）。
type Invitation struct {
	// Token 邀请令牌（URL 中的明文，也是 Redis key 的一部分）
	Token string `json:"token,omitempty"`
	// TenantID 目标租户（0 = 平台级）
	TenantID int64 `json:"tenantId"`
	// Email 受邀人邮箱（加入时校验，防链接被转发给他人）
	Email string `json:"email"`
	// RoleIDs 受邀人加入后应分配的角色
	RoleIDs []int64 `json:"roleIds,omitempty"`
	// OrgUnitIDs 受邀人加入后应归属的组织
	OrgUnitIDs []int64 `json:"orgUnitIds,omitempty"`
	// InviterUserID 邀请人
	InviterUserID int64 `json:"inviterUserId"`
	// InviterName 邀请人展示名
	InviterName string `json:"inviterName,omitempty"`
	// ExpiresAt 过期时间
	ExpiresAt time.Time `json:"expiresAt"`
}

// invitationKeyFmt 邀请事实：invite:<token>
const invitationKeyFmt = "invite:%s"

// InvitationCache 成员邀请缓存（Redis）。
//
// 与验证码缓存同构：写入后带 TTL，消费时原子删除，防重放。
// 邀请链接是「带随机令牌的 URL」，令牌本身不承载任何敏感信息。
type InvitationCache struct {
	log *log.Helper
	rdb *redis.Client
}

func NewInvitationCache(ctx *bootstrap.Context, rdb *redis.Client) *InvitationCache {
	return &InvitationCache{
		log: ctx.NewLoggerHelper("invitation/cache/admin-service"),
		rdb: rdb,
	}
}

// NewInvitationToken 生成邀请令牌（24 字节随机 → URL 安全的 base64）。
func NewInvitationToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// Issue 写入邀请事实并返回令牌。
func (c *InvitationCache) Issue(ctx context.Context, inv *Invitation) (string, error) {
	if c.rdb == nil {
		return "", fmt.Errorf("redis not configured")
	}
	if inv == nil {
		return "", fmt.Errorf("invalid invitation")
	}
	token := inv.Token
	if token == "" {
		var err error
		if token, err = NewInvitationToken(); err != nil {
			return "", err
		}
	}
	if inv.ExpiresAt.IsZero() {
		inv.ExpiresAt = time.Now().Add(InvitationTTL)
	}
	ttl := time.Until(inv.ExpiresAt)
	if ttl <= 0 {
		return "", fmt.Errorf("invitation already expired")
	}

	inv.Token = token
	payload, err := json.Marshal(inv)
	if err != nil {
		return "", err
	}
	if err = c.rdb.Set(ctx, fmt.Sprintf(invitationKeyFmt, token), payload, ttl).Err(); err != nil {
		c.log.Errorf("set invitation failed: %s", err.Error())
		return "", fmt.Errorf("issue invitation failed")
	}
	return token, nil
}

// Get 读取邀请事实（不消费）。
func (c *InvitationCache) Get(ctx context.Context, token string) (*Invitation, error) {
	if c.rdb == nil || token == "" {
		return nil, nil
	}
	payload, err := c.rdb.Get(ctx, fmt.Sprintf(invitationKeyFmt, token)).Result()
	if err != nil {
		if err == redis.Nil {
			return nil, nil
		}
		c.log.Errorf("get invitation failed: %s", err.Error())
		return nil, fmt.Errorf("get invitation failed")
	}
	return decodeInvitation(payload)
}

// Consume 原子读取并删除邀请（消费即失效，防重放）。
func (c *InvitationCache) Consume(ctx context.Context, token string) (*Invitation, error) {
	if c.rdb == nil || token == "" {
		return nil, nil
	}
	payload, err := c.rdb.GetDel(ctx, fmt.Sprintf(invitationKeyFmt, token)).Result()
	if err != nil {
		if err == redis.Nil {
			return nil, nil
		}
		c.log.Errorf("consume invitation failed: %s", err.Error())
		return nil, fmt.Errorf("consume invitation failed")
	}
	return decodeInvitation(payload)
}

// Revoke 撤销邀请。
func (c *InvitationCache) Revoke(ctx context.Context, token string) error {
	if c.rdb == nil || token == "" {
		return nil
	}
	return c.rdb.Del(ctx, fmt.Sprintf(invitationKeyFmt, token)).Err()
}

func decodeInvitation(payload string) (*Invitation, error) {
	var inv Invitation
	if err := json.Unmarshal([]byte(payload), &inv); err != nil {
		return nil, fmt.Errorf("invalid invitation payload: %w", err)
	}
	return &inv, nil
}
