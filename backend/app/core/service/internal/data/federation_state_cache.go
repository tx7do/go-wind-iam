package data

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
)

const (
	// FederationStateTTL 联邦登录 state 的有效期（用户在 IdP 页面停留时间上限）。
	FederationStateTTL = 10 * time.Minute

	// 联邦登录 state 缓存 key：federation:state:<state>
	federationStateKeyFmt = "federation:state:%s"
)

// ErrFederationStateNotFound state 不存在或已过期（或已被消耗）。
var ErrFederationStateNotFound = errors.New("federation state not found or expired")

// FederationState 一次联邦登录发起时写入的上下文，回调时按 state 取回。
type FederationState struct {
	// ProviderID 身份源 ID（防止回调打到别的身份源）。
	ProviderID int64 `json:"providerId"`
	// ProviderName 身份源 name。
	ProviderName string `json:"providerName"`
	// TenantID 租户 ID。
	TenantID int64 `json:"tenantId"`
	// RedirectURI 发起时指定的回跳地址（可选，登录完成后前端跳转用）。
	RedirectURI string `json:"redirectUri,omitempty"`
}

// FederationStateCache 联邦登录 state 缓存。
// state 取即删（防重放与 CSRF），与 MFA 挑战一致。
type FederationStateCache struct {
	log *log.Helper
	rdb *redis.Client
}

func NewFederationStateCache(ctx *bootstrap.Context, rdb *redis.Client) *FederationStateCache {
	return &FederationStateCache{
		rdb: rdb,
		log: ctx.NewLoggerHelper("federation-state/cache"),
	}
}

// NewState 生成 state 并写入缓存。
func (c *FederationStateCache) NewState(ctx context.Context, st *FederationState) (string, error) {
	raw, err := json.Marshal(st)
	if err != nil {
		return "", fmt.Errorf("marshal federation state: %w", err)
	}
	state, err := randomState()
	if err != nil {
		return "", err
	}
	key := fmt.Sprintf(federationStateKeyFmt, state)
	if err := c.rdb.Set(ctx, key, raw, FederationStateTTL).Err(); err != nil {
		c.log.Errorf("set federation state failed: %s", err.Error())
		return "", fmt.Errorf("set federation state failed")
	}
	return state, nil
}

// TakeState 取回并删除 state（原子 GET+DEL，防并发双花）。
func (c *FederationStateCache) TakeState(ctx context.Context, state string) (*FederationState, error) {
	if state == "" {
		return nil, ErrFederationStateNotFound
	}
	key := fmt.Sprintf(federationStateKeyFmt, state)
	res, err := takeAndDelScript.Run(ctx, c.rdb, []string{key}).Result()
	if err != nil {
		c.log.Errorf("take federation state failed: %s", err.Error())
		return nil, fmt.Errorf("take federation state failed")
	}
	if res == nil {
		return nil, ErrFederationStateNotFound
	}
	str, ok := res.(string)
	if !ok {
		return nil, ErrFederationStateNotFound
	}
	st := &FederationState{}
	if err := json.Unmarshal([]byte(str), st); err != nil {
		return nil, fmt.Errorf("unmarshal federation state: %w", err)
	}
	return st, nil
}

// randomState 生成 256 位随机 state（hex 编码）。
func randomState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate federation state: %w", err)
	}
	return hex.EncodeToString(b), nil
}
