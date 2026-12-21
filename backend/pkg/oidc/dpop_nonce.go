package oidc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

// DPoP-Nonce 挑战（RFC 9449 §5）。
//
// 服务端在响应头下发一次性 nonce；强制模式下，后续 DPoP 证明必须携带
// 未消费的 nonce（证明的 `nonce` 声明），缺失/过期/重放 → `use_dpop_nonce`
// 错误并附新 nonce。nonce 一次性消费（Verify 即删除），TTL 兜底过期。
//
// 两种实现：进程内 DPoPNonceStore（单实例/粘性路由）与 RedisDPoPNonceStore
// （多副本共享，经 NonceKV 最小接口对接 Redis，本包保持零 redis 依赖）。

// DPoPNonceTTL nonce 有效期。
const DPoPNonceTTL = 5 * time.Minute

// NonceIssuer 下发新 nonce。
type NonceIssuer interface {
	Issue() string
}

// NonceVerifier 校验并消费 nonce（一次性;不存在/已消费/过期返回 false）。
type NonceVerifier interface {
	Verify(nonce string) bool
}

// NonceKV 多副本 nonce 存储所需的最小 KV 面（函数字段接缝，同 HookSource
// 风格）：装配方把 *redis.Client 适配进来（SetNX 原子签发 / GetDel 原子消费），
// 本包保持零 redis 依赖。
type NonceKV struct {
	SetNX  func(ctx context.Context, key string, value any, ttl time.Duration) (bool, error)
	GetDel func(ctx context.Context, key string) (string, error)
}

// DPoPNonceStore 进程内 nonce 存储（并发安全,惰性清理）。
type DPoPNonceStore struct {
	mu      sync.Mutex
	issued  map[string]time.Time
	maxSize int
}

// NewDPoPNonceStore 创建 nonce 存储。
func NewDPoPNonceStore() *DPoPNonceStore {
	return &DPoPNonceStore{issued: make(map[string]time.Time), maxSize: 65536}
}

// Issue 下发新 nonce。
func (s *DPoPNonceStore) Issue() string {
	if s == nil {
		return ""
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	nonce := base64.RawURLEncoding.EncodeToString(buf)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if len(s.issued) >= s.maxSize {
		for k, exp := range s.issued {
			if now.After(exp) {
				delete(s.issued, k)
			}
		}
	}
	s.issued[nonce] = now.Add(DPoPNonceTTL)
	return nonce
}

// Verify 校验并消费 nonce（一次性;命中即删除）。
func (s *DPoPNonceStore) Verify(nonce string) bool {
	if s == nil || nonce == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.issued[nonce]
	if !ok {
		return false
	}
	delete(s.issued, nonce)
	return time.Now().Before(exp)
}

var (
	_ NonceIssuer   = (*DPoPNonceStore)(nil)
	_ NonceVerifier = (*DPoPNonceStore)(nil)
)

// RedisDPoPNonceStore 多副本 DPoP-Nonce 存储：nonce 以 Redis key 存在
// （TTL 兜底过期），消费用 GetDel 原子取删——多副本共享同一份已发 nonce 集，
// 任何副本校验都等价。存储不可用时 Verify 返回 false（fail-closed：强制模式
// 下宁可让客户端重取 nonce，也不放行无法验证的证明）。
type RedisDPoPNonceStore struct {
	kv NonceKV
	// prefix key 前缀（默认 gw:iam:dpopn:），隔离多套部署共用一个 Redis 的场景。
	prefix string
}

// NewRedisDPoPNonceStore 构造多副本 nonce 存储（kv 为 *redis.Client 等
// 满足 NonceKV 的实现）。
func NewRedisDPoPNonceStore(kv NonceKV, prefix string) *RedisDPoPNonceStore {
	if prefix == "" {
		prefix = "gw:iam:dpopn:"
	}
	return &RedisDPoPNonceStore{kv: kv, prefix: prefix}
}

// Issue 下发新 nonce（SetNX 写入，TTL 兜底过期；写失败返回空串——
// 上层收到空 nonce 不下发响应头，等同本轮未启用 nonce 挑战）。
func (s *RedisDPoPNonceStore) Issue() string {
	if s == nil || s.kv.SetNX == nil || s.kv.GetDel == nil {
		return ""
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	nonce := base64.RawURLEncoding.EncodeToString(buf)
	ok, err := s.kv.SetNX(context.Background(), s.prefix+nonce, "1", DPoPNonceTTL)
	if err != nil || !ok {
		return ""
	}
	return nonce
}

// Verify 校验并消费 nonce（GetDel 原子取删：存在即有效，重放第二次取不到）。
func (s *RedisDPoPNonceStore) Verify(nonce string) bool {
	if s == nil || s.kv.GetDel == nil || nonce == "" {
		return false
	}
	_, err := s.kv.GetDel(context.Background(), s.prefix+nonce)
	return err == nil
}

var (
	_ NonceIssuer   = (*RedisDPoPNonceStore)(nil)
	_ NonceVerifier = (*RedisDPoPNonceStore)(nil)
)
