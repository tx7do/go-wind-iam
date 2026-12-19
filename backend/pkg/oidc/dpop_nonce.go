package oidc

import (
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
// 社区版为进程内实现（单实例或粘性路由下有效）；多副本部署时由装配方
// 换 Redis 实现 NonceIssuer/NonceVerifier 接口。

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
