package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/tx7do/go-utils/trans"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
)

// ═══════════════ CAS 3.0 协议服务端（Apereo CAS Server Protocol） ═══════════════
//
// 范围：SP-Initiated 的 login → ST 签发 → serviceValidate / p3/serviceValidate /
// validate / proxyValidate 校验。CAS 的「service」复用接入应用表达——应用
// grant_types 含 "cas" 即 CAS 接入，service URL 必须精确命中该应用的
// redirect_uris 之一（白名单；防开放重定向与 ticket 套取）。
// ST 一次性、10s TTL、与 service 强绑定；Redis 取即删。

const (
	casTicketPrefix      = "ST"
	casTicketTTL         = 10 * time.Second
	casTicketKeyFmt      = "iam:cas:st:%s"
	casGrantMarker       = "cas"
	CasAuthnFailureBody  = "no\n\n"
	CasValidateLocatorTx = "INVALID_TICKET"
	CasValidateLocatorSv = "INVALID_SERVICE"
	CasValidateLocatorIr = "INVALID_REQUEST"
)

// CasServiceRecord ST 落 Redis 的最小凭据集。
type CasServiceRecord struct {
	Service  string `json:"service"`
	UserID   int64  `json:"uid"`
	TenantID int64  `json:"tid"`
	Username string `json:"username"`
}

// CasServiceAllowed 判定 service URL 是否在册（存在 grant_types 含 cas 且
// redirect_uris 精确命中该 service 的启用应用）。
func (s *OidcService) CasServiceAllowed(ctx context.Context, service string) bool {
	if strings.TrimSpace(service) == "" {
		return false
	}
	resp, err := s.applicationRepo.List(ctx, &paginationV1.PagingRequest{
		NoPaging: trans.Ptr(true),
		FilteringType: &paginationV1.PagingRequest_Query{
			Query: `{"status": "ON"}`,
		},
	})
	if err != nil {
		return false
	}
	for _, app := range resp.GetItems() {
		hasCas := false
		for _, g := range app.GetGrantTypes() {
			if g == casGrantMarker {
				hasCas = true
				break
			}
		}
		if !hasCas {
			continue
		}
		for _, u := range app.GetRedirectUris() {
			if trimTrailingSlash(u) == trimTrailingSlash(service) {
				return true
			}
		}
	}
	return false
}

// trimTrailingSlash 规整比对用（service 与注册串尾斜杠差异不判失败）。
func trimTrailingSlash(s string) string {
	return strings.TrimRight(strings.TrimSpace(s), "/")
}

// CreateCasServiceTicket 签发 ST（一次性 + TTL + service 绑定）。
func (s *OidcService) CreateCasServiceTicket(ctx context.Context, userID, tenantID int64, username, service string) (string, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	ticket := casTicketPrefix + "-" + token
	raw := fmt.Sprintf(`{"service":%q,"uid":%d,"tid":%d,"username":%q}`,
		service, userID, tenantID, username)
	if err := s.redisClient.Set(ctx, fmt.Sprintf(casTicketKeyFmt, ticket), raw, casTicketTTL).Err(); err != nil {
		return "", err
	}
	return ticket, nil
}

// ValidateCasServiceTicket 取即删校验：票据不存在/过期 → ErrNotExist；
// service 不匹配 → ErrMismatch。一次性消费在成功与否之前发生（防重放穷举）。
func (s *OidcService) ValidateCasServiceTicket(ctx context.Context, ticket, service string) (*CasServiceRecord, error) {
	ticket = strings.TrimSpace(ticket)
	if !strings.HasPrefix(ticket, casTicketPrefix+"-") {
		return nil, ErrCasNotExist
	}
	key := fmt.Sprintf(casTicketKeyFmt, ticket)
	raw, err := s.redisClient.GetDel(ctx, key).Result()
	if err != nil {
		if err == redis.Nil {
			return nil, ErrCasNotExist
		}
		return nil, err
	}
	var rec CasServiceRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, ErrCasNotExist
	}
	if trimTrailingSlash(rec.Service) != trimTrailingSlash(service) {
		return nil, ErrCasMismatch
	}
	return &rec, nil
}

// CAS 校验哨兵错误（protocol_server 据此映射协议错误码）。
var (
	ErrCasNotExist  = errors.New("cas: ticket not found")
	ErrCasMismatch  = errors.New("cas: service mismatch")
)
