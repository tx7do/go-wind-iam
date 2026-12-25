package service

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	"go-wind-iam/pkg/oidc"
)

// Device Flow (RFC 8628) 状态记录（Redis，device_code 为键）。
type deviceFlowRecord struct {
	ClientID   string    `json:"client_id"`
	Scope      string    `json:"scope"`
	UserCode   string    `json:"user_code"`
	Status     string    `json:"status"` // pending / approved / denied
	UserID     int64     `json:"user_id"`
	TenantID   int64     `json:"tenant_id"`
	RoleCodes  []string  `json:"role_codes"`
	CreatedAt  time.Time `json:"created_at"`
	Interval   int       `json:"interval"`
	LastPollAt time.Time `json:"last_poll_at"`
}

const (
	deviceFlowStatusPending  = "pending"
	deviceFlowStatusApproved = "approved"
	deviceFlowStatusDenied   = "denied"
	deviceFlowTTL            = 10 * time.Minute
	deviceFlowInterval       = 5 // 秒（推荐轮询间隔）
)

// deviceCodeKey / userCodeKey Redis 键前缀。
func deviceCodeKey(dc string) string { return "iam:oidc:device:" + dc }
func userCodeKey(uc string) string   { return "iam:oidc:device_uc:" + uc }

// StartDeviceFlow RFC 8628 §3.1：设备端发起授权请求。
// 返回 device_code（设备轮询用）、user_code（用户输入/点击用）与
// verification_uri(_complete)。scope 按应用白名单收窄。
func (s *OidcService) StartDeviceFlow(ctx context.Context, clientID, scope string) (*oidc.DeviceFlowStart, error) {
	app, err := s.applicationRepo.GetByClientID(ctx, clientID)
	if err != nil || app == nil {
		return nil, fmt.Errorf("unknown client")
	}

	allowed := make(map[string]bool, len(app.Scopes))
	for _, sc := range app.Scopes {
		allowed[sc] = true
	}
	var granted []string
	for _, sc := range strings.Fields(scope) {
		if allowed[sc] {
			granted = append(granted, sc)
		}
	}
	finalScope := strings.Join(granted, " ")

	dc, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	uc, err := randomUserCode()
	if err != nil {
		return nil, err
	}

	rec := deviceFlowRecord{
		ClientID:  clientID,
		Scope:     finalScope,
		UserCode:  uc,
		Status:    deviceFlowStatusPending,
		CreatedAt: time.Now(),
		Interval:  deviceFlowInterval,
	}
	raw := oidc.MustJSON(rec)
	pipe := s.redisClient.Pipeline()
	pipe.Set(ctx, deviceCodeKey(dc), raw, deviceFlowTTL)
	pipe.Set(ctx, userCodeKey(uc), dc, deviceFlowTTL)
	if _, err = pipe.Exec(ctx); err != nil {
		return nil, err
	}

	return &oidc.DeviceFlowStart{
		DeviceCode:              dc,
		UserCode:                uc,
		VerificationURI:         s.issuer + oidc.PathDevice,
		VerificationURIComplete: s.issuer + oidc.PathDevice + "?user_code=" + uc,
		ExpiresIn:               int(deviceFlowTTL.Seconds()),
		Interval:                deviceFlowInterval,
		Scope:                   finalScope,
	}, nil
}

// PollDeviceFlow RFC 8628 §3.4/§3.5：设备端轮询令牌端点。
// pending / slow_down / expired / denied 以协议错误返回；approved 签发令牌并消费。
func (s *OidcService) PollDeviceFlow(ctx context.Context, deviceCode string) (*oidc.TokenResponse, *oidc.ProtocolError) {
	raw, err := s.redisClient.Get(ctx, deviceCodeKey(deviceCode)).Result()
	if err != nil {
		return nil, oidc.NewProtocolError(oidc.ErrExpiredToken, "device code expired", 400)
	}
	var rec deviceFlowRecord
	if err := oidc.MustUnmarshalJSON([]byte(raw), &rec); err != nil {
		return nil, oidc.NewProtocolError(oidc.ErrExpiredToken, "corrupt device record", 400)
	}

	// 轮询节流：间隔过短报 slow_down
	if rec.LastPollAt.Add(time.Duration(rec.Interval-1) * time.Second).After(time.Now()) {
		return nil, oidc.NewProtocolError(oidc.ErrSlowDown, "slow down", 400)
	}
	remainingTTL := time.Until(rec.CreatedAt.Add(deviceFlowTTL))
	if remainingTTL <= 0 {
		s.redisClient.Del(ctx, deviceCodeKey(deviceCode), userCodeKey(rec.UserCode))
		return nil, oidc.NewProtocolError(oidc.ErrExpiredToken, "device code expired", 400)
	}

	switch rec.Status {
	case deviceFlowStatusDenied:
		s.redisClient.Del(ctx, deviceCodeKey(deviceCode), userCodeKey(rec.UserCode))
		return nil, oidc.NewProtocolError(oidc.ErrAccessDenied, "user denied the request", 403)
	case deviceFlowStatusPending:
		rec.LastPollAt = time.Now()
		s.redisClient.Set(ctx, deviceCodeKey(deviceCode), oidc.MustJSON(rec), remainingTTL)
		return nil, oidc.NewProtocolError(oidc.ErrAuthorizationPending, "authorization pending", 400)
	case deviceFlowStatusApproved:
		// 继续签发令牌
	default:
		s.redisClient.Del(ctx, deviceCodeKey(deviceCode), userCodeKey(rec.UserCode))
		return nil, oidc.NewProtocolError(oidc.ErrExpiredToken, "invalid device record status", 400)
	}

	// approved：签发令牌并消费记录
	claims := map[string]interface{}{
		"sub":       fmt.Sprintf("%d", rec.UserID),
		"tenant_id": rec.TenantID,
		"scope":     rec.Scope,
		"roles":     rec.RoleCodes,
		"aud":       []string{rec.ClientID},
	}
	resp, err := s.tokener.ExchangeAccessToken(claims, &oidc.TokenExchangeRequest{
		Audience: rec.ClientID,
		Scope:    rec.Scope,
	}, time.Now())
	if err != nil {
		return nil, oidc.NewProtocolError(oidc.ErrServerError, "issue token failed", 500)
	}
	s.redisClient.Del(ctx, deviceCodeKey(deviceCode), userCodeKey(rec.UserCode))

	return &oidc.TokenResponse{
		AccessToken: resp.AccessToken,
		TokenType:   resp.TokenType,
		ExpiresIn:   resp.ExpiresIn,
		Scope:       resp.Scope,
	}, nil
}

// ApproveDeviceCode 用户在验证页点「同意」：把 device_code 记录绑定为 approved。
func (s *OidcService) ApproveDeviceCode(ctx context.Context, userCode string, userID, tenantID int64, roleCodes []string) error {
	dc, err := s.redisClient.Get(ctx, userCodeKey(userCode)).Result()
	if err != nil {
		return fmt.Errorf("user code not found or expired")
	}
	raw, err := s.redisClient.Get(ctx, deviceCodeKey(dc)).Result()
	if err != nil {
		return fmt.Errorf("device code not found or expired")
	}
	var rec deviceFlowRecord
	if err := oidc.MustUnmarshalJSON([]byte(raw), &rec); err != nil {
		return err
	}
	if rec.Status != deviceFlowStatusPending {
		return fmt.Errorf("device code already processed")
	}
	remainingTTL := time.Until(rec.CreatedAt.Add(deviceFlowTTL))
	if remainingTTL <= 0 {
		return fmt.Errorf("device code expired")
	}
	rec.Status = deviceFlowStatusApproved
	rec.UserID = userID
	rec.TenantID = tenantID
	rec.RoleCodes = roleCodes
	s.redisClient.Set(ctx, deviceCodeKey(dc), oidc.MustJSON(rec), remainingTTL)
	return nil
}

// DenyDeviceCode 用户在验证页点「拒绝」。
func (s *OidcService) DenyDeviceCode(ctx context.Context, userCode string) error {
	dc, err := s.redisClient.Get(ctx, userCodeKey(userCode)).Result()
	if err != nil {
		return fmt.Errorf("user code not found or expired")
	}
	raw, err := s.redisClient.Get(ctx, deviceCodeKey(dc)).Result()
	if err != nil {
		return fmt.Errorf("device code not found")
	}
	var rec deviceFlowRecord
	if err := oidc.MustUnmarshalJSON([]byte(raw), &rec); err != nil {
		return err
	}
	if rec.Status != deviceFlowStatusPending {
		return fmt.Errorf("device code already processed")
	}
	remainingTTL := time.Until(rec.CreatedAt.Add(deviceFlowTTL))
	if remainingTTL <= 0 {
		return fmt.Errorf("device code expired")
	}
	rec.Status = deviceFlowStatusDenied
	s.redisClient.Set(ctx, deviceCodeKey(dc), oidc.MustJSON(rec), remainingTTL)
	return nil
}

// randomUserCode 生成 8 位人类可读 user_code（Crockford Base32 去混淆字符集）。
func randomUserCode() (string, error) {
	const charset = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, 8)
	for i, b := range raw {
		out[i] = charset[int(b)%len(charset)]
	}
	// XXXX-XXXX 分组
	return string(out[:4]) + "-" + string(out[4:]), nil
}
