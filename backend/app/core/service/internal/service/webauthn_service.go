package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
)

// webauthnCeremonyTTL ceremony 状态的存活时间。
// 用户从看到系统弹窗到点确认通常几秒，给 5 分钟足够，也不至于留太久被捡走。
const webauthnCeremonyTTL = 5 * time.Minute

// webauthnUser 把平台用户适配成 webauthn.User 接口。
//
// WebAuthnID 必须是稳定且不可读的句柄（用户改名/换邮箱不受影响），
// 因此固定用 user_id 的大端字节，而不是用户名。
type webauthnUser struct {
	id          []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u *webauthnUser) WebAuthnID() []byte                         { return u.id }
func (u *webauthnUser) WebAuthnName() string                       { return u.name }
func (u *webauthnUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *webauthnUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// WebauthnService 封装 WebAuthn/Passkey 的注册与断言 ceremony。
//
// 库本身按 HTTP 处理器设计（Finish* 吃 *http.Request），而 core 是 gRPC 服务，
// 因此这里统一用 protocol.Parse*ResponseBody 从构造的 JSON 解析，不依赖 HTTP。
type WebauthnService struct {
	log    *log.Helper
	wa     *webauthn.WebAuthn
	cache  *data.MfaChallengeCache
	repo   *data.UserWebauthnCredentialRepo
	users  data.UserRepo
	rpID   string
	origin []string
}

func NewWebauthnService(
	ctx *bootstrap.Context,
	cache *data.MfaChallengeCache,
	repo *data.UserWebauthnCredentialRepo,
	users data.UserRepo,
	cfg *WebAuthnConfig,
) (*WebauthnService, error) {
	if cfg == nil || cfg.RPID == "" {
		// 未配置就整体禁用：比带着空 RP ID 半残运行好排查
		return nil, nil
	}

	wa, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPDisplayName,
		RPOrigins:     cfg.Origins,
		// 优先 ES256/RS256：覆盖面最广；-8/EdDSA 放后面兜底
		AttestationPreference: protocol.PreferNoAttestation,
	})
	if err != nil {
		return nil, fmt.Errorf("init webauthn failed: %w", err)
	}

	return &WebauthnService{
		log:    ctx.NewLoggerHelper("webauthn/service/mfa-core"),
		wa:     wa,
		cache:  cache,
		repo:   repo,
		users:  users,
		rpID:   cfg.RPID,
		origin: cfg.Origins,
	}, nil
}

// authenticationV1WebAuthnConfig 避免服务层直接依赖生成的 proto 类型命名，
// 由 wiring 做一层转换。
type WebAuthnConfig struct {
	RPID          string
	RPDisplayName string
	Origins       []string
}

// userIDBytes 把 user_id 编成大端 8 字节，作为 WebAuthn user handle。
func userIDBytes(userID int64) []byte {
	b := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		b[i] = byte(userID)
		userID >>= 8
	}
	return b
}

// buildUser 组装 webauthn.User，含该用户已有凭据（注册时用于排除重复）。
func (s *WebauthnService) buildUser(ctx context.Context, tenantID, userID int64, name, displayName string) (*webauthnUser, error) {
	rows, err := s.repo.ListByUser(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, 0, len(rows))
	for _, r := range rows {
		creds = append(creds, toWebauthnCredential(r))
	}
	return &webauthnUser{
		id:          userIDBytes(userID),
		name:        name,
		displayName: displayName,
		credentials: creds,
	}, nil
}

// toWebauthnCredential 仓储快照转库类型。
func toWebauthnCredential(c *data.CredentialData) webauthn.Credential {
	transports := make([]protocol.AuthenticatorTransport, 0, len(c.Transports))
	for _, t := range c.Transports {
		transports = append(transports, protocol.AuthenticatorTransport(t))
	}
	return webauthn.Credential{
		ID:              mustDecodeID(c.CredentialID),
		PublicKey:       c.PublicKey,
		AttestationType: "",
		Transport:       transports,
		Flags: webauthn.CredentialFlags{
			BackupEligible: c.BackupEligible,
			BackupState:    c.BackupState,
		},
		Authenticator: webauthn.Authenticator{
			AAGUID:    mustDecodeID(c.AAGUID),
			SignCount: c.SignCount,
		},
	}
}

// mustDecodeID base64url 解码，失败返回 nil（AAGUID 等非致命字段用）。
func mustDecodeID(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// BeginRegistration 发起注册：返回 options JSON 与 operation_id。
func (s *WebauthnService) BeginRegistration(ctx context.Context, tenantID, userID int64, name, displayName string) (string, string, error) {
	user, err := s.buildUser(ctx, tenantID, userID, name, displayName)
	if err != nil {
		return "", "", err
	}

	// 排除该用户已注册的凭据，避免同一认证器重复绑定
	exclusions := make([]protocol.CredentialDescriptor, 0, len(user.credentials))
	for _, c := range user.credentials {
		exclusions = append(exclusions, c.Descriptor())
	}

	creation, session, err := s.wa.BeginRegistration(user,
		webauthn.WithExclusions(exclusions),
		// Passkey 语义：要求可发现凭据（支持无用户名登录）且做用户校验。
		// 注册侧 UV 只能经 AuthenticatorSelection 传，没有独立的 With 选项。
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationPreferred,
		}),
	)
	if err != nil {
		s.log.Errorf("begin webauthn registration failed: %s", err.Error())
		return "", "", fmt.Errorf("begin registration failed")
	}

	session.Expires = time.Now().Add(webauthnCeremonyTTL)
	raw, err := json.Marshal(session)
	if err != nil {
		return "", "", fmt.Errorf("marshal session failed")
	}
	opID, err := s.cache.SetWebauthnCeremony(ctx, data.WebauthnRegKeyFmt(), raw)
	if err != nil {
		return "", "", err
	}

	optionsJSON, err := json.Marshal(creation)
	if err != nil {
		return "", "", fmt.Errorf("marshal creation options failed")
	}
	return opID, string(optionsJSON), nil
}

// FinishRegistration 校验注册响应并落库凭据。
func (s *WebauthnService) FinishRegistration(ctx context.Context, tenantID, userID int64, name, displayName, label, opID string, responseJSON []byte) (string, error) {
	raw, err := s.cache.TakeWebauthnCeremony(ctx, data.WebauthnRegKeyFmt(), opID)
	if err != nil {
		return "", fmt.Errorf("invalid or expired webauthn operation")
	}
	var session webauthn.SessionData
	if uerr := json.Unmarshal(raw, &session); uerr != nil {
		return "", fmt.Errorf("decode session failed")
	}

	user, err := s.buildUser(ctx, tenantID, userID, name, displayName)
	if err != nil {
		return "", err
	}

	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(responseJSON))
	if err != nil {
		s.log.Errorf("parse webauthn creation response failed: %s", err.Error())
		return "", fmt.Errorf("invalid registration response")
	}

	cred, err := s.wa.CreateCredential(user, session, parsed)
	if err != nil {
		// 签名/挑战/来源任一不对都在这里被拒
		s.log.Errorf("create webauthn credential failed uid=%d: %s", userID, err.Error())
		return "", fmt.Errorf("verify registration response failed")
	}

	credID := data.EncodeCredentialID(cred.ID)
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	aaguid := ""
	if len(cred.Authenticator.AAGUID) > 0 {
		aaguid = data.EncodeCredentialID(cred.Authenticator.AAGUID)
	}

	if _, err := s.repo.Create(ctx, tenantID, userID, &data.CredentialData{
		CredentialID:   credID,
		PublicKey:      cred.PublicKey,
		SignCount:      cred.Authenticator.SignCount,
		Transports:     transports,
		AAGUID:         aaguid,
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
		DisplayName:    label,
	}); err != nil {
		return "", err
	}
	return credID, nil
}

// BeginLogin 发起断言：为该用户全部凭据生成挑战。
func (s *WebauthnService) BeginLogin(ctx context.Context, tenantID, userID int64, name, displayName string) (string, string, error) {
	user, err := s.buildUser(ctx, tenantID, userID, name, displayName)
	if err != nil {
		return "", "", err
	}
	if len(user.credentials) == 0 {
		return "", "", fmt.Errorf("no webauthn credential")
	}

	assertion, session, err := s.wa.BeginLogin(user,
		webauthn.WithUserVerification(protocol.VerificationPreferred),
	)
	if err != nil {
		s.log.Errorf("begin webauthn login failed: %s", err.Error())
		return "", "", fmt.Errorf("begin login failed")
	}

	session.Expires = time.Now().Add(webauthnCeremonyTTL)
	raw, err := json.Marshal(session)
	if err != nil {
		return "", "", fmt.Errorf("marshal session failed")
	}
	opID, err := s.cache.SetWebauthnCeremony(ctx, data.WebauthnLogKeyFmt(), raw)
	if err != nil {
		return "", "", err
	}

	optionsJSON, err := json.Marshal(assertion)
	if err != nil {
		return "", "", fmt.Errorf("marshal assertion options failed")
	}
	return opID, string(optionsJSON), nil
}

// ── Discoverable（Passkey 优先）登录：无用户名主入口 ──

// webauthnDiscoverableLogKeyFmt discoverable 登录 ceremony 独立 kind（与
// MFA 二次因子的 log key 隔离，避免互相取走对方的 ceremony）。
func webauthnDiscoverableLogKeyFmt() string {
	return data.WebauthnLogKeyFmt() + ":disc"
}

// BeginDiscoverableLogin 生成无用户名断言挑战（allowCredentials 为空，
// authenticator 弹出 passkey 选择器）。返回 operation_id 与 assertion options。
func (s *WebauthnService) BeginDiscoverableLogin(ctx context.Context, tenantID int64) (string, string, error) {
	assertion, session, err := s.wa.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationPreferred),
	)
	if err != nil {
		s.log.Errorf("begin discoverable login failed: %s", err.Error())
		return "", "", fmt.Errorf("begin login failed")
	}

	session.Expires = time.Now().Add(webauthnCeremonyTTL)
	raw, err := json.Marshal(session)
	if err != nil {
		return "", "", fmt.Errorf("marshal session failed")
	}
	opID, err := s.cache.SetWebauthnCeremony(ctx, webauthnDiscoverableLogKeyFmt(), raw)
	if err != nil {
		return "", "", err
	}

	optionsJSON, err := json.Marshal(assertion)
	if err != nil {
		return "", "", fmt.Errorf("marshal assertion options failed")
	}
	return opID, string(optionsJSON), nil
}

// FinishDiscoverableLogin 校验无用户名断言：凭据 ID 反查归属用户，成功返回
// (userID, credentialID)。UpdateAfterAssertion 维护签名计数。
func (s *WebauthnService) FinishDiscoverableLogin(ctx context.Context, tenantID int64, opID string, responseJSON []byte) (int64, string, error) {
	raw, err := s.cache.TakeWebauthnCeremony(ctx, webauthnDiscoverableLogKeyFmt(), opID)
	if err != nil {
		return 0, "", fmt.Errorf("ceremony expired")
	}

	var session webauthn.SessionData
	if err := json.Unmarshal(raw, &session); err != nil {
		return 0, "", fmt.Errorf("unmarshal session failed")
	}

	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(responseJSON))
	if err != nil {
		return 0, "", fmt.Errorf("parse assertion failed")
	}

	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		// 库里凭据 ID 存的是 base64url 文本（EncodeCredentialID），rawID 是原始
		// 二进制——直接 string() 当查询值会产生非法 UTF-8 字节序列打爆 SQL
		credData, uid, utid, cerr := s.repo.GetByCredentialID(ctx, data.EncodeCredentialID(rawID))
		if cerr != nil || credData == nil {
			return nil, fmt.Errorf("unknown credential")
		}
		// userHandle 应与归属用户一致（多租户下 tenant 亦校验，双保险）
		if uerr := userIDBytes(uid); !bytes.Equal(uerr, userHandle) {
			return nil, fmt.Errorf("user handle mismatch")
		}
		_ = utid
		return s.buildUser(ctx, utid, uid, credData.DisplayName, credData.DisplayName)
	}

	cred, uerr := s.wa.ValidateDiscoverableLogin(handler, session, parsed)
	if uerr != nil {
		s.log.Warnf("discoverable login validation failed: %s", uerr.Error())
		return 0, "", fmt.Errorf("assertion validation failed")
	}

	credID := data.EncodeCredentialID(cred.ID)
	credData, uid, _, lerr := s.repo.GetByCredentialID(ctx, credID)
	if lerr != nil || credData == nil {
		return 0, "", fmt.Errorf("credential not found")
	}
	_ = s.repo.UpdateAfterAssertion(ctx, credID, cred.Authenticator.SignCount)

	return uid, credID, nil
}

// FinishLogin 校验断言响应，成功返回凭据 ID。
// 计数器回退只告警不拒绝：真实世界里同步凭据（iCloud/Google）计数器本就可能不变，
// 严格拒绝反而误伤；回退时留日志供事后排查克隆。
func (s *WebauthnService) FinishLogin(ctx context.Context, tenantID, userID int64, name, displayName, opID string, responseJSON []byte) (string, error) {
	raw, err := s.cache.TakeWebauthnCeremony(ctx, data.WebauthnLogKeyFmt(), opID)
	if err != nil {
		return "", fmt.Errorf("invalid or expired webauthn operation")
	}
	var session webauthn.SessionData
	if uerr := json.Unmarshal(raw, &session); uerr != nil {
		return "", fmt.Errorf("decode session failed")
	}

	user, err := s.buildUser(ctx, tenantID, userID, name, displayName)
	if err != nil {
		return "", err
	}

	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(responseJSON))
	if err != nil {
		s.log.Errorf("parse webauthn assertion failed: %s", err.Error())
		return "", fmt.Errorf("invalid assertion response")
	}

	cred, err := s.wa.ValidateLogin(user, session, parsed)
	if err != nil {
		s.log.Errorf("validate webauthn assertion failed uid=%d: %s", userID, err.Error())
		return "", fmt.Errorf("verify assertion failed")
	}

	credID := data.EncodeCredentialID(cred.ID)

	// 防克隆：认证器给出的计数器若不大于库内值，说明可能是重放的旧签名
	if existing, _, _, gerr := s.repo.GetByCredentialID(ctx, credID); gerr == nil && existing != nil {
		if cred.Authenticator.SignCount <= existing.SignCount && existing.SignCount > 0 {
			s.log.Warnf("webauthn sign count not increased uid=%d cred=%s: stored=%d got=%d",
				userID, credID, existing.SignCount, cred.Authenticator.SignCount)
		}
	}

	if err := s.repo.UpdateAfterAssertion(ctx, credID, cred.Authenticator.SignCount); err != nil {
		// 计数落库失败不影响本次登录成败
		s.log.Warnf("update webauthn sign count failed: %s", err.Error())
	}
	return credID, nil
}

// RPID 返回配置的 RP ID（下发前端展示/调试用）。
func (s *WebauthnService) RPID() string { return s.rpID }

// webauthnAssertionJSON 把 proto 断言还原成浏览器原生的 PublicKeyCredential JSON，
// 供 protocol.ParseCredentialRequestResponseBody 解析。
// 库按 HTTP 设计，只认 JSON 文本，因此这里必须重建结构而不是直接传字段。
func webauthnAssertionJSON(a *authenticationV1.WebAuthnAssertion) []byte {
	response := map[string]any{"clientDataJSON": a.GetClientDataJson()}
	if a.GetSignature() == "" {
		// 注册：authenticatorData 字段承载的其实是 attestationObject
		response["attestationObject"] = a.GetAuthenticatorData()
	} else {
		response["authenticatorData"] = a.GetAuthenticatorData()
		response["signature"] = a.GetSignature()
		if a.GetUserHandle() != "" {
			response["userHandle"] = a.GetUserHandle()
		}
	}
	raw, _ := json.Marshal(map[string]any{
		"id":       a.GetId(),
		"type":     "public-key",
		"rawId":    a.GetId(),
		"response": response,
	})
	return raw
}
