package jwt

import (
	"errors"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/golang-jwt/jwt/v5"
	"github.com/tx7do/go-utils/trans"

	authn "github.com/tx7do/kratos-authn/engine"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"
	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
)

const (
	ClaimFieldUserName  = authn.ClaimFieldSubject // 用户名
	ClaimFieldUserID    = "uid"                   // 用户 ID
	ClaimFieldTenantID  = "tid"                   // 租户 ID
	ClaimFieldClientID  = "cid"                   // 客户端 ID
	ClaimFieldDeviceID  = "did"                   // 设备 ID
	ClaimFieldRoleCodes = "roc"                   // 角色码列表
	ClaimFieldDataScope = "ds"                    // 数据范围
	ClaimFieldOrgUnitID = "ouid"                  // 组织单元 ID
	// ClaimFieldConfirmation RFC 7800 / RFC 9449：令牌持有者绑定（DPoP / mTLS）。
	// 值为 JSON 对象 {"jkt": "<JWK thumbprint>"}（DPoP）或 {"x5t#S256": "..."}（mTLS）。
	ClaimFieldConfirmation = "cnf"
)

const (
	// defaultTokenLeeway 令牌时间容差，防止因时间不同步导致的验证失败
	defaultTokenLeeway = 60 * time.Second

	// DefaultTokenExpiration 默认令牌过期时间：2 小时
	DefaultTokenExpiration = 2 * time.Hour

	// DefaultRefreshTokenExpiration 默认刷新令牌过期时间：7 天
	DefaultRefreshTokenExpiration = 7 * 24 * time.Hour
)

// NewUserTokenPayload 创建用户令牌
func NewUserTokenPayload(
	username string,
	userID int64,
	tenantID int64,
	orgUnitID *int64,
	roleCodes []string,
	dataScope *identityV1.DataScope,
	clientID *string,
	deviceID *string,
) *authenticationV1.UserTokenPayload {
	return &authenticationV1.UserTokenPayload{
		Username:  trans.Ptr(username),
		UserId:    userID,
		TenantId:  trans.Ptr(tenantID),
		OrgUnitId: orgUnitID,
		Roles:     roleCodes,
		ClientId:  clientID,
		DeviceId:  deviceID,
		DataScope: dataScope,
	}
}

// NewUserTokenAuthClaims 创建用户令牌认证声明
func NewUserTokenAuthClaims(
	tokenPayload *authenticationV1.UserTokenPayload,
	expirationTime *time.Time,
) *authn.AuthClaims {
	authClaims := authn.AuthClaims{
		ClaimFieldUserName:       tokenPayload.GetUsername(),
		ClaimFieldUserID:         tokenPayload.GetUserId(),
		ClaimFieldTenantID:       tokenPayload.GetTenantId(),
		authn.ClaimFieldIssuedAt: time.Now().Unix(),
	}

	if expirationTime != nil {
		authClaims[authn.ClaimFieldExpirationTime] = expirationTime.Unix()
	}

	if tokenPayload.Jti != nil {
		authClaims[authn.ClaimFieldJwtID] = tokenPayload.GetJti()
	}

	if len(tokenPayload.Roles) > 0 {
		authClaims[ClaimFieldRoleCodes] = tokenPayload.Roles
	}
	if tokenPayload.DeviceId != nil {
		authClaims[ClaimFieldDeviceID] = tokenPayload.GetDeviceId()
	}
	if tokenPayload.ClientId != nil {
		authClaims[ClaimFieldClientID] = tokenPayload.GetClientId()
	}

	if tokenPayload.DataScope != nil {
		authClaims[ClaimFieldDataScope] = tokenPayload.GetDataScope().String()
	}
	if tokenPayload.OrgUnitId != nil {
		authClaims[ClaimFieldOrgUnitID] = tokenPayload.GetOrgUnitId()
	}
	if tokenPayload.GetDpopJkt() != "" || tokenPayload.GetMtlsX5TS256() != "" {
		cnf := map[string]interface{}{}
		if tokenPayload.GetDpopJkt() != "" {
			cnf["jkt"] = tokenPayload.GetDpopJkt()
		}
		if tokenPayload.GetMtlsX5TS256() != "" {
			cnf["x5t#S256"] = tokenPayload.GetMtlsX5TS256()
		}
		authClaims[ClaimFieldConfirmation] = cnf
	}

	return &authClaims
}

// NewUserTokenPayloadWithClaims 从认证声明创建用户令牌
func NewUserTokenPayloadWithClaims(claims *authn.AuthClaims) (*authenticationV1.UserTokenPayload, error) {
	payload := &authenticationV1.UserTokenPayload{}

	sub, err := claims.GetSubject()
	if err != nil {
		log.Errorf("GetSubject failed: %v", err)
	}
	if sub != "" {
		payload.Username = trans.Ptr(sub)
	}

	jti, err := claims.GetJwtID()
	if err != nil {
		log.Errorf("GetJwtID failed: %v", err)
	}
	if jti != "" {
		payload.Jti = trans.Ptr(jti)
	}

	userId, err := claims.GetInt64(ClaimFieldUserID)
	if err != nil {
		log.Errorf("GetUint32 ClaimFieldUserID failed: %v", err)
	}
	if userId != 0 {
		payload.UserId = userId
	}

	tenantId, err := claims.GetInt64(ClaimFieldTenantID)
	if err != nil {
		log.Errorf("GetUint32 ClaimFieldTenantID failed: %v", err)
	}
	if tenantId != 0 {
		payload.TenantId = trans.Ptr(tenantId)
	}

	clientId, err := claims.GetString(ClaimFieldClientID)
	if err != nil {
		log.Errorf("GetString ClaimFieldClientID failed: %v", err)
	}
	if clientId != "" {
		payload.ClientId = trans.Ptr(clientId)
	}

	deviceId, err := claims.GetString(ClaimFieldDeviceID)
	if err != nil {
		log.Errorf("GetString ClaimFieldDeviceID failed: %v", err)
	}
	if deviceId != "" {
		payload.DeviceId = trans.Ptr(deviceId)
	}

	roleCodes, err := claims.GetStrings(ClaimFieldRoleCodes)
	if err != nil {
		log.Errorf("GetStrings ClaimFieldRoleCodes failed: %v", err)
	}
	if roleCodes != nil {
		payload.Roles = roleCodes
	}

	dataScope, err := claims.GetString(ClaimFieldDataScope)
	if err != nil {
		log.Errorf("GetString ClaimFieldDataScope failed: %v", err)
	}
	if dataScope != "" {
		v, ok := identityV1.DataScope_value[dataScope]
		if ok {
			payload.DataScope = trans.Ptr(identityV1.DataScope(v))
		}
	}

	orgUnitID, err := claims.GetInt64(ClaimFieldOrgUnitID)
	if err != nil {
		log.Errorf("GetUint32 ClaimFieldOrgUnitID failed: %v", err)
	}
	if orgUnitID != 0 {
		payload.OrgUnitId = trans.Ptr(orgUnitID)
	}

	// cnf（RFC 7800 确认声明）：持有者绑定。
	// jkt → DPoP 公钥指纹（RFC 9449）；x5t#S256 → mTLS 证书指纹（RFC 8705）。
	// 类型不符跳过而非崩溃（与其余字段一致的两值断言策略）。
	if cnf, ok := (*claims)[ClaimFieldConfirmation].(map[string]interface{}); ok {
		if jkt, ok := cnf["jkt"].(string); ok && jkt != "" {
			payload.DpopJkt = trans.Ptr(jkt)
		}
		if tp, ok := cnf["x5t#S256"].(string); ok && tp != "" {
			payload.MtlsX5TS256 = trans.Ptr(tp)
		}
	}

	return payload, nil
}

// NewUserTokenPayloadWithJwtMapClaims 从 JWT MapClaims 创建用户令牌
func NewUserTokenPayloadWithJwtMapClaims(claims jwt.MapClaims) (*authenticationV1.UserTokenPayload, error) {
	payload := &authenticationV1.UserTokenPayload{}

	sub, err := claims.GetSubject()
	if err != nil {
		log.Errorf("GetSubject failed: %v", err)
	}
	if sub != "" {
		payload.Username = trans.Ptr(sub)
	}

	// 以下字段一律两值断言：claims 来自客户端可伪造的 Authorization 头（审计中间件
	// 甚至是不验签的 ParseUnverified），claim 类型不符时单值断言会 panic 崩掉请求
	// goroutine（未认证 DoS）。类型不符跳过该字段而非崩溃。
	userId, _ := claims[ClaimFieldUserID]
	if v, ok := userId.(float64); ok {
		payload.UserId = int64(v)
	}

	tenantId, _ := claims[ClaimFieldTenantID]
	if v, ok := tenantId.(float64); ok {
		payload.TenantId = trans.Ptr(int64(v))
	}

	clientId, _ := claims[ClaimFieldClientID]
	if v, ok := clientId.(string); ok {
		payload.ClientId = trans.Ptr(v)
	}

	deviceId, _ := claims[ClaimFieldDeviceID]
	if v, ok := deviceId.(string); ok {
		payload.DeviceId = trans.Ptr(v)
	}

	dataScope, _ := claims[ClaimFieldDataScope]
	if v, ok := dataScope.(string); ok {
		if n, exists := identityV1.DataScope_value[v]; exists {
			payload.DataScope = trans.Ptr(identityV1.DataScope(n))
		}
	}

	orgUnitID, _ := claims[ClaimFieldOrgUnitID]
	if v, ok := orgUnitID.(float64); ok {
		payload.OrgUnitId = trans.Ptr(int64(v))
	}

	// cnf.jkt（RFC 7800 确认声明）：DPoP 持有者绑定指纹。
	// 同样用两值断言，类型不符跳过而非崩溃。
	cnf, _ := claims[ClaimFieldConfirmation]
	if m, ok := cnf.(map[string]interface{}); ok {
		if jkt, ok := m["jkt"].(string); ok && jkt != "" {
			payload.DpopJkt = trans.Ptr(jkt)
		}
	}

	roleCodes, _ := claims[ClaimFieldRoleCodes]
	if roleCodes != nil {
		switch itf := roleCodes.(type) {
		case []interface{}:
			for _, rc := range itf {
				if s, ok := rc.(string); ok {
					payload.Roles = append(payload.Roles, s)
				}
			}

		case []string:
			payload.Roles = itf

		default:
			return nil, errors.New("invalid roleCodes type")
		}
	}

	return payload, nil
}

// IsTokenExpired 检查令牌是否过期
func IsTokenExpired(claims *authn.AuthClaims) bool {
	if claims == nil {
		return true
	}

	exp, _ := claims.GetExpirationTime()
	if exp == nil {
		// 没有 exp 声明时不认为是过期（按原逻辑）
		return false
	}

	now := time.Now().UTC()
	return now.After(exp.Time.UTC().Add(defaultTokenLeeway))
}

// IsTokenNotValidYet 检查令牌是否未生效
func IsTokenNotValidYet(claims *authn.AuthClaims) bool {
	if claims == nil {
		return true
	}

	nbf, _ := claims.GetNotBefore()
	if nbf == nil {
		// 没有 nbf 声明时不认为是未生效
		return false
	}

	now := time.Now().UTC()
	return now.Add(defaultTokenLeeway).Before(nbf.Time.UTC())
}
