package auth

import "github.com/go-kratos/kratos/v2/errors"

const (
	reason string = "UNAUTHORIZED"
)

var (
	// ErrMissingDPoPProof 令牌绑定了 DPoP（cnf.jkt），但请求未携带 DPoP 证明头。
	ErrMissingDPoPProof = errors.Unauthorized("DPOP_PROOF_REQUIRED", "missing DPoP proof header")
	// ErrInvalidDPoPProof DPoP 证明格式/签名/时间/htm/htu 校验失败。
	ErrInvalidDPoPProof = errors.Unauthorized("DPOP_PROOF_INVALID", "invalid DPoP proof")
	// ErrDPoPKeyMismatch DPoP 证明公钥指纹与令牌 cnf.jkt 不一致。
	ErrDPoPKeyMismatch = errors.Unauthorized("DPOP_KEY_MISMATCH", "DPoP proof key does not match token binding")
	// ErrDPoPReplay DPoP 证明的 jti 已被使用（重放）。
	ErrDPoPReplay = errors.Unauthorized("DPOP_PROOF_REPLAY", "DPoP proof replay detected")
	// ErrMissingClientCert 令牌绑定了 mTLS 证书，但请求未携带客户端证书。
	ErrMissingClientCert = errors.Unauthorized("CLIENT_CERT_REQUIRED", "missing client certificate")
	// ErrClientCertMismatch 客户端证书指纹与令牌 cnf.x5t#S256 不一致。
	ErrClientCertMismatch = errors.Unauthorized("CLIENT_CERT_MISMATCH", "client certificate does not match token binding")
	// ErrInvalidClientCert 证书绑定校验未启用或证书不可解析。
	ErrInvalidClientCert = errors.Unauthorized("CLIENT_CERT_INVALID", "invalid client certificate")
	// ErrUseDPoPNonce DPoP-Nonce 强制模式下证明缺失/携带无效 nonce
	//（RFC 9449 §5.1;错误响应应附 DPoP-Nonce 头下发新挑战）。
	ErrUseDPoPNonce = errors.Unauthorized("USE_DPOP_NONCE", "server requires a DPoP nonce; retry with the DPoP-Nonce value")
)

var (
	ErrWrongContext        = errors.Unauthorized(reason, "wrong context for middleware")
	ErrMissingBearerToken  = errors.Unauthorized(reason, "missing bearer token")
	ErrValidateTokenFailed = errors.Unauthorized(reason, "validate token failed")

	ErrMissingJwtToken       = errors.Unauthorized(reason, "no jwt token in context")
	ErrExtractUserInfoFailed = errors.Unauthorized(reason, "extract user info failed")
	ErrExtractSubjectFailed  = errors.Unauthorized(reason, "extract subject failed")
	ErrAccessTokenExpired    = errors.Unauthorized(reason, "access token expired")
	ErrInvalidRequest        = errors.Unauthorized(reason, "invalid request")

	ErrAccessTokenCheckerNotConfigured = errors.Unauthorized(reason, "access token checker is not configured")
)
