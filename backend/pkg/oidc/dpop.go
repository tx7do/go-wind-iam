package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
)

// RFC 9449 OAuth 2.0 Demonstrating Proof of Possession (DPoP)。
//
// 本实现覆盖社区版所需的子集：
//   - `DPoP` 证明 JWT 的解析与验签（支持 ES256 / RS256）
//   - `htm` / `htu` / `iat` / `jti` 校验（`ath` 在携带 access_token 时校验）
//   - JWK 指纹（RFC 7638 thumbprint）作为令牌绑定的 `cnf.jkt`
//   - `DPoP-Nonce` 挑战响应（可选，由调用方按需启用）

const (
	// HeaderDPoP 请求头名。
	HeaderDPoP = "DPoP"
	// HeaderDPoPNonce 服务端下发的 nonce 响应头。
	HeaderDPoPNonce = "DPoP-Nonce"

	// DPoPJWTType DPoP 证明 JWT 的 typ 头。
	DPoPJWTType = "dpop+jwt"

	// DPoPProofLifetime 证明的最大时间偏移（RFC 9449 §4.3 建议 ≤ 5 分钟）。
	DPoPProofLifetime = 5 * time.Minute
)

// DPoPProof 解析后的 DPoP 证明。
type DPoPProof struct {
	// JKT 公钥 JWK 指纹（RFC 7638），即令牌绑定的 cnf.jkt 值。
	JKT string
	// JTI 证明唯一标识（用于重放防护）。
	JTI string
	// HTM / HTU 证明绑定的方法与 URI。
	HTM string
	HTU string
	// IAT 签发时刻。
	IAT time.Time
	// ATH access_token 的哈希（RFC 9449 §4.2），可为空。
	ATH string
	// Nonce 服务端下发的挑战值（RFC 9449 §5;强制模式下必须匹配）。
	Nonce string
	// PublicKey 证明携带的公钥。
	PublicKey crypto.PublicKey
}

// ParseDPoPProof 解析并验签 DPoP 证明 JWT。
//
// 校验项：typ=dpop+jwt、alg 为 ES256/RS256、jwk 存在且自签验签通过、
// htm/htu 与请求匹配、iat 在允许偏移内。
func ParseDPoPProof(proof, method, uri string, now time.Time) (*DPoPProof, error) {
	if proof == "" {
		return nil, errors.New("dpop: missing proof")
	}
	if method == "" || uri == "" {
		return nil, errors.New("dpop: method and uri are required")
	}

	parser := jwt.NewParser(jwt.WithValidMethods([]string{"ES256", "RS256"}))
	token, err := parser.Parse(proof, func(tk *jwt.Token) (interface{}, error) {
		return dpopPublicKeyFromHeader(tk)
	})
	if err != nil || !token.Valid {
		return nil, errors.New("dpop: invalid proof signature")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("dpop: invalid claims")
	}

	htm, _ := claims["htm"].(string)
	if !strings.EqualFold(htm, method) {
		return nil, errors.New("dpop: htm mismatch")
	}
	htu, _ := claims["htu"].(string)
	if normalizeHTU(htu) != normalizeHTU(uri) {
		return nil, errors.New("dpop: htu mismatch")
	}

	iat := time.Unix(0, 0)
	if v, ok := claims["iat"].(float64); ok {
		iat = time.Unix(int64(v), 0)
	}
	if now.Sub(iat).Abs() > DPoPProofLifetime {
		return nil, errors.New("dpop: proof iat out of range")
	}

	jti, _ := claims["jti"].(string)
	if jti == "" {
		return nil, errors.New("dpop: missing jti")
	}

	pub, err := dpopPublicKeyFromHeader(token)
	if err != nil {
		return nil, err
	}
	jkt, err := JWKThumbprint(pub)
	if err != nil {
		return nil, err
	}

	ath, _ := claims["ath"].(string)
	nonce, _ := claims["nonce"].(string)

	return &DPoPProof{
		JKT:       jkt,
		JTI:       jti,
		HTM:       htm,
		HTU:       htu,
		IAT:       iat,
		ATH:       ath,
		Nonce:     nonce,
		PublicKey: pub,
	}, nil
}

// VerifyAccessTokenHash 校验 DPoP 证明里的 ath 是否等于 access_token 的 SHA-256。
func VerifyAccessTokenHash(proof *DPoPProof, accessToken string) bool {
	if proof == nil || proof.ATH == "" {
		return false
	}
	sum := sha256.Sum256([]byte(accessToken))
	return proof.ATH == base64.RawURLEncoding.EncodeToString(sum[:])
}

// dpopPublicKeyFromHeader 从 JWT 头的 jwk 字段构造公钥（ES256 / RS256）。
func dpopPublicKeyFromHeader(tk *jwt.Token) (interface{}, error) {
	if typ, _ := tk.Header["typ"].(string); !strings.EqualFold(typ, DPoPJWTType) {
		return nil, errors.New("dpop: invalid typ header")
	}

	rawJWK, ok := tk.Header["jwk"]
	if !ok {
		return nil, errors.New("dpop: missing jwk header")
	}
	jwkMap, ok := rawJWK.(map[string]interface{})
	if !ok {
		return nil, errors.New("dpop: invalid jwk header")
	}

	kty, _ := jwkMap["kty"].(string)
	switch kty {
	case "EC":
		crv, _ := jwkMap["crv"].(string)
		if crv != "P-256" {
			return nil, errors.New("dpop: unsupported ec curve")
		}
		x, err := jwkCoord(jwkMap, "x")
		if err != nil {
			return nil, err
		}
		y, err := jwkCoord(jwkMap, "y")
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil

	case "RSA":
		n, err := jwkCoord(jwkMap, "n")
		if err != nil {
			return nil, err
		}
		e, err := jwkCoord(jwkMap, "e")
		if err != nil {
			return nil, err
		}
		if !e.IsInt64() {
			return nil, errors.New("dpop: invalid rsa exponent")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil

	default:
		return nil, errors.New("dpop: unsupported kty")
	}
}

// jwkCoord 解码 JWK 的 Base64URL 大整数坐标。
func jwkCoord(jwk map[string]interface{}, name string) (*big.Int, error) {
	s, ok := jwk[name].(string)
	if !ok || s == "" {
		return nil, fmt.Errorf("dpop: missing jwk %s", name)
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("dpop: invalid jwk %s", name)
	}
	return new(big.Int).SetBytes(raw), nil
}

// JWKThumbprint 计算公钥的 RFC 7638 JWK thumbprint（SHA-256，Base64URL）。
func JWKThumbprint(pub crypto.PublicKey) (string, error) {
	var canonical string
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return "", errors.New("dpop: unsupported ec curve")
		}
		x := base64.RawURLEncoding.EncodeToString(padCoord(k.X, 32))
		y := base64.RawURLEncoding.EncodeToString(padCoord(k.Y, 32))
		// RFC 7638 规定的字典序固定成员
		canonical = fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, x, y)
	case *rsa.PublicKey:
		n := base64.RawURLEncoding.EncodeToString(k.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())
		canonical = fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`, e, n)
	default:
		return "", errors.New("dpop: unsupported public key type")
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// padCoord 把大整数补零到定长（EC 坐标 32 字节）。
func padCoord(v *big.Int, size int) []byte {
	b := v.Bytes()
	if len(b) >= size {
		return b
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

// normalizeHTU 去掉 query/fragment，仅保留 scheme://host/path（RFC 9449 §4.3）。
func normalizeHTU(htu string) string {
	if i := strings.IndexAny(htu, "?#"); i >= 0 {
		htu = htu[:i]
	}
	return strings.TrimSuffix(htu, "/")
}

// SignDPoPProof 生成一枚 DPoP 证明（客户端/测试用）。
// key 为 ES256 或 RS256 私钥；accessToken 非空时写入 ath。
func SignDPoPProof(key crypto.Signer, method, uri, jti, accessToken string, now time.Time) (string, error) {
	pub, err := JWKThumbprint(key.Public())
	if err != nil {
		return "", err
	}
	_ = pub

	claims := jwt.MapClaims{
		"htm": method,
		"htu": uri,
		"iat": now.Unix(),
		"jti": jti,
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}

	var methodAlg jwt.SigningMethod
	switch key.(type) {
	case *ecdsa.PrivateKey:
		methodAlg = jwt.SigningMethodES256
	case *rsa.PrivateKey:
		methodAlg = jwt.SigningMethodRS256
	default:
		return "", errors.New("dpop: unsupported signing key type")
	}

	token := jwt.NewWithClaims(methodAlg, claims)
	token.Header["typ"] = DPoPJWTType
	token.Header["jwk"] = publicKeyToJWKMap(key.Public())
	signed, err := token.SignedString(key)
	if err != nil {
		return "", fmt.Errorf("dpop: sign proof: %w", err)
	}
	return signed, nil
}

// publicKeyToJWKMap 公钥 → JWK JSON 对象（JWT 头用）。
func publicKeyToJWKMap(pub crypto.PublicKey) map[string]interface{} {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return map[string]interface{}{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(padCoord(k.X, 32)),
			"y":   base64.RawURLEncoding.EncodeToString(padCoord(k.Y, 32)),
		}
	case *rsa.PublicKey:
		return map[string]interface{}{
			"kty": "RSA",
			"n":   base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		}
	}
	return nil
}

// NewDPoPKey 生成一把 P-256 密钥（客户端/测试用）。
func NewDPoPKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// MarshalJWK 把公钥序列化为 JWK JSON（令牌 cnf.jwk 展示用）。
func MarshalJWK(pub crypto.PublicKey) ([]byte, error) {
	m := publicKeyToJWKMap(pub)
	if m == nil {
		return nil, errors.New("dpop: unsupported public key type")
	}
	return json.Marshal(m)
}
