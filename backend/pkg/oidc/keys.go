package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
)

// JWKS(RFC 7517)最小集:单 RS256 签名密钥。
// kid 必须稳定(如 "iam-signing-key"),轮换密钥时旧 kid 保留双条目过渡。

// JWKSKey 单个 JWK(RSA 公钥)。
type JWKSKey struct {
	Kty string `json:"kty"` // RSA
	Use string `json:"use"` // sig
	Kid string `json:"kid"`
	Alg string `json:"alg"` // RS256
	N   string `json:"n"`   // modulus, base64url(无填充)
	E   string `json:"e"`   // exponent, base64url(无填充)
}

// JWKS 密钥集文档。
type JWKS struct {
	Keys []JWKSKey `json:"keys"`
}

const (
	// DefaultKeyID 默认签名密钥 ID;轮换时引入新 kid、旧 kid 保留至过渡期结束。
	DefaultKeyID = "iam-signing-key-1"
)

// ParsePrivateKeyPEM 解析 PEM 编码的 RSA 私钥(PKCS#1 或 PKCS#8)。
func ParsePrivateKeyPEM(pemData []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("oidc: private key pem decode failed")
	}

	// 先试 PKCS#8,再退 PKCS#1(兼容两种生成方式)
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rsaKey, ok := key.(*rsa.PrivateKey); ok {
			return rsaKey, nil
		}
		return nil, errors.New("oidc: private key is not RSA")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// BuildJWKS 由 RSA 公钥构建 JWKS 文档(公钥可安全公开,经 /jwks.json 暴露)。
func BuildJWKS(key *rsa.PublicKey, kid string) ([]byte, error) {
	if key == nil {
		return nil, errors.New("oidc: nil public key")
	}
	if kid == "" {
		kid = DefaultKeyID
	}
	return BuildJWKSMulti([]*rsa.PublicKey{key}, []string{kid})
}

// BuildJWKSMulti 多密钥 JWKS（轮换过渡期：主 + 上一代并存，双条目输出）。
func BuildJWKSMulti(keys []*rsa.PublicKey, kids []string) ([]byte, error) {
	if len(keys) == 0 || len(keys) != len(kids) {
		return nil, errors.New("oidc: invalid jwks key set")
	}
	doc := JWKS{Keys: make([]JWKSKey, 0, len(keys))}
	for i, k := range keys {
		if k == nil {
			return nil, errors.New("oidc: nil public key")
		}
		kid := kids[i]
		if kid == "" {
			kid = DefaultKeyID
		}
		doc.Keys = append(doc.Keys, JWKSKey{
			Kty: "RSA",
			Use: "sig",
			Kid: kid,
			Alg: "RS256",
			N:   base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		})
	}
	return json.Marshal(doc)
}

// GenerateKeyPEM 生成新的 RSA-2048 密钥对并输出 PEM(部署引导/测试用)。
// 返回 (privatePEM, publicPEM, error)。
func GenerateKeyPEM() (privatePEM string, publicPEM string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", fmt.Errorf("oidc: generate rsa key: %w", err)
	}

	privBlock := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	privatePEM = string(pem.EncodeToMemory(privBlock))

	pubBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", "", fmt.Errorf("oidc: marshal public key: %w", err)
	}
	pubBlock := &pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}
	publicPEM = string(pem.EncodeToMemory(pubBlock))

	return privatePEM, publicPEM, nil
}

// pkceS256Challenge 计算 S256 变换的 challenge:BASE64URL(SHA256(verifier))(RFC 7636 §4.2)。
func pkceS256Challenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// VerifyPKCE 校验 code_verifier 与授权时登记的 challenge 是否匹配(RFC 7636 §4.6)。
// method 为空按 RFC 7636 §4.4.1 默认 plain 处理。
func VerifyPKCE(challenge, method, verifier string) bool {
	if challenge == "" || verifier == "" {
		return false
	}
	// verifier 语法校验(RFC 7636 §4.1):43~128 字符,非保留字符集
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		c := verifier[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~'
		if !ok {
			return false
		}
	}

	switch method {
	case "", PKCEPlainMethod:
		return challenge == verifier
	case PKCERequiredMethod:
		return challenge == pkceS256Challenge(verifier)
	default:
		return false
	}
}
