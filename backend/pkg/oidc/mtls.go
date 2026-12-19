package oidc

// RFC 8705 OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens。
//
// 本实现覆盖社区版所需子集：
//   - 从 mTLS 终结代理（Envoy/nginx/ALB）转发的证书头中提取客户端证书指纹
//   - `cnf["x5t#S256"]`：证书 DER 的 SHA-256（Base64URL，无 padding），即令牌绑定值
//   - 校验绑定令牌的请求必须携带匹配的客户端证书指纹
//
// 证书头优先级（与业界网关惯例一致）：
//  1. `X-Forwarded-Client-Cert`（XFCC，Envoy 格式 `Hash=<b64 sha256>;Cert="<pem>"`）
//  2. `X-Client-Cert`（PEM 或 base64 DER）
//  3. `X-SSL-Client-Cert`（nginx `$ssl_client_cert`，含制表符换行）
//  4. `X-Client-Cert-Der`（base64 DER）

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
)

const (
	// HeaderForwardedClientCert Envoy 风格 XFCC 头。
	HeaderForwardedClientCert = "X-Forwarded-Client-Cert"
	// HeaderClientCert 通用 PEM/base64-DER 证书头。
	HeaderClientCert = "X-Client-Cert"
	// HeaderSSLClientCert nginx 的 $ssl_client_cert 头。
	HeaderSSLClientCert = "X-SSL-Client-Cert"
	// HeaderClientCertDer base64 DER 证书头。
	HeaderClientCertDer = "X-Client-Cert-Der"

	// CertThumbprintClaim 令牌 cnf 中承载证书指纹的键（RFC 8705 §3.1）。
	CertThumbprintClaim = "x5t#S256"
)

// ErrNoClientCert 表示请求未携带可解析的客户端证书。
var ErrNoClientCert = errors.New("mtls: no client certificate in request headers")

// ctxKey 是本包私有的 context 键类型。
type ctxKey string

// CtxKeyClientCertThumbprint 请求上下文中携带客户端证书指纹（x5t#S256）的键。
const CtxKeyClientCertThumbprint ctxKey = "mtls-client-cert-thumbprint"

// WithClientCertThumbprint 把客户端证书指纹放进 context。
func WithClientCertThumbprint(ctx context.Context, thumb string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, CtxKeyClientCertThumbprint, thumb)
}

// ClientCertThumbprintFromContext 从 context 取客户端证书指纹（可能为空）。
func ClientCertThumbprintFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(CtxKeyClientCertThumbprint).(string)
	return v
}

// ClientCertThumbprintFromHeaders 从转发头中提取客户端证书指纹（x5t#S256）。
// 返回空串与 ErrNoClientCert 表示没有任何证书头。
func ClientCertThumbprintFromHeaders(get func(string) string) (string, error) {
	if get == nil {
		return "", ErrNoClientCert
	}
	// 1) XFCC：可能多个（逗号分隔的条目），取第一个含 Cert/Hash 的。
	if xfcc := get(HeaderForwardedClientCert); xfcc != "" {
		if tp := thumbprintFromXFCC(xfcc); tp != "" {
			return tp, nil
		}
	}
	// 2) 通用证书头（PEM 或 base64 DER）
	for _, h := range []string{HeaderClientCert, HeaderSSLClientCert, HeaderClientCertDer} {
		if v := get(h); v != "" {
			if tp := thumbprintFromPEMOrDER(v); tp != "" {
				return tp, nil
			}
		}
	}
	return "", ErrNoClientCert
}

// thumbprintFromXFCC 解析 Envoy 的 X-Forwarded-Client-Cert 头。
// 形如 `By=spiffe://...;Hash=abc...;Subject="...";URI=...;Cert="-----BEGIN...-----"`
func thumbprintFromXFCC(xfcc string) string {
	// 多条目：取第一个
	entry := xfcc
	if i := strings.Index(entry, ","); i > 0 {
		entry = entry[:i]
	}
	// 先看 Hash（部分网关直接给 base64 的 sha256）
	for _, part := range splitXFCC(entry) {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.TrimSpace(kv[0])
		val := strings.TrimSpace(kv[1])
		val = strings.Trim(val, `"`)
		switch strings.ToLower(key) {
		case "cert":
			if tp := thumbprintFromPEMOrDER(val); tp != "" {
				return tp
			}
		case "hash":
			if isBase64URLSHA256(val) {
				return val
			}
		}
	}
	return ""
}

// splitXFCC 按分号切分 XFCC 条目，忽略引号内的分号。
func splitXFCC(entry string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(entry); i++ {
		c := entry[i]
		switch {
		case c == '"':
			inQuote = !inQuote
			cur.WriteByte(c)
		case c == ';' && !inQuote:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// thumbprintFromPEMOrDER 解析 PEM / base64 DER / 原始 DER 证书并返回 x5t#S256。
func thumbprintFromPEMOrDER(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// nginx 的 $ssl_client_cert 会带制表符前缀与换行，先清理
	raw = strings.ReplaceAll(raw, "\t", "")

	var der []byte
	if block, _ := pem.Decode([]byte(raw)); block != nil {
		der = block.Bytes
	} else if block, _ := pem.Decode([]byte(unescapePEM(raw))); block != nil {
		der = block.Bytes
	} else {
		// base64 DER
		if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw)); err == nil {
			der = b
		} else if b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw)); err == nil {
			der = b
		}
	}
	if len(der) == 0 {
		return ""
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return ""
	}
	return CertThumbprint(der)
}

// unescapePEM 处理 XFCC 中引号内被转义的换行（\n）与引号。
func unescapePEM(s string) string {
	s = strings.ReplaceAll(s, `\n`, "\n")
	s = strings.ReplaceAll(s, `\"`, `"`)
	return s
}

// CertThumbprint 计算证书 DER 的 x5t#S256：SHA-256 的 Base64URL（无 padding）。
func CertThumbprint(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// isBase64URLSHA256 判断字符串是否为 32 字节摘要的 Base64URL 编码。
func isBase64URLSHA256(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

// VerifyCertThumbprint 校验证书指纹与令牌绑定值是否一致（恒定时间比较由调用方保证或此处）。
func VerifyCertThumbprint(bound, presented string) bool {
	if bound == "" || presented == "" {
		return false
	}
	return bound == presented
}

// ClientCertThumbprintFromTLS TLS 直连（不经网关终结）时从连接状态取客户端
// 证书指纹（RFC 8705 §3.1,x5t#S256）。作为转发头缺失时的兜底：
// 调用方先走 ClientCertThumbprintFromHeaders（网关场景）,失败再取 r.TLS。
func ClientCertThumbprintFromTLS(cs *tls.ConnectionState) (string, error) {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return "", ErrNoClientCert
	}
	return CertThumbprint(cs.PeerCertificates[0].Raw), nil
}
