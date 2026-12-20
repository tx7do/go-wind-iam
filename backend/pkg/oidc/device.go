package oidc

import "encoding/json"

// DeviceFlowStart RFC 8628 §3.2 设备授权响应。
type DeviceFlowStart struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval,omitempty"`
	Scope                   string `json:"scope,omitempty"`
}

// MustJSON 序列化（错误时返回 "null"，调用方可当 zero value 处理）。
func MustJSON(v interface{}) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return []byte("null")
	}
	return raw
}

// MustUnmarshalJSON 反序列化。
func MustUnmarshalJSON(raw []byte, out interface{}) error {
	return json.Unmarshal(raw, out)
}
