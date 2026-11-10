package oa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"time"
)

// DPoP 证明（ES256 JWT）用于华为云 STS 的令牌换取/续期，放在 DPoP 请求头。
//
// 私钥只留本机，JWT header 只带公钥 jwk（不含 d）。签名是 raw R||S（各 32 字节，
// 共 64 字节），**不是** ASN.1 DER——所以不能用 ecdsa.SignASN1。

// DPoPKey 是一个 P-256 密钥对。
type DPoPKey struct {
	Private *ecdsa.PrivateKey
}

// NewDPoPKey 生成新的 P-256 密钥对。
func NewDPoPKey() (*DPoPKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &DPoPKey{Private: k}, nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64urlDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func coordBytes(v *big.Int) []byte {
	out := make([]byte, 32)
	v.FillBytes(out)
	return out
}

func (k *DPoPKey) publicJWK() map[string]string {
	return map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   b64url(coordBytes(k.Private.X)),
		"y":   b64url(coordBytes(k.Private.Y)),
	}
}

func (k *DPoPKey) privateJWK() map[string]string {
	j := k.publicJWK()
	j["d"] = b64url(coordBytes(k.Private.D))
	return j
}

// JWKJSON 序列化私钥 JWK（落盘用）。
func (k *DPoPKey) JWKJSON() string {
	b, err := json.Marshal(k.privateJWK())
	if err != nil {
		return ""
	}
	return string(b)
}

// DPoPProof 生成一条 DPoP 证明（htu/htm/iat/jti）。
func (k *DPoPKey) DPoPProof(htm, htu string, now time.Time) (string, error) {
	if k == nil || k.Private == nil {
		return "", fmt.Errorf("dpop: 缺少私钥")
	}
	header := map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": k.publicJWK()}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	payload := map[string]any{
		"htm": htm,
		"htu": htu,
		"iat": now.Unix(),
		"jti": fmt.Sprintf("%x", nonce),
	}
	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	signingInput := b64url(hb) + "." + b64url(pb)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, k.Private, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + b64url(sig), nil
}

// dpopKeyFromJWK 从私钥 JWK 恢复密钥。
func dpopKeyFromJWK(jwk map[string]string) (*DPoPKey, error) {
	dec := func(k string) (*big.Int, error) {
		raw, err := b64urlDecode(jwk[k])
		if err != nil {
			return nil, fmt.Errorf("dpop: jwk 字段 %s 非法: %w", k, err)
		}
		return new(big.Int).SetBytes(raw), nil
	}
	x, err := dec("x")
	if err != nil {
		return nil, err
	}
	y, err := dec("y")
	if err != nil {
		return nil, err
	}
	d, err := dec("d")
	if err != nil {
		return nil, err
	}
	priv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y},
		D:         d,
	}
	return &DPoPKey{Private: priv}, nil
}
