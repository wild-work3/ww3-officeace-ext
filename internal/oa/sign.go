package oa

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
	"time"
)

// 华为云签名。控制面（/v1/claw/*）用 SDK-HMAC-SHA256（V4，key = SK）；
// 模型网关的订阅/签到/用量端点（/v1/subscription*）用 V11-HMAC-SHA256
// （多一层 region scope，且签名密钥要先派生）。用错算法上游直接
// APIG.0624 Unsupported signature algorithm。
//
// 参考实现：officeace2api/src/quota.mjs 的 signV4 / signV11。

// v11Region 是 V11 签名固定使用的 region（与网关部署区域一致）。
const v11Region = "cn-southwest-2"

// sdkDate 返回华为云要求的秒级时间戳（20060102T150405Z）。
func sdkDate(t time.Time) string { return t.UTC().Format("20060102T150405Z") }

// rfc3986 按 RFC3986 编码（华为云规范比 url.QueryEscape 更严）。
func rfc3986(s string) string {
	e := url.QueryEscape(s)
	e = strings.ReplaceAll(e, "+", "%20")
	var b strings.Builder
	for i := 0; i < len(e); i++ {
		switch e[i] {
		case '!', '\'', '(', ')', '*':
			b.WriteString("%")
			b.WriteString(strings.ToUpper(hex.EncodeToString([]byte{e[i]})))
		default:
			b.WriteByte(e[i])
		}
	}
	return b.String()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// canonicalPath 逐段解码再编码，并保证尾部有 '/'。
func canonicalPath(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	segs := strings.Split(u.Path, "/")
	for i, s := range segs {
		if s == "" {
			continue
		}
		if d, err := url.PathUnescape(s); err == nil {
			segs[i] = rfc3986(d)
		} else {
			segs[i] = rfc3986(s)
		}
	}
	p := strings.Join(segs, "/")
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p, nil
}

// canonicalQuery 收集全部 (k,v)，按 k 再按 v 排序后拼接。
func canonicalQuery(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	type kv struct{ k, v string }
	var pairs []kv
	for k, vs := range u.Query() {
		for _, v := range vs {
			pairs = append(pairs, kv{k, v})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	out := make([]string, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, rfc3986(p.k)+"="+rfc3986(p.v))
	}
	return strings.Join(out, "&"), nil
}

// normalizeHeaders 小写化、去空白、折叠内部连续空白。
func normalizeHeaders(h map[string]string) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[strings.ToLower(strings.TrimSpace(k))] = strings.Join(strings.Fields(v), " ")
	}
	return out
}

func signedHeaderNames(h map[string]string) []string {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// buildCanonicalRequest 构造规范请求串并返回签名的 header 名列表。
func buildCanonicalRequest(method, rawURL, bodyText string, headers map[string]string) (string, string, error) {
	cp, err := canonicalPath(rawURL)
	if err != nil {
		return "", "", err
	}
	cq, err := canonicalQuery(rawURL)
	if err != nil {
		return "", "", err
	}
	var b strings.Builder
	b.WriteString(strings.ToUpper(method))
	b.WriteString("\n")
	b.WriteString(cp)
	b.WriteString("\n")
	b.WriteString(cq)
	b.WriteString("\n")
	names := signedHeaderNames(headers)
	for _, n := range names {
		b.WriteString(n)
		b.WriteString(":")
		b.WriteString(headers[n])
		b.WriteString("\n")
	}
	b.WriteString("\n")
	signed := strings.Join(names, ";")
	b.WriteString(signed)
	b.WriteString("\n")
	b.WriteString(sha256Hex([]byte(bodyText)))
	return b.String(), signed, nil
}

// signHeaders 组装两族签名共用的 header 集合。
func signHeaders(ak, securityToken, projectID, rawURL, contentType string, extra map[string]string, t time.Time) map[string]string {
	u, _ := url.Parse(rawURL)
	h := map[string]string{"X-Sdk-Date": sdkDate(t)}
	if u != nil && u.Host != "" {
		h["Host"] = u.Host
	}
	if securityToken != "" {
		h["X-Security-Token"] = securityToken
	}
	if projectID != "" {
		h["X-Project-ID"] = projectID
	}
	if contentType != "" {
		h["Content-Type"] = contentType
	}
	for k, v := range extra {
		h[k] = v
	}
	return normalizeHeaders(h)
}

// SignV4 生成 SDK-HMAC-SHA256 签名头（云控制面 /v1/claw/*）。
func SignV4(ak, sk, securityToken, projectID, method, rawURL, bodyText, contentType string, extra map[string]string, t time.Time) (map[string]string, error) {
	headers := signHeaders(ak, securityToken, projectID, rawURL, contentType, extra, t)
	canonReq, signed, err := buildCanonicalRequest(method, rawURL, bodyText, headers)
	if err != nil {
		return nil, err
	}
	sts := "SDK-HMAC-SHA256\n" + sdkDate(t) + "\n" + sha256Hex([]byte(canonReq))
	sig := hex.EncodeToString(hmacSHA256([]byte(sk), []byte(sts)))
	headers["Authorization"] = "SDK-HMAC-SHA256 Access=" + ak + ", SignedHeaders=" + signed + ", Signature=" + sig
	return headers, nil
}

// SignV11 生成 V11-HMAC-SHA256 签名头（网关订阅/签到/用量端点）。
//
// 密钥派生（与上游 SDK 一致）：先 HMAC(AK, SK) 得到中间密钥，
// 再对该密钥做 HMAC(scope||0x01)，取结果十六进制串作为最终签名密钥。
func SignV11(ak, sk, securityToken, projectID, method, rawURL, bodyText, contentType string, extra map[string]string, t time.Time) (map[string]string, error) {
	headers := signHeaders(ak, securityToken, projectID, rawURL, contentType, extra, t)
	canonReq, signed, err := buildCanonicalRequest(method, rawURL, bodyText, headers)
	if err != nil {
		return nil, err
	}
	sd := sdkDate(t)
	scope := sd[:8] + "/" + v11Region + "/apic"
	sts := "V11-HMAC-SHA256\n" + sd + "\n" + scope + "\n" + sha256Hex([]byte(canonReq))
	step1 := hmacSHA256([]byte(ak), []byte(sk))
	seed := append([]byte(scope), 0x01)
	keyBytes := hmacSHA256(step1, seed)
	if len(keyBytes) > 32 {
		keyBytes = keyBytes[:32]
	}
	signingKey := hex.EncodeToString(keyBytes)
	sig := hex.EncodeToString(hmacSHA256([]byte(signingKey), []byte(sts)))
	headers["Authorization"] = "V11-HMAC-SHA256 Credential=" + ak + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + sig
	return headers, nil
}
