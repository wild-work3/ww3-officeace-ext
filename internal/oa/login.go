package oa

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// 自助 OAuth 登录：不依赖本机 OfficeAce 桌面端，自己跑完华为云授权码 + PKCE + DPoP。
//
//	① POST {cloud}/v1/claw/auth/state               → {state}
//	② 本地生成 PKCE + P-256 DPoP 密钥对
//	③ 拼 authorizeUrl，让用户在浏览器登录
//	④ GET  {cloud}/v1/claw/auth/code?state=         轮询取 code（202 未就绪 / 404 失效 / 200 成功）
//	⑤ POST {sts}/v1/oauth2/tokens                   code+verifier → 临时 AK/SK + refresh_token
//	⑥ GET  {cloud}/v1/claw/client-permission-validate → 网关地址 + model_app_key/secret
//	⑦ 落盘 auths/officeace-<uid>.json
//
// **跨进程可行性**（W3-20）：redirect_uri 是华为云自己的 https 回调页，
// 不是 127.0.0.1，所以不需要在本机监听端口；只要把 state/verifier/dpop 私钥
// 落盘到 <data>/auths/flows/<flow_id>.json，auth.status 每次读回来再轮询一次即可。
// 这是本渠道相对其它 loopback 渠道的结构性优势。

const (
	// redirectURI 是华为云 AgentArts 自己的回调页（服务端收 code，不是本机端口）。
	redirectURI = "https://agentarts.cn-southwest-2.myhuaweicloud.com/v1/claw/auth/callback"
	// 授权页装饰图（上游 login.html 的参数，缺省也能用）。
	bgImgURL = "https://res.hc-cdn.com/AgentArts-Console/26.4.7/hws/assets/login/bg2.png"
	adImgURL = "https://res.hc-cdn.com/AgentArts-Console/26.4.7/hws/assets/login/ad2.png"

	// LoginTTL 是登录流程有效期。
	LoginTTL = 10 * time.Minute
	// PollInterval 是 auth.status 的建议轮询间隔。
	PollInterval = 2500 * time.Millisecond
	// maxPollErrors 是连续轮询错误上限（202 未就绪不算错误）。
	maxPollErrors = 60
)

// LoginResult 是登录成功后的账号信息（供面板展示，**不含 token**）。
type LoginResult struct {
	UID      string `json:"uid"`
	Nickname string `json:"nickname"`
	AuthFile string `json:"auth_file"`
}

// LoginOptions 是一次登录所需的外部输入。
type LoginOptions struct {
	// Base 覆盖云控制面基址（联调用；空 = 生产地址）。
	Base string
	// Region 区域（默认 cn-southwest-2）。
	Region string
	// HTTP 可注入（联调/测试）。
	HTTP *http.Client
}

// LoginFlow 是一次登录的全部持久化状态（落 <data>/auths/flows/<id>.json）。
type LoginFlow struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	Verifier  string `json:"verifier"`
	DPoPJWK   string `json:"dpopJwk"`
	AuthURL   string `json:"authUrl"`
	Base      string `json:"base,omitempty"`
	Region    string `json:"region,omitempty"`
	CreatedAt int64  `json:"createdAt"`
	// State 字段与流程状态重名，故流程状态叫 Status。
	Status   string `json:"status"`
	Error    string `json:"error,omitempty"`
	UID      string `json:"uid,omitempty"`
	Nickname string `json:"nickname,omitempty"`
	AuthFile string `json:"authFile,omitempty"`
	// Fails 记录连续轮询错误次数（跨进程累计，用于 maxPollErrors 判定）。
	Fails int `json:"fails,omitempty"`
}

// 流程状态。
const (
	FlowStarting    = "starting"
	FlowWaitingUser = "waiting_user"
	FlowSuccess     = "success"
	FlowFailed      = "failed"
	FlowExpired     = "expired"
	FlowCancelled   = "cancelled"
)

// HTTPClient 返回登录用的 http 客户端。
func (o LoginOptions) client() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return &http.Client{Timeout: 60 * time.Second}
}

// cloudBase 返回云控制面基址（含覆盖）。
func (o LoginOptions) cloudBase() string {
	if b := trimSlash(o.Base); b != "" {
		return b
	}
	return agentartsBase
}

// tokenURL 返回 STS 换令牌地址（base_url 覆盖时指向同一台 mock 的 /v1/oauth2/tokens）。
func (o LoginOptions) tokenURL() string {
	if b := trimSlash(o.Base); b != "" {
		return b + "/v1/oauth2/tokens"
	}
	return stsTokenURL
}

// authUIBase 返回授权页基址（覆盖时同 mock）。
func (o LoginOptions) authUIBase() string {
	if b := trimSlash(o.Base); b != "" {
		return b
	}
	return authBaseURL
}

// PrepareFlow 创建登录流程：取 state、生成 PKCE + DPoP，返回可落盘的流程。
func PrepareFlow(o LoginOptions) (*LoginFlow, error) {
	c := o.client()
	state, err := fetchState(c, o.cloudBase())
	if err != nil {
		return nil, err
	}
	verifier, challenge, err := newPKCE()
	if err != nil {
		return nil, err
	}
	key, err := NewDPoPKey()
	if err != nil {
		return nil, err
	}
	return &LoginFlow{
		State:     state,
		Verifier:  verifier,
		DPoPJWK:   key.JWKJSON(),
		AuthURL:   buildAuthorizeURL(o.authUIBase(), state, challenge),
		Base:      trimSlash(o.Base),
		Region:    firstNonEmpty(o.Region, DefaultRegion),
		CreatedAt: time.Now().Unix(),
		Status:    FlowWaitingUser,
	}, nil
}

// fetchState 取服务端下发的 state。
func fetchState(c *http.Client, base string) (string, error) {
	u := base + "/v1/claw/auth/state"
	req, err := http.NewRequest(http.MethodPost, u, strings.NewReader("{}"))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return "", newErr(kindOfNetErr(err), 0, "获取 state 失败: "+err.Error())
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", newErr(classifyUpstream(resp.StatusCode, string(rb)), resp.StatusCode,
			"获取 state 失败 HTTP "+itoa(resp.StatusCode)+": "+truncate(rb, 200))
	}
	m := map[string]any{}
	_ = json.Unmarshal(rb, &m)
	state, _ := lookupFold(m, "state")
	if state == "" {
		return "", newErr(errkind.Auth, resp.StatusCode, "云端未返回 state")
	}
	return state, nil
}

// newPKCE 生成 PKCE verifier 与 S256 challenge。
func newPKCE() (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// buildAuthorizeURL 拼授权页地址（外层 login.html 包内层 authorize）。
func buildAuthorizeURL(base, state, challenge string) string {
	inner, err := url.Parse(base + "/authui/v1/oauth2/authorize")
	if err != nil {
		return ""
	}
	q := inner.Query()
	q.Set("client_id", oauthClientID)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "SHA-256")
	q.Set("state", state)
	q.Set("scope", "openid")
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	inner.RawQuery = q.Encode()

	outer, err := url.Parse(base + "/authui/login.html")
	if err != nil {
		return inner.String()
	}
	oq := outer.Query()
	oq.Set("service", inner.String())
	oq.Set("background_img_url", bgImgURL)
	oq.Set("portal_img_url", adImgURL)
	outer.RawQuery = oq.Encode()
	return outer.String()
}

// PollCode 轮询一次授权码。
//
// 返回 (code, terminal, err)：terminal=true 表示流程已不可继续（state 失效）。
// 202 = 用户还没完成授权（正常等待，不是错误）。
func PollCode(c *http.Client, base, state string) (string, bool, error) {
	u := base + "/v1/claw/auth/code?state=" + url.QueryEscape(state)
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return "", false, newErr(kindOfNetErr(err), 0, err.Error())
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch resp.StatusCode {
	case http.StatusOK:
		m := map[string]any{}
		if err := json.Unmarshal(rb, &m); err != nil {
			return "", false, newErr(errkind.Server, resp.StatusCode, "授权码响应解析失败: "+err.Error())
		}
		// 上游契约未公开，且实测返回 camelCase 的 authorizationCode；
		// 旧版只认 snake_case，导致 200 解析出空 code → 面板一直转到 10 分钟超时
		// （「新增账号不成功」）。这里大小写/下划线不敏感地都认。
		for _, k := range []string{"code", "authorization_code", "authorizationCode"} {
			if v, ok := lookupFold(m, k); ok && v != "" {
				return v, false, nil
			}
		}
		return "", false, nil
	case http.StatusAccepted:
		return "", false, nil
	case http.StatusNotFound:
		return "", true, newErr(errkind.Auth, resp.StatusCode, "授权已失效（state 过期），请重新点击「浏览器登录」")
	default:
		return "", false, newErr(classifyUpstream(resp.StatusCode, string(rb)), resp.StatusCode,
			"取授权码失败 HTTP "+itoa(resp.StatusCode)+": "+truncate(rb, 200))
	}
}

// lookupFold 大小写/连字符不敏感地取值。
func lookupFold(m map[string]any, key string) (string, bool) {
	want := normalizeKey(key)
	for k, v := range m {
		if normalizeKey(k) != want {
			continue
		}
		switch t := v.(type) {
		case string:
			return t, true
		case float64:
			return itoa64(int64(t)), true
		case bool:
			return "", true
		}
	}
	return "", false
}

func normalizeKey(s string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "-", "_")
}

// ---- 换令牌 ----

// tokenResult 是 STS 换令牌的产出。
type tokenResult struct {
	AccessKeyID     string
	SecretAccessKey string
	SecurityToken   string
	ProjectID       string
	ExpiresAt       int64
	RefreshToken    string
	RefreshExpire   int64
	UserID          string
	UserName        string
}

// ExchangeCode 用授权码换临时凭据。
func ExchangeCode(c *http.Client, tokenURL, code, verifier string, key *DPoPKey) (*tokenResult, error) {
	form := url.Values{}
	form.Set("client_id", oauthClientID)
	form.Set("code", code)
	form.Set("code_verifier", verifier)
	form.Set("grant_type", "authorization_code")
	form.Set("redirect_uri", redirectURI)
	return postToken(c, tokenURL, form, key)
}

// postToken 发令牌请求（带 DPoP 证明）。
func postToken(c *http.Client, tokenURL string, form url.Values, key *DPoPKey) (*tokenResult, error) {
	req, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if key != nil {
		proof, err := key.DPoPProof(http.MethodPost, tokenURL, time.Now())
		if err != nil {
			return nil, err
		}
		req.Header.Set("DPoP", proof)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, newErr(kindOfNetErr(err), 0, "换令牌失败: "+err.Error())
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, newErr(classifyUpstream(resp.StatusCode, string(rb)), resp.StatusCode,
			"换令牌失败 HTTP "+itoa(resp.StatusCode)+": "+truncate(rb, 300))
	}
	return parseTokenBody(rb)
}

// parseTokenBody 解析 STS 响应（登录与续期共用）。
func parseTokenBody(rb []byte) (*tokenResult, error) {
	var doc struct {
		Credentials struct {
			AccessKeyID     string `json:"access_key_id"`
			SecretAccessKey string `json:"secret_access_key"`
			SecurityToken   string `json:"security_token"`
			ProjectID       string `json:"project_id"`
			Expiration      string `json:"expiration"`
		} `json:"credentials"`
		RefreshToken     string `json:"refresh_token"`
		RefreshExpiresAt string `json:"refresh_expires_at"`
		IDToken          string `json:"id_token"`
	}
	if err := json.Unmarshal(rb, &doc); err != nil {
		return nil, newErr(errkind.Server, 0, "令牌响应解析失败: "+err.Error())
	}
	out := &tokenResult{
		AccessKeyID:     doc.Credentials.AccessKeyID,
		SecretAccessKey: doc.Credentials.SecretAccessKey,
		SecurityToken:   doc.Credentials.SecurityToken,
		ProjectID:       doc.Credentials.ProjectID,
		RefreshToken:    doc.RefreshToken,
	}
	if v, ok := parseISO(doc.Credentials.Expiration); ok {
		out.ExpiresAt = normalizeSec(v / 1000)
	}
	if v, ok := parseISO(doc.RefreshExpiresAt); ok {
		out.RefreshExpire = normalizeSec(v / 1000)
	}
	out.UserName = firstNonEmpty(jwtClaimStr(doc.IDToken, "preferred_username"), jwtClaimStr(doc.IDToken, "name"))
	out.UserID = jwtClaimStr(doc.IDToken, "sub")
	return out, nil
}

// jwtClaimStr 读 JWT payload 里的字符串声明（不验签，只用于取展示名/uid）。
func jwtClaimStr(tok, key string) string {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

// ---- 权限校验（换网关地址 + AppKey/Secret）----

// ValidateResult 是权限校验的产出。
type ValidateResult struct {
	BaseURL   string
	AppKey    string
	AppSecret string
	AccountID string
	UserID    string
}

// Validate 用临时凭据换网关基址与模型鉴权信息（V4 签名）。
func Validate(c *http.Client, cloudBase string, tok *tokenResult, key *DPoPKey) (*ValidateResult, error) {
	u := cloudBase + "/v1/claw/client-permission-validate"
	h, err := SignV4(tok.AccessKeyID, tok.SecretAccessKey, tok.SecurityToken, tok.ProjectID,
		http.MethodGet, u, "", "application/json;charset=utf8", nil, time.Now())
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, newErr(kindOfNetErr(err), 0, "校验凭据失败: "+err.Error())
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, newErr(classifyUpstream(resp.StatusCode, string(rb)), resp.StatusCode,
			"校验凭据失败 HTTP "+itoa(resp.StatusCode)+": "+truncate(rb, 300))
	}
	base, kv, err := parsePermissionBody(rb)
	if err != nil {
		return nil, err
	}
	var doc struct {
		AccountID   string `json:"account_id"`
		PrincipalID string `json:"principal_id"`
	}
	_ = json.Unmarshal(rb, &doc)
	return &ValidateResult{
		BaseURL:   base,
		AppKey:    kv["key"],
		AppSecret: kv["secret"],
		AccountID: doc.AccountID,
		UserID:    firstNonEmpty(doc.PrincipalID, tok.UserID),
	}, nil
}

// parsePermissionBody 解析权限校验响应（登录与配额兜底共用）。
//
// 优先取顶层 model_info，其次 subscription.model_info；model_app_key 为空说明
// 该账号没开通服务（需要先兑换邀请码）。
func parsePermissionBody(rb []byte) (string, map[string]string, error) {
	type modelInfo struct {
		Base string `json:"model_api_url_base"`
		Auth struct {
			Key    string `json:"model_app_key"`
			Secret string `json:"model_app_secret"`
		} `json:"model_auth_info"`
	}
	var doc struct {
		ModelInfo    modelInfo `json:"model_info"`
		Subscription struct {
			ModelInfo modelInfo `json:"model_info"`
		} `json:"subscription"`
	}
	if err := json.Unmarshal(rb, &doc); err != nil {
		return "", nil, newErr(errkind.Server, 0, "权限校验响应解析失败: "+err.Error())
	}
	mi := doc.ModelInfo
	if mi.Auth.Key == "" {
		mi = doc.Subscription.ModelInfo
	}
	if mi.Auth.Key == "" {
		return "", nil, newErr(errkind.AccountFault, 0, "该账号未开通服务（需先兑换邀请码）")
	}
	base := trimSlash(mi.Base)
	if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "https://" + base
	}
	return bareGateway(base), map[string]string{"key": mi.Auth.Key, "secret": mi.Auth.Secret}, nil
}

// ---- 组装账号 ----

// AccountFromToken 把换到的令牌 + 权限信息组装成落盘账号。
func AccountFromToken(tok *tokenResult, val *ValidateResult, jwkJSON, region string) *Account {
	id := firstNonEmpty(tok.UserID, val.UserID)
	accountID := val.AccountID
	uid := id
	if accountID != "" && id != "" {
		uid = accountID + ":" + id
	}
	ac := &Account{
		ID:              uid,
		AccountID:       accountID,
		UserID:          id,
		Label:           firstNonEmpty(tok.UserName, id),
		BaseURL:         bareGateway(val.BaseURL),
		Authorization:   "Basic " + base64.StdEncoding.EncodeToString([]byte(val.AppKey+":"+val.AppSecret)),
		AccessKeyID:     tok.AccessKeyID,
		SecretAccessKey: tok.SecretAccessKey,
		SecurityToken:   tok.SecurityToken,
		ProjectID:       tok.ProjectID,
		CredExpiresAt:   tok.ExpiresAt,
		RefreshToken:    tok.RefreshToken,
		RefreshExpire:   tok.RefreshExpire,
		DPoPPrivateJWK:  jwkJSON,
		Region:          firstNonEmpty(regionFromBaseURL(val.BaseURL), region, DefaultRegion),
		Source:          "oauth-login",
	}
	return ac
}

// ErrAuthFailed 是登录失败的通用错误包装（便于上层判类型）。
var ErrAuthFailed = errors.New("登录失败")

// CompleteFlow 用授权码走完 ⑤⑥⑦ 并把账号落盘。
func CompleteFlow(o LoginOptions, f *LoginFlow, code string, store *Store) (*Account, error) {
	c := o.client()
	key, err := dpopKeyFromJWKString(f.DPoPJWK)
	if err != nil {
		return nil, err
	}
	tok, err := ExchangeCode(c, o.tokenURL(), code, f.Verifier, key)
	if err != nil {
		return nil, err
	}
	val, err := Validate(c, o.cloudBase(), tok, key)
	if err != nil {
		return nil, err
	}
	ac := AccountFromToken(tok, val, f.DPoPJWK, firstNonEmpty(f.Region, o.Region))
	if ac.ID == "" {
		return nil, newErr(errkind.Auth, 0, "登录成功但无法从令牌解析用户标识")
	}
	if store != nil {
		if _, err := store.Save(ac.ToAuth()); err != nil {
			return nil, fmt.Errorf("保存凭据失败: %w", err)
		}
	}
	return ac, nil
}

// dpopKeyFromJWKString 从落盘的私钥 JWK 串恢复密钥。
func dpopKeyFromJWKString(s string) (*DPoPKey, error) {
	if strings.TrimSpace(s) == "" {
		return NewDPoPKey()
	}
	jwk := map[string]string{}
	if err := json.Unmarshal([]byte(s), &jwk); err != nil {
		return nil, newErr(errkind.BadParams, 0, "DPoP 私钥损坏: "+err.Error())
	}
	return dpopKeyFromJWK(jwk)
}
