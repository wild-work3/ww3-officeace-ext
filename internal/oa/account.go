package oa

import (
	"net/url"
	"strconv"
	"strings"
)

// 华为云有**两层**凭据，混淆会导致 404/403：
//
//  1. 网关凭据（永不过期）= Authorization: Basic base64(AK:SK)，对话请求用它。
//     来源：本机 OfficeAce 桌面端 models.json 的 custom_headers.Authorization，
//     或登录后 client-permission-validate 返回的 model_app_key/secret。
//  2. 临时凭据（约 2h）= 临时 AK/SK + security_token + project_id，
//     用于 V4/V11 签名的控制面调用（查配额、签到、权限校验），由 refresh_token 换。
//
// 存储映射：网关 Authorization → Auth.AccessToken，base_url → Auth.ApiHost，
// 其余 → Auth.Extra。

// Account 是运行期账号视图（由 Auth 派生）。
type Account struct {
	ID            string
	AccountID     string
	UserID        string
	Label         string
	BaseURL       string
	Authorization string
	ModelNames    []string

	AccessKeyID     string
	SecretAccessKey string
	SecurityToken   string
	ProjectID       string
	CredExpiresAt   int64

	RefreshToken   string
	RefreshExpire  int64
	DPoPPrivateJWK string
	Region         string
	Source         string
}

// accountFromAuth 由落盘凭据派生运行期账号。
//
// 必须持读锁：Extra 是 refresh 会写的 map，无锁读会造成 Go 的
// "concurrent map read and map write"（**不可 recover** 的致命错误）。
func accountFromAuth(a *Auth) *Account {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	ex := make(map[string]string, len(a.Extra))
	for k, v := range a.Extra {
		ex[k] = v
	}
	rt := a.RefreshToken
	a.mu.RUnlock()

	ac := &Account{
		ID:              a.UID,
		AccountID:       ex[keyAccountID],
		UserID:          ex[keyUserID],
		Label:           firstNonEmpty(ex[keyLabel], a.Nickname),
		BaseURL:         bareGateway(firstNonEmpty(ex[keyBaseURL], a.ApiHost)),
		Authorization:   a.AccessToken,
		AccessKeyID:     ex[keyAccessKey],
		SecretAccessKey: ex[keySecretKey],
		SecurityToken:   ex[keySecurityTok],
		ProjectID:       ex[keyProjectID],
		CredExpiresAt:   parseInt64(ex[keyCredExpires]),
		RefreshToken:    rt,
		RefreshExpire:   parseInt64(ex[keyRefreshExpir]),
		DPoPPrivateJWK:  ex[keyDPoPPriv],
		Region:          firstNonEmpty(ex[keyRegion], a.Region, DefaultRegion),
		Source:          ex[keySource],
	}
	if v := ex[keyModels]; v != "" {
		for _, m := range strings.Split(v, "\n") {
			if m = strings.TrimSpace(m); m != "" {
				ac.ModelNames = append(ac.ModelNames, m)
			}
		}
	}
	if ac.AccountID == "" {
		if i := strings.Index(ac.ID, ":"); i > 0 {
			ac.AccountID = ac.ID[:i]
		}
	}
	return ac
}

// ToAuth 把运行期账号写回落盘结构。
func (ac *Account) ToAuth() *Auth {
	if ac == nil {
		return nil
	}
	ex := map[string]string{}
	set := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			ex[k] = v
		}
	}
	set(keyBaseURL, ac.BaseURL)
	set(keyAccountID, ac.AccountID)
	set(keyUserID, ac.UserID)
	set(keyLabel, ac.Label)
	set(keyAccessKey, ac.AccessKeyID)
	set(keySecretKey, ac.SecretAccessKey)
	set(keySecurityTok, ac.SecurityToken)
	set(keyProjectID, ac.ProjectID)
	set(keyRegion, ac.Region)
	set(keySource, ac.Source)
	if ac.CredExpiresAt > 0 {
		set(keyCredExpires, strconv.FormatInt(ac.CredExpiresAt, 10))
	}
	if ac.RefreshExpire > 0 {
		set(keyRefreshExpir, strconv.FormatInt(ac.RefreshExpire, 10))
	}
	set(keyDPoPPriv, ac.DPoPPrivateJWK)
	if len(ac.ModelNames) > 0 {
		set(keyModels, strings.Join(ac.ModelNames, "\n"))
	}
	return &Auth{
		UID:          ac.ID,
		Nickname:     ac.Label,
		AccessToken:  ac.Authorization,
		RefreshToken: ac.RefreshToken,
		ExpiresAt:    ac.CredExpiresAt,
		ApiHost:      ac.BaseURL,
		Region:       ac.Region,
		Extra:        ex,
	}
}

// bareGateway 把网关地址归一为「裸 host」——只剥掉末尾的 /v2 段。
//
// 这个字段被两族端点复用且前缀要求相反（issue #152）：
//
//	models/chat 需要 {host}/v2/...
//	quota/checkin 需要 {host}/v1/subscription
//
// 存成带 /v2 的地址就会拼出 {host}/v2/v1/subscription → APIG.0303 app not found。
// 只剥最后一段（EqualFold，/V2 也剥）；若剥完为空（输入本身是 /v2）则原样返回，
// 绝不能产出空 base，否则会拼出没有 host 的 /v1/subscription。
func bareGateway(u string) string {
	u = trimSlash(u)
	if u == "" {
		return ""
	}
	i := strings.LastIndex(u, "/")
	if i < 0 {
		return u
	}
	if strings.EqualFold(u[i+1:], "v2") {
		trimmed := strings.TrimRight(u[:i], "/")
		if trimmed != "" {
			return trimmed
		}
	}
	return u
}

// DataBase 返回数据面基址（含 /v2）。
func (ac *Account) DataBase() string { return bareGateway(ac.BaseURL) + "/v2" }

// ChatURL 返回对话端点。
func (ac *Account) ChatURL() string { return ac.DataBase() + "/chat/completions" }

// ModelsURL 返回模型列表端点。
//
// 必须带 /v2：否则 GET {host}/models 与 POST {host}/chat/completions 都会
// 返回 APIG.0101 "The API does not exist or has not been published"。
func (ac *Account) ModelsURL() string { return ac.DataBase() + "/models" }

// regionFromBaseURL 从网关域名里取区域（第二段 cn-/ap-/eu-/af-/la-/sa- 前缀）。
func regionFromBaseURL(base string) string {
	u, err := url.Parse(trimSlash(base))
	if err != nil {
		return ""
	}
	host := u.Host
	if host == "" {
		host = u.Path
	}
	for _, part := range strings.Split(host, ".") {
		low := strings.ToLower(part)
		for _, p := range []string{"cn-", "ap-", "eu-", "af-", "la-", "sa-"} {
			if strings.HasPrefix(low, p) {
				return low
			}
		}
	}
	return ""
}
