package oa

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// 双层凭据续期（R70）。
//
// refresh_token 是**一次性**的（重放会得到 STS5.1806 "the refresh token has been used"）。
// 持久化策略：
//   - 最新的可用 token 始终写在 Auth.RefreshToken；
//   - 被服务端拒绝过的 token 记入 Extra["dead_tokens"]，永不再发；
//   - 单账号单飞锁，避免并发调用把同一个一次性 token 消费两次。
//
// 与参考实现的差异（如实说明）：不做「桌面端只读 profile 行」与本工具轮换行之间的
// 多源选择——ww3 里凭据文件是唯一来源。若同一账号的 refresh_token 同时被本工具和
// OfficeAce 桌面端使用，双方仍可能互相踢掉；重新登录一次即可拿到独立链条。

// refreshToken 用 refresh_token 换新的一层临时凭据，并把轮换结果落盘。
// RefreshToken 是 refreshToken 的导出入口（accounts.refresh 用）。
func (c *Client) RefreshToken(a *Auth) error { return c.refreshToken(a) }

func (c *Client) refreshToken(a *Auth) error {
	if a == nil {
		return newErr(errkind.Auth, 0, "officeace: 缺少凭据")
	}
	mu := refreshLockFor(a.UID)
	mu.Lock()
	defer mu.Unlock()

	ac := accountFromAuth(a)
	rt := strings.TrimSpace(a.RefreshTokenValue())
	if rt == "" {
		return newErr(errkind.Auth, 0, "officeace: no refresh_token")
	}
	if containsCSV(acDeadTokens(a), rt) {
		return newErr(errkind.Auth, 0, "officeace: refresh_token 已失效（被上游拒绝过），请重新登录")
	}
	key, err := c.dpopKey(ac)
	if err != nil {
		return err
	}

	form := url.Values{}
	form.Set("client_id", oauthClientID)
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", rt)

	tokenURL := stsTokenURL
	if c.Base != "" {
		// 联调：base_url 覆盖时走同一台 mock 的 /v1/oauth2/tokens。
		tokenURL = trimSlash(c.Base) + "/v1/oauth2/tokens"
	}
	req, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return newErr(errkind.BadParams, 0, "officeace: 构造续期请求失败: "+err.Error())
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", UserAgent)
	proof, err := key.DPoPProof(http.MethodPost, tokenURL, time.Now())
	if err != nil {
		return newErr(errkind.Auth, 0, "officeace: 生成 DPoP 证明失败: "+err.Error())
	}
	req.Header.Set("DPoP", proof)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return newErr(kindOfNetErr(err), 0, "officeace: refresh 请求失败: "+err.Error())
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode != http.StatusOK {
		low := strings.ToLower(string(rb))
		if strings.Contains(low, "sts5.1806") || strings.Contains(low, "sts5.1807") ||
			strings.Contains(low, "has been used") {
			// 该 token 已被消费：记入死名单，避免继续拿它撞上游。
			addDeadToken(a, rt)
			_ = a.saveAtomic()
			return newErr(errkind.Auth, resp.StatusCode,
				"officeace: refresh_token 已被消费（可能被别处使用），请重新登录")
		}
		return newErr(classifyUpstream(resp.StatusCode, string(rb)), resp.StatusCode,
			"officeace: refresh HTTP "+itoa(resp.StatusCode)+": "+truncate(rb, 300))
	}

	out, err := parseTokenBody(rb)
	if err != nil {
		return err
	}
	if out.AccessKeyID == "" {
		return newErr(errkind.Auth, resp.StatusCode, "officeace: refresh 响应缺少凭据")
	}

	ac.AccessKeyID = out.AccessKeyID
	ac.SecretAccessKey = out.SecretAccessKey
	ac.SecurityToken = out.SecurityToken
	ac.ProjectID = out.ProjectID
	ac.CredExpiresAt = out.ExpiresAt

	// **顺序关键**：先落盘轮换后的新 token，再检查凭据完整性。
	// 反过来（先校验后落盘）一旦中途失败就是「旧 token 已死、新 token 丢失」的永久断链。
	if out.RefreshToken != "" {
		ac.RefreshToken = out.RefreshToken
		addDead(a, rt) // 旧 token 已被消费
	}
	if out.RefreshExpire > 0 {
		ac.RefreshExpire = out.RefreshExpire
	}
	if ac.DPoPPrivateJWK == "" {
		ac.DPoPPrivateJWK = key.JWKJSON()
	}

	a.Lock()
	a.RefreshToken = ac.RefreshToken
	a.Extra = mergeRotationInfo(a.Extra, ac)
	a.ExpiresAt = ac.CredExpiresAt
	a.Unlock()
	if a.FilePath != "" {
		if err := a.saveAtomic(); err != nil {
			return newErr(errkind.Auth, 0, "officeace: save refreshed credential: "+err.Error())
		}
	}
	return nil
}

// ensureCredential 保证临时凭据可用（不足 120s 就续期）。
//
// 续期失败**不阻塞**对话：对话用的是永不过期的网关 Basic 凭据，
// 续期失败只降级配额/签到。
func (c *Client) ensureCredential(a *Auth) *Account {
	ac := accountFromAuth(a)
	if ac == nil {
		return nil
	}
	need := ac.AccessKeyID == "" || ac.SecretAccessKey == "" ||
		(ac.CredExpiresAt > 0 && time.Now().Unix() > ac.CredExpiresAt-120)
	if need && a.RefreshTokenValue() != "" {
		if err := c.refreshToken(a); err == nil {
			ac = accountFromAuth(a)
		}
	}
	return ac
}

// dpopKey 取账号绑定的 DPoP 私钥（缺失则新建）。
func (c *Client) dpopKey(ac *Account) (*DPoPKey, error) {
	if ac != nil && strings.TrimSpace(ac.DPoPPrivateJWK) != "" {
		jwk := map[string]string{}
		if err := json.Unmarshal([]byte(ac.DPoPPrivateJWK), &jwk); err == nil {
			if k, err := dpopKeyFromJWK(jwk); err == nil {
				return k, nil
			}
		}
	}
	return NewDPoPKey()
}

// ---- 死名单 + 单飞锁 ----

var (
	refreshMu    sync.Mutex
	refreshLocks = map[string]*sync.Mutex{}
)

// refreshLockFor 取某账号的单飞锁。
func refreshLockFor(uid string) *sync.Mutex {
	refreshMu.Lock()
	defer refreshMu.Unlock()
	if mu, ok := refreshLocks[uid]; ok {
		return mu
	}
	mu := &sync.Mutex{}
	refreshLocks[uid] = mu
	return mu
}

// acDeadTokens 加锁读死名单。
func acDeadTokens(a *Auth) []string {
	if a == nil {
		return nil
	}
	a.RLock()
	defer a.RUnlock()
	return splitCSV(a.Extra[keyDeadTokens])
}

// addDead 加锁写死名单。
//
// 必须持写锁：accountFromAuth 无锁读 Extra，并发 map 读写是**致命错误**。
func addDead(a *Auth, tok string) {
	if a == nil || tok == "" {
		return
	}
	a.Lock()
	defer a.Unlock()
	if a.Extra == nil {
		a.Extra = map[string]string{}
	}
	a.Extra[keyDeadTokens] = appendCSV(a.Extra[keyDeadTokens], tok)
}

// addDeadToken 是 addDead 的别名（与参考实现同名，便于对照）。
func addDeadToken(a *Auth, tok string) { addDead(a, tok) }

// mergeRotationInfo 合并轮换结果（保留历史死名单）。
func mergeRotationInfo(prev map[string]string, ac *Account) map[string]string {
	out := ac.ToAuth().Extra
	if out == nil {
		out = map[string]string{}
	}
	if dead := strings.TrimSpace(prev[keyDeadTokens]); dead != "" {
		out[keyDeadTokens] = dead
	}
	return out
}

func splitCSV(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func containsCSV(list []string, v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// maxDeadTokens 是死名单上限（只保留最近 20 个，避免文件无限膨胀）。
const maxDeadTokens = 20

func appendCSV(s, v string) string {
	list := splitCSV(s)
	if containsCSV(list, v) {
		return strings.Join(list, ",")
	}
	list = append(list, v)
	if len(list) > maxDeadTokens {
		list = list[len(list)-maxDeadTokens:]
	}
	return strings.Join(list, ",")
}

// saveAtomic 原子落盘（FilePath 为空时是 no-op）。
func (a *Auth) saveAtomic() error {
	if a == nil || a.FilePath == "" {
		return nil
	}
	return saveAuthToPath(a, a.FilePath)
}

// saveAuthToPath 把凭据原子写到指定路径。
func saveAuthToPath(a *Auth, path string) error {
	a.mu.RLock()
	inner, err := json.Marshal(a)
	a.mu.RUnlock()
	if err != nil {
		return err
	}
	wrap := authFile{
		Auth:    inner,
		Account: authAccount{UID: a.UID, Nickname: a.Nickname, Region: a.RegionOf()},
	}
	b, err := json.MarshalIndent(wrap, "", "  ")
	if err != nil {
		return err
	}
	return writeFile0600(path, append(b, '\n'))
}

// ErrNoCredential 表示账号缺少临时凭据（控制面调用不可用）。
var ErrNoCredential = errors.New("officeace: no temp credential")
