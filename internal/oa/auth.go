package oa

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// Auth 是落盘的凭据事实（<data>/auths/officeace-<uid>.json）。
//
// 文件形态固定为 {"auth":{...},"account":{...}}（契约见 protocol/docs/PLUGIN_CLI.md §5.2），
// 读取时也接受旧版的扁平形态。token/AK-SK **只落这里**，永不过 IPC。
//
// 双层凭据（R70）：
//   - 网关凭据（AccessToken = "Basic base64(AK:SK)"）永不过期，对话用它；
//   - 临时凭据（AccessKeyID/SecretAccessKey/SecurityToken/ProjectID，约 2h）
//     用于 V4/V11 签名的控制面调用（订阅、签到、权限校验），靠 RefreshToken 续期。
type Auth struct {
	// 网关凭据（Basic）——对话数据面。
	AccessToken string `json:"accessToken,omitempty"`
	// 一次性 refresh_token：每用一次就换新的（replay 会 STS5.1806）。
	RefreshToken string `json:"refreshToken,omitempty"`
	// ExpiresAt 是**临时凭据**的到期时间（Unix 秒），0 = 未知。
	ExpiresAt int64  `json:"expiresAt,omitempty"`
	UID       string `json:"uid,omitempty"`
	Nickname  string `json:"nickname,omitempty"`
	Region    string `json:"region,omitempty"`
	// ApiHost 存**裸网关地址**（不带 /v2）。
	ApiHost string `json:"apiHost,omitempty"`

	// Extra 是渠道扩展字段袋（两层凭据的其余部分都在这里）。
	Extra map[string]string `json:"extra,omitempty"`

	// mu 保护 Extra/RefreshToken 的并发读写：accountFromAuth 无锁读 Extra，
	// 而 refresh 会写 Extra，Go 里并发 map 读写是**不可 recover 的致命错误**。
	mu       sync.RWMutex
	FilePath string `json:"-"`
}

// Extra 字段键（与旧版逐字一致，便于跨版本读旧凭据文件）。
const (
	keyBaseURL      = "base_url"
	keyAccountID    = "account_id"
	keyUserID       = "user_id"
	keyLabel        = "label"
	keyAccessKey    = "access_key"
	keySecretKey    = "secret_key"
	keySecurityTok  = "security_token"
	keyProjectID    = "project_id"
	keyCredExpires  = "cred_expires"
	keyRefreshExpir = "refresh_expire"
	keyDPoPPriv     = "dpop_priv"
	keyRegion       = "region"
	keyModels       = "models" // '\n' 分隔
	keySource       = "source"
	keyDeadTokens   = "dead_tokens"
)

// RLock/Lock 暴露给包内其他文件（refresh 的加锁口径）。
func (a *Auth) RLock()   { a.mu.RLock() }
func (a *Auth) RUnlock() { a.mu.RUnlock() }
func (a *Auth) Lock()    { a.mu.Lock() }
func (a *Auth) Unlock()  { a.mu.Unlock() }

// ExtraOf 无锁读一个扩展字段（调用方自行持锁时用）。
// Name 返回凭据文件名（不含 .json；作为账号句柄对外稳定标识）。
func (a *Auth) Name() string {
	if a.FilePath != "" {
		return strings.TrimSuffix(filepath.Base(a.FilePath), ".json")
	}
	if a.UID != "" {
		return AuthName(a.UID)
	}
	return ""
}

func (a *Auth) ExtraOf(key string) string {
	if a == nil || a.Extra == nil {
		return ""
	}
	return a.Extra[key]
}

// RefreshTokenValue 加锁读 refresh_token。
func (a *Auth) RefreshTokenValue() string {
	if a == nil {
		return ""
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return strings.TrimSpace(a.RefreshToken)
}

// RegionOf 返回区域（默认 cn-southwest-2）。
func (a *Auth) RegionOf() string {
	if a == nil {
		return DefaultRegion
	}
	if r := strings.TrimSpace(a.ExtraOf(keyRegion)); r != "" {
		return r
	}
	if r := strings.TrimSpace(a.Region); r != "" {
		return r
	}
	return DefaultRegion
}

// ExpiresAtText 返回临时凭据到期时间的 RFC3339 文本（0 返回空）。
func (a *Auth) ExpiresAtText() string {
	if a == nil || a.ExpiresAt <= 0 {
		return ""
	}
	return time.Unix(a.ExpiresAt, 0).Format(time.RFC3339)
}

// Expired 报告临时凭据是否已（将）过期。网关凭据不过期，所以这里**不**代表账号失效。
func (a *Auth) Expired() bool {
	if a == nil || a.ExpiresAt <= 0 {
		return false
	}
	return time.Now().Unix() >= a.ExpiresAt-60
}

// DisplayName 返回展示名（昵称 > uid）。
func (a *Auth) DisplayName() string {
	if a == nil {
		return ""
	}
	if s := strings.TrimSpace(a.Nickname); s != "" {
		return s
	}
	return a.UID
}

// ---- 落盘 ----

// Store 是凭据目录（<data>/auths）。
type Store struct {
	Dir string
}

// NewStore 构造凭据仓库。
func NewStore(dataDir string) *Store {
	return &Store{Dir: filepath.Join(dataDir, "auths")}
}

// authFile 是落盘的嵌套形态。
type authFile struct {
	Auth    json.RawMessage `json:"auth"`
	Account authAccount     `json:"account"`
}

type authAccount struct {
	UID      string `json:"uid,omitempty"`
	Nickname string `json:"nickname,omitempty"`
	Region   string `json:"region,omitempty"`
}

// sanitizeName 只保留安全字符（防止 uid 里的路径分隔符逃出 auths/）。
func sanitizeName(s string) string {
	s = strings.TrimSpace(s)
	out := make([]rune, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-', r == '@':
			// 注意：':' 不进白名单——uid 形如 accountID:userID，而 ':' 在
			// Windows 文件名非法（rename 直接报 The parameter is incorrect）。
			out = append(out, r)
		case r == ':':
			out = append(out, '_')
		default:
			out = append(out, '_')
		}
	}
	if len(out) == 0 {
		return "default"
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return string(out)
}

// AuthName 返回凭据标识（文件名去后缀），即 core 侧的 account_uid。
func AuthName(uid string) string {
	uid = strings.TrimSpace(uid)
	if strings.HasPrefix(uid, AuthPrefix+"-") {
		return uid
	}
	return AuthPrefix + "-" + sanitizeName(uid)
}

// AuthFileName 返回账号对应的凭据文件名（不带 .json）。
func AuthFileName(a *Auth) string {
	if a == nil {
		return ""
	}
	if a.FilePath != "" {
		return strings.TrimSuffix(filepath.Base(a.FilePath), ".json")
	}
	return AuthName(a.UID)
}

// Path 返回某个凭据标识对应的绝对路径。
func (s *Store) Path(name string) string {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".json")
	if name == "" {
		return ""
	}
	return filepath.Join(s.Dir, name+".json")
}

// Save 原子写凭据（目录 0700、文件 0600、tmp+rename）。
func (s *Store) Save(a *Auth) (string, error) {
	if a == nil {
		return "", os.ErrInvalid
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return "", err
	}
	name := AuthFileName(a)
	if name == "" {
		return "", os.ErrInvalid
	}
	path := filepath.Join(s.Dir, name+".json")

	a.mu.RLock()
	inner, err := json.Marshal(a)
	a.mu.RUnlock()
	if err != nil {
		return "", err
	}
	wrap := authFile{
		Auth:    inner,
		Account: authAccount{UID: a.UID, Nickname: a.Nickname, Region: a.RegionOf()},
	}
	b, err := json.MarshalIndent(wrap, "", "  ")
	if err != nil {
		return "", err
	}
	if err := writeFile0600(path, append(b, '\n')); err != nil {
		return "", err
	}
	a.FilePath = path
	// 返回凭据标识（非完整路径）：与其它插件一致，调用方拿去当 account_uid/文件名用。
	return name, nil
}

// writeFile0600 是原子落盘（tmp + chmod + sync + rename）。
func writeFile0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// Load 读取并解析一个凭据文件。
func (s *Store) Load(name string) (*Auth, error) {
	path := s.Path(name)
	if path == "" {
		return nil, os.ErrNotExist
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseAuthFile(raw, path)
}

// parseAuthFile 兼容嵌套形态与旧版扁平形态。
func parseAuthFile(raw []byte, path string) (*Auth, error) {
	probe := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, err
	}
	var a Auth
	_, hasAuth := probe["auth"]
	_, hasAccess := probe["accessToken"]
	if hasAuth && !hasAccess {
		var wrap authFile
		if err := json.Unmarshal(raw, &wrap); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(wrap.Auth, &a); err != nil {
			return nil, err
		}
		if a.UID == "" {
			a.UID = wrap.Account.UID
		}
		if a.Nickname == "" {
			a.Nickname = wrap.Account.Nickname
		}
		if a.Region == "" {
			a.Region = wrap.Account.Region
		}
	} else {
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(a.AccessToken) == "" {
		return nil, newErr(errkind.Auth, 0, "凭据缺少 accessToken")
	}
	if a.Extra == nil {
		a.Extra = map[string]string{}
	}
	a.ExpiresAt = parseExpiresAt(probe["expiresAt"], a.Extra[keyCredExpires])
	a.FilePath = path
	if a.UID == "" {
		a.UID = strings.TrimSuffix(filepath.Base(path), ".json")
	}
	return &a, nil
}

// parseExpiresAt 接受数字、数字字符串、RFC3339，统一归一为 Unix 秒。
func parseExpiresAt(raw json.RawMessage, extra string) int64 {
	if len(raw) > 0 {
		var n int64
		if err := json.Unmarshal(raw, &n); err == nil {
			return normalizeSec(n)
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			if v, ok := parseISO(s); ok {
				return normalizeSec(v / 1000)
			}
		}
	}
	if extra != "" {
		if v := parseInt64(extra); v > 0 {
			return normalizeSec(v)
		}
	}
	return 0
}

// normalizeSec 把毫秒时间戳归一为秒（> 1e12 视为毫秒）。
func normalizeSec(v int64) int64 {
	if v > 1_000_000_000_000 {
		return v / 1000
	}
	return v
}

// List 列出全部凭据（按文件名排序）。
func (s *Store) List() ([]*Auth, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]*Auth, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".json")
		// 共享 auths 目录，按前缀认领本插件凭据（W3-58）
		if !strings.HasPrefix(name, AuthPrefix+"-") {
			continue
		}
		a, err := s.Load(name)
		if err != nil {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FilePath < out[j].FilePath })
	return out, nil
}

// Delete 删除一个凭据文件。
func (s *Store) Delete(name string) error {
	path := s.Path(name)
	if path == "" {
		return os.ErrNotExist
	}
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// FindByUID 按 uid 查凭据（文件名不匹配时兜底）。
func (s *Store) FindByUID(uid string) (*Auth, error) {
	list, err := s.List()
	if err != nil {
		return nil, err
	}
	for _, a := range list {
		if a.UID == uid || AuthFileName(a) == uid {
			return a, nil
		}
	}
	return nil, os.ErrNotExist
}

// parseInt64 宽容解析十进制整数。
func parseInt64(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return v
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return int64(f)
	}
	return 0
}
