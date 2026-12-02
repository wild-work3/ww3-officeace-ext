package oa

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// 登录流程状态持久化（<data>/auths/flows/<flow_id>.json）。
//
// W3-20 之后没有常驻进程：auth.begin 与 auth.status 落在**不同进程**里，
// 所以流程状态必须落盘。officeace 的登录恰好是「服务端 state + 轮询
// /v1/claw/auth/code」，redirect_uri 是华为云自己的 https 回调页（不是
// 127.0.0.1），因此天然跨进程可行——status 每次读回 state 再轮询一次即可。

// flowTTL 是流程文件的保留时长（与 LoginTTL 一致）。
const flowTTL = LoginTTL

// FlowStore 是流程文件目录。
type FlowStore struct {
	Dir string
	mu  sync.Mutex
}

// NewFlowStore 构造流程仓库。
func NewFlowStore(dataDir string) *FlowStore {
	return &FlowStore{Dir: filepath.Join(dataDir, "auths", "flows")}
}

// flowFileName 清洗 flow_id（防路径穿越）。
func flowFileName(id string) string {
	base := filepath.Base(strings.TrimSpace(id))
	switch base {
	case "", ".", "..", "/", "\\":
		return "invalid"
	}
	return base
}

// path 返回流程文件路径。
func (s *FlowStore) path(id string) string {
	return filepath.Join(s.Dir, flowFileName(id)+".json")
}

// Save 原子写流程文件。
func (s *FlowStore) Save(f *LoginFlow) error {
	if f == nil {
		return os.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writeFile0600(s.path(f.ID), append(b, '\n'))
}

// Load 读流程文件。
func (s *FlowStore) Load(id string) (*LoginFlow, error) {
	if strings.TrimSpace(id) == "" {
		return nil, newErr(errkindBadParams, 0, "缺少 flow_id")
	}
	raw, err := os.ReadFile(s.path(id))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	var f LoginFlow
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, newErr(errkindBadParams, 0, "流程文件损坏: "+err.Error())
	}
	if f.ID == "" {
		f.ID = flowFileName(id)
	}
	return &f, nil
}

// Update 读改写。
func (s *FlowStore) Update(id string, fn func(*LoginFlow)) error {
	f, err := s.Load(id)
	if err != nil {
		return err
	}
	fn(f)
	return s.Save(f)
}

// Delete 删除流程文件（不存在视为成功）。
func (s *FlowStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(s.path(id))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// GC 清理过期/终态流程文件，返回清理个数。
func (s *FlowStore) GC() int {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return 0
	}
	cutoff := time.Now().Add(-flowTTL * 3).Unix()
	n := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		f, err := s.Load(id)
		if err != nil || f.CreatedAt < cutoff {
			_ = s.Delete(id)
			n++
			continue
		}
		if isTerminalStatus(f.Status) && f.CreatedAt < cutoff {
			_ = s.Delete(id)
			n++
		}
	}
	return n
}

// isTerminalStatus 判断流程是否已结束。
func isTerminalStatus(s string) bool {
	switch s {
	case FlowSuccess, FlowFailed, FlowExpired, FlowCancelled:
		return true
	}
	return false
}

// ---- 流程推进 ----

// Advance 推进一步登录流程（一次 status 调用 = 一次上游轮询）。
//
// 返回最新的流程状态；错误只表示「本次推进失败」，流程状态本身在返回值里。
func Advance(o LoginOptions, fs *FlowStore, store *Store, id string) (*LoginFlow, error) {
	f, err := fs.Load(id)
	if err != nil {
		return nil, err
	}
	if isTerminalStatus(f.Status) {
		return f, nil
	}
	// 超时判定。
	if time.Since(time.Unix(f.CreatedAt, 0)) > flowTTL {
		f.Status = FlowExpired
		f.Error = "登录超时（10 分钟内未在浏览器完成授权），请重试"
		_ = fs.Save(f)
		return f, nil
	}

	c := o.client()
	code, terminal, perr := PollCode(c, o.cloudBase(), f.State)
	switch {
	case terminal:
		f.Status = FlowExpired
		f.Error = perr.Error()
		_ = fs.Save(f)
		return f, nil
	case perr != nil:
		// 连续失败计数（202 未就绪走的是 code=="" && err==nil 分支，不计错）。
		f.Fails++
		if f.Fails >= maxPollErrors {
			f.Status = FlowFailed
			f.Error = "登录失败：连续 " + itoa(f.Fails) + " 次无法获取授权码，最后一次错误：" + perr.Error()
			_ = fs.Save(f)
			return f, nil
		}
		_ = fs.Save(f)
		return f, perr
	case code == "":
		// 用户还没在浏览器完成授权：正常等待。
		f.Fails = 0
		f.Status = FlowWaitingUser
		_ = fs.Save(f)
		return f, nil
	}

	return finishFlow(o, fs, store, f, code)
}

// FinishWithCode 用外部给的授权码走完流程（auth.finish 的 code 兜底）。
func FinishWithCode(o LoginOptions, fs *FlowStore, store *Store, id, code string) (*LoginFlow, error) {
	f, err := fs.Load(id)
	if err != nil {
		return nil, err
	}
	if isTerminalStatus(f.Status) {
		return f, nil
	}
	if strings.TrimSpace(code) == "" {
		return nil, newErr(errkindBadParams, 0, "缺少授权码")
	}
	return finishFlow(o, fs, store, f, strings.TrimSpace(code))
}

// FinishWithCallbackURL 解析粘贴回来的回调地址/授权码，然后走与自动回调**同一条**换令牌路径。
func FinishWithCallbackURL(o LoginOptions, fs *FlowStore, store *Store, id, callbackURL string) (*LoginFlow, error) {
	code, err := SubmitCallbackURL(callbackURL)
	if err != nil {
		return nil, err
	}
	return FinishWithCode(o, fs, store, id, code)
}

// SubmitCallbackURL 从回调地址里取 code（也接受裸 code 或 a=b 片段）。
func SubmitCallbackURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", newErr(errkindBadParams, 0, "回调地址为空")
	}
	if strings.Contains(s, "?") || strings.Contains(s, "&") || strings.Contains(s, "=") {
		q := s
		if i := strings.Index(q, "?"); i >= 0 {
			q = q[i+1:]
		}
		if i := strings.Index(q, "#"); i >= 0 {
			q = q[:i]
		}
		for _, pair := range strings.Split(q, "&") {
			k, v, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "error", "error_description":
				return "", newErr(errkind.Auth, 0, "授权失败: "+v)
			case "code", "authorization_code", "authorizationCode":
				if v = strings.TrimSpace(v); v != "" {
					return v, nil
				}
			}
		}
		return "", newErr(errkindBadParams, 0, "回调地址里没有 code")
	}
	return s, nil
}

// finishFlow 用授权码换令牌、落盘账号、更新流程状态。
func finishFlow(o LoginOptions, fs *FlowStore, store *Store, f *LoginFlow, code string) (*LoginFlow, error) {
	f.Status = FlowStarting
	f.Error = ""
	_ = fs.Save(f)

	ac, err := CompleteFlow(o, f, code, store)
	if err != nil {
		e := AsError(err, errkind.Auth)
		f.Status = FlowFailed
		f.Error = e.Msg
		_ = fs.Save(f)
		return f, e
	}
	f.Status = FlowSuccess
	f.UID = ac.ID
	f.Nickname = ac.Label
	f.AuthFile = AuthName(ac.ID)
	f.Error = ""
	_ = fs.Save(f)
	return f, nil
}

// CancelFlow 取消流程（清理流程文件）。
func CancelFlow(fs *FlowStore, id string) bool {
	f, err := fs.Load(id)
	if err == nil && !isTerminalStatus(f.Status) {
		f.Status = FlowCancelled
		_ = fs.Save(f)
	}
	return fs.Delete(id) == nil
}

// ErrFlowNotFound 是流程不存在（多半是已过期被 GC）。
var ErrFlowNotFound = errors.New("登录流程不存在或已过期，请重新开始")
