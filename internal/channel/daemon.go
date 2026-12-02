// Package channel 是 officeace-ext（华为云 OfficeAce / 盘古助手）渠道插件的实现：
// 控制面 + 会话面同一份方法表。
//
// 运行形态（与 raccoon-ext/workbuddy-ext 一致）：`call` 一次性（stdin 一条 invoke →
// 事件 + result → 退出）与 `stdio` 常连；core 一律用 call，无常驻进程。
//
// 登录范式是 device_poll 变体：POST {cloud}/v1/claw/auth/state 拿 state →
// 用户浏览器完成华为云授权 → 插件轮询 GET {cloud}/v1/claw/auth/code?state=
// （202=继续等 / 404=过期 / 200=拿到 code）→ POST {sts}/v1/oauth2/tokens 用
// code+PKCE 换 token → client-permission-validate 校验。redirect_uri 是华为云自己的
// https 回调页（不是 127.0.0.1），因此天然跨进程可行——flow 状态落盘
// <data>/auths/flows/<flow_id>.json（W3-20），auth.begin 与 auth.status 在不同进程里跑。
package channel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wild-work3/officeace-ext/internal/oa"
	"github.com/wild-work3/ww3-protocol/authflow"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/cli"
	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/meta"
	"github.com/wild-work3/ww3-protocol/plugin"
	"github.com/wild-work3/ww3-protocol/stat"
)

// PluginID 是插件 ID（模型命名空间前缀同为 officeace）。
const PluginID = "officeace"

// Log 是插件进程级日志器（main 里初始化；nil 时静默）。
var Log *cli.Logger

// Manifest 返回插件清单。
func Manifest() meta.Manifest {
	return meta.Manifest{
		ID:              PluginID,
		Name:            "OfficeAce（华为云盘古助手）",
		DefaultChannels: []meta.DefaultChannel{{ID: PluginID, Name: "OfficeAce", Config: map[string]any{}}},
		Version:         "1.0.1",
		Protocol:        meta.ProtocolRng{Min: 1, Max: 1},
		Execution: meta.Execution{
			Control:      plugin.ModeCall,
			Conversation: plugin.ModeCall,
			MaxWorkers:   4,
		},
		Capabilities: meta.Capabilities{
			Control: []string{
				"models.list", "config.schema", "config.get", "config.set",
				"auth.methods", "auth.begin", "auth.status", "auth.finish", "auth.cancel",
				"accounts.list", "accounts.resource_detail", "accounts.refresh", "accounts.checkin",
				"credits.get", "stats.get", "health.check", "ping",
			},
			Conversation: []string{"chat.generate"},
		},
		Icon:  "officeace",
		Color: "#c7000b",
		Description: "OfficeAce 渠道：device_poll 变体（服务端 state 轮询）自助 OAuth 登录，" +
			"DPoP + PKCE + 临时 AK/SK 双层凭据，OpenAI 兼容 SSE，模型前缀 officeace。",
	}
}

// Daemon 是控制面状态（凭据仓库 + 登录流程目录 + 统计）。
type Daemon struct {
	dataDir string
	store   *oa.Store
	flows   *oa.FlowStore
	stat    *stat.Store
}

// NewDaemon 创建控制面（dataDir 由 core 通过 --data 注入）。
func NewDaemon(dataDir string) *Daemon {
	return &Daemon{
		dataDir: dataDir,
		store:   oa.NewStore(dataDir),
		flows:   oa.NewFlowStore(dataDir),
		stat:    stat.OpenFor(dataDir, PluginID),
	}
}

// Serve 运行插件（唯一形态 call，W3-65）。
func Serve(ctx context.Context, dataDir string, in io.Reader, out io.Writer) error {
	r := registry(NewDaemon(dataDir))
	// W3-59：请求/响应落盘（WW3_TRACE=1 时生效），联调复盘看「core 发了什么 / 我们回了什么」。
	r.SetTrace(cli.Trace(dataDir, PluginID))
	_ = plugin.ModeCall // 唯一形态（W3-65）：conversation/control 都只走 call
	return r.ServeOnce(ctx, in, out)
}

// registry 组装完整方法表（控制面 + 会话面）。
func registry(d *Daemon) *plugin.Registry {
	r := plugin.New()
	r.Lifecycle(Manifest())

	r.Handle("config.schema", func(_ context.Context, _ Raw) (Raw, *Err) {
		return mustJSON(configSchema()), nil
	})
	r.Handle("config.get", func(_ context.Context, p Raw) (Raw, *Err) {
		cfg := d.loadConfig()
		if in := parseConfig(p); in.Region != "" || in.BaseURL != "" || in.Auth != "" {
			cfg = mergeOne(cfg, in)
		}
		return mustJSON(map[string]any{"config": cfg}), nil
	})
	r.Handle("config.set", func(_ context.Context, p Raw) (Raw, *Err) {
		in := parseConfig(p)
		cfg := mergeOne(d.loadConfig(), in)
		if err := d.saveConfig(cfg); err != nil {
			return nil, errf(errkind.BadParams, errkind.ScopeRequest, "保存配置失败: %v", err)
		}
		return mustJSON(map[string]any{"ok": true}), nil
	})

	r.Handle("auth.methods", func(_ context.Context, p Raw) (Raw, *Err) {
		return mustJSON(d.authMethods(p)), nil
	})
	r.Handle("auth.begin", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.authBegin(p)
	})
	r.Handle("auth.status", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.authStatus(p)
	})
	r.Handle("auth.finish", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.authFinish(p)
	})
	r.Handle("auth.cancel", func(_ context.Context, p Raw) (Raw, *Err) {
		var req authflow.CancelRequest
		_ = json.Unmarshal(p, &req)
		if req.FlowID == "" {
			return nil, errf(errkind.BadParams, errkind.ScopeRequest, "缺少 flow_id")
		}
		if !oa.CancelFlow(d.flows, req.FlowID) {
			return nil, errf(errkind.NotFound, errkind.ScopeAccount, "登录流程不存在: %s", req.FlowID)
		}
		return mustJSON(map[string]any{"ok": true}), nil
	})

	r.Handle("accounts.list", func(_ context.Context, _ Raw) (Raw, *Err) {
		return d.accountsList()
	})
	r.Handle("accounts.resource_detail", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.resourceDetail(ctx, p)
	})
	r.Handle("accounts.refresh", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.accountRefresh(ctx, p)
	})
	r.Handle("accounts.checkin", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.accountCheckin(ctx, p)
	})
	r.Handle("models.list", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.modelsList(ctx, p)
	})
	r.Handle("credits.get", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.creditsGet(ctx, p)
	})
	r.Handle("stats.get", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.statsGet(p)
	})
	r.HandleStream("chat.generate", d.generate)
	return r
}

// ---------- 配置 ----------

func (d *Daemon) configPath() string {
	if d.dataDir == "" {
		return ""
	}
	return filepath.Join(d.dataDir, "config.json")
}

func (d *Daemon) loadConfig() oa.Config {
	p := d.configPath()
	if p == "" {
		return oa.Config{}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return oa.Config{}
	}
	var cfg oa.Config
	_ = json.Unmarshal(b, &cfg)
	return cfg
}

func (d *Daemon) saveConfig(cfg oa.Config) error {
	p := d.configPath()
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func mergeOne(base, in oa.Config) oa.Config {
	if in.Region != "" {
		base.Region = in.Region
	}
	if in.Proxy != "" {
		base.Proxy = in.Proxy
	}
	if in.Timeout != 0 {
		base.Timeout = in.Timeout
	}
	if in.BaseURL != "" {
		base.BaseURL = in.BaseURL
	}
	if in.Auth != "" {
		base.Auth = in.Auth
	}
	return base
}

// parseConfig 解析 core 下发的渠道配置（兼容 {"config":{}} 与直给两种形状）。
func parseConfig(p Raw) oa.Config {
	var w struct {
		Config oa.Config `json:"config"`
	}
	if err := json.Unmarshal(p, &w); err == nil && (w.Config.Region != "" || w.Config.BaseURL != "" || w.Config.Timeout != 0) {
		return w.Config
	}
	var direct oa.Config
	_ = json.Unmarshal(p, &direct)
	return direct
}

// channelConfig 解析 chat.generate 参数里的 channel_config 字段。
func channelConfig(raw Raw) oa.Config {
	var w struct {
		ChannelConfig json.RawMessage `json:"channel_config"`
	}
	_ = json.Unmarshal(raw, &w)
	if len(w.ChannelConfig) == 0 {
		return oa.Config{}
	}
	return oa.ParseConfig(w.ChannelConfig)
}

// mergeConfig 用请求内嵌的渠道配置覆盖外层配置（非空字段优先）。
func mergeConfig(cfg oa.Config, req chat.GenerateRequest) oa.Config {
	in := oa.ParseConfig(req.ChannelConfig)
	if in.Region != "" {
		cfg.Region = in.Region
	}
	if in.Proxy != "" {
		cfg.Proxy = in.Proxy
	}
	if in.Timeout != 0 {
		cfg.Timeout = in.Timeout
	}
	if in.BaseURL != "" {
		cfg.BaseURL = in.BaseURL
	}
	if in.Auth != "" {
		cfg.Auth = in.Auth
	}
	return cfg
}

// uidOf 解析 params 里的账号选择。
func uidOf(p Raw) string {
	var w struct {
		UID string `json:"uid"`
	}
	_ = json.Unmarshal(p, &w)
	return w.UID
}

func configSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"region": map[string]any{
				"type":        "string",
				"title":       "区域",
				"description": "华为云区域（默认 cn-southwest-2）",
				"default":     oa.DefaultRegion,
			},
			"proxy": map[string]any{
				"type":        "string",
				"title":       "代理",
				"description": "HTTP(S) 代理，例如 http://127.0.0.1:7890",
			},
			"timeout": map[string]any{
				"type":        "integer",
				"title":       "超时（秒）",
				"default":     300,
				"description": "上游请求超时（秒）",
			},
			"base_url": map[string]any{
				"type":        "string",
				"title":       "上游基址",
				"description": "高级：同时覆盖云控制面/STS/授权页/模型网关（联调/自建反代用）",
			},
			"auth": map[string]any{
				"type":        "string",
				"title":       "指定凭据",
				"description": "指定使用某个凭据文件名（多账号时用）",
			},
		},
	}
}

// ---------- 登录（device_poll 变体） ----------

// loginOptions 组装登录输入；base_url 覆盖时云控制面/STS/授权页都指向同一台 mock。
func (d *Daemon) loginOptions(cfg oa.Config) oa.LoginOptions {
	return oa.LoginOptions{Base: cfg.BaseURL, Region: cfg.RegionOf()}
}

func (d *Daemon) authMethods(p Raw) authflow.MethodsResult {
	cfg := parseConfig(p)
	return authflow.MethodsResult{
		Region: cfg.Region,
		Methods: []authflow.Method{
			{
				ID:    "oauth",
				Type:  authflow.TypeDevicePoll,
				Label: "华为云浏览器登录",
				Description: "打开华为云授权页完成登录，插件在服务端轮询授权码并自动换取凭据" +
					"（PKCE + DPoP，无需本机监听端口）。",
				Region:  cfg.Region,
				Default: true,
			},
		},
		Note: "授权码 10 分钟内有效；登录窗口与本插件无需同机（state 轮询范式）。",
	}
}

func (d *Daemon) authBegin(p Raw) (Raw, *Err) {
	var req authflow.BeginRequest
	_ = json.Unmarshal(p, &req)
	cfg := mergeOne(d.loadConfig(), parseConfig(p))
	o := d.loginOptions(cfg)
	f, err := oa.PrepareFlow(o)
	if err != nil {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "发起登录失败: %s", oa.AsError(err, errkind.Auth).Msg)
	}
	f.Base = cfg.BaseURL // 覆盖要跟着流程走（status 进程重建 LoginOptions）
	f.Region = cfg.RegionOf()
	if err := d.flows.Save(f); err != nil {
		return nil, errf(errkind.AccountFault, errkind.ScopeAccount, "写流程文件失败: %v", err)
	}
	return mustJSON(authflow.BeginResult{
		FlowID:     f.ID,
		Type:       authflow.TypeDevicePoll,
		Method:     "oauth",
		AuthURL:    f.AuthURL,
		State:      string(authflow.StateWaitingUser),
		Prompt:     "请在浏览器中打开授权页并登录华为云账号（10 分钟内有效）",
		ExpiresAt:  time.Now().Add(oa.LoginTTL).Format(time.RFC3339),
		NextPollMS: int(oa.PollInterval / time.Millisecond),
	}), nil
}

// authStatus 总是返回 StatusResult（错误以 Error 字段承载，Go error 为 nil）。
// 每次调用 = 推进一步（一次上游轮询），状态落盘跨进程续接（W3-20）。
func (d *Daemon) authStatus(p Raw) (Raw, *Err) {
	var req authflow.StatusRequest
	_ = json.Unmarshal(p, &req)
	if req.FlowID == "" {
		return mustJSON(authflow.StatusResult{
			State: authflow.StateFailed,
			Hint:  "缺少 flow_id",
			Error: &authflow.Error{Kind: string(errkind.BadParams), Message: "缺少 flow_id"},
		}), nil
	}
	d.flows.GC() // fail-open：顺手清理过期流程

	f, lerr := d.flows.Load(req.FlowID)
	if lerr != nil {
		if os.IsNotExist(lerr) {
			return mustJSON(authflow.StatusResult{
				State: authflow.StateExpired,
				Hint:  oa.ErrFlowNotFound.Error(),
				Error: &authflow.Error{Kind: string(errkind.NotFound), Message: oa.ErrFlowNotFound.Error()},
			}), nil
		}
		return mustJSON(authflow.StatusResult{
			State: authflow.StateFailed,
			Hint:  lerr.Error(),
			Error: &authflow.Error{Kind: string(errkind.AccountFault), Message: lerr.Error()},
		}), nil
	}
	if !authflow.State(oaStateOf(f.Status)).Terminal() {
		cfg := oa.Config{BaseURL: f.Base, Region: f.Region}
		f, lerr = oa.Advance(d.loginOptions(cfg), d.flows, d.store, req.FlowID)
		if lerr != nil && Log != nil {
			Log.Errorf("登录轮询推进失败 flow=%s: %v", req.FlowID, lerr)
		}
	}
	res := authflow.StatusResult{
		State:      oaStateOf(f.Status),
		Hint:       f.Error,
		NextPollMS: int(oa.PollInterval / time.Millisecond),
	}
	if authflow.State(f.Status).Terminal() {
		res.NextPollMS = 0
	}
	if f.Status == oa.FlowSuccess {
		res.Hint = "登录成功"
		ac := &authflow.Account{
			UID:       f.UID,
			Nickname:  f.Nickname,
			ChannelID: PluginID,
			Region:    f.Region,
			AuthFile:  f.AuthFile,
			LoginKind: string(authflow.TypeDevicePoll),
		}
		if a, err := d.store.Load(f.AuthFile); err == nil {
			ac.ExpiresAt = a.ExpiresAtText()
			if bal, _, err := d.client(oa.Config{BaseURL: f.Base}).UserResourceDetail(a); err == nil {
				ac.Credits = f64p(float64(bal))
				ac.Unit = "credits"
			}
		}
		res.Account = ac
	}
	if f.Status == oa.FlowFailed && res.Hint != "" {
		res.Error = &authflow.Error{Kind: string(errkind.Auth), Message: res.Hint}
	}
	return mustJSON(res), nil
}

// oaStateOf 把 oa 流程状态映射到 authflow.State。
func oaStateOf(s string) authflow.State {
	switch s {
	case oa.FlowStarting:
		return authflow.StatePending
	case oa.FlowWaitingUser:
		return authflow.StateWaitingUser
	case oa.FlowSuccess:
		return authflow.StateSuccess
	case oa.FlowFailed:
		return authflow.StateFailed
	case oa.FlowExpired:
		return authflow.StateExpired
	case oa.FlowCancelled:
		return authflow.StateCancelled
	}
	return authflow.StatePending
}

func f64p(v float64) *float64 { return &v }

// authFinish 兜底：device_poll 本不需要，但支持粘贴回调 URL / 授权码
// （与自动轮询走**同一条** finishFlow 兑换路径，R101 语义）。
func (d *Daemon) authFinish(p Raw) (Raw, *Err) {
	var req authflow.FinishRequest
	_ = json.Unmarshal(p, &req)
	if req.FlowID == "" {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "缺少 flow_id")
	}
	f, lerr := d.flows.Load(req.FlowID)
	if lerr != nil {
		return nil, errf(errkind.NotFound, errkind.ScopeAccount, "%s", oa.ErrFlowNotFound.Error())
	}
	cfg := oa.Config{BaseURL: f.Base, Region: f.Region}
	o := d.loginOptions(cfg)
	var nf *oa.LoginFlow
	if cb := strings.TrimSpace(req.CallbackURL); cb != "" {
		nf, lerr = oa.FinishWithCallbackURL(o, d.flows, d.store, req.FlowID, cb)
	} else if code, ok := req.Values["code"]; ok {
		nf, lerr = oa.FinishWithCode(o, d.flows, d.store, req.FlowID, code)
	} else {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "缺少 callback_url 或 values.code")
	}
	if lerr != nil {
		e := oa.AsError(lerr, errkind.Auth)
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "兑换授权码失败: %s", e.Msg)
	}
	if nf.Status != oa.FlowSuccess {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "登录未完成: %s", nf.Error)
	}
	return mustJSON(map[string]any{"ok": true, "uid": nf.UID, "auth_file": nf.AuthFile}), nil
}

// ---------- 账号 ----------

func (d *Daemon) accountsList() (Raw, *Err) {
	list, _ := d.store.List()
	out := make([]meta.AccountInfo, 0, len(list))
	for _, a := range list {
		uid := a.UID
		if uid == "" {
			uid = a.Name()
		}
		status := "ok"
		if a.Expired() {
			status = "expired"
		}
		out = append(out, meta.AccountInfo{
			UID:       uid,
			Nickname:  a.DisplayName(),
			Status:    status,
			LoginKind: string(authflow.TypeDevicePoll),
			ExpiresAt: a.ExpiresAtText(),
			ChannelID: PluginID,
			Region:    a.RegionOf(),
			Prefixes:  []string{oa.AuthPrefix},
			AuthFile:  a.Name(),
		})
	}
	return mustJSON(map[string]any{"accounts": out}), nil
}

func (d *Daemon) resourceDetail(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := mergeOne(d.loadConfig(), parseConfig(p))
	a, aerr := d.pickAuth(cfg, uidOf(p))
	if aerr != nil {
		return nil, errf(aerr.Kind, scopeOfKind(aerr.Kind), "%s", aerr.Msg)
	}
	balance, items, err := d.client(cfg).UserResourceDetail(a)
	if err != nil {
		e := oa.AsError(err, errkind.Server)
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "获取资源失败: %s", e.Msg)
	}
	if items == nil {
		items = []meta.ResourceItem{}
	}
	_ = balance
	// 契约（W3-17 / docs/WW3_FRONTEND_API.md §3.4）：额度明细返回**裸数组**，
	// 前端直接 map 渲染；余额由 accounts.list / credits.get 承载。
	return mustJSON(items), nil
}

func (d *Daemon) accountRefresh(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := mergeOne(d.loadConfig(), parseConfig(p))
	a, aerr := d.pickAuth(cfg, uidOf(p))
	if aerr != nil {
		return nil, errf(aerr.Kind, scopeOfKind(aerr.Kind), "%s", aerr.Msg)
	}
	if strings.TrimSpace(a.RefreshTokenValue()) == "" {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "凭据缺少 refresh_token，无法刷新（请重新登录）")
	}
	c := d.client(cfg)
	if err := c.RefreshToken(a); err != nil {
		e := oa.AsError(err, errkind.SessionDead)
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "刷新凭据失败: %s", e.Msg)
	}
	if _, err := d.store.Save(a); err != nil && Log != nil {
		Log.Errorf("保存刷新后的凭据失败: %v", err)
	}
	msg := "已刷新临时凭据"
	if bal, _, err := c.UserResourceDetail(a); err == nil {
		msg = fmt.Sprintf("已刷新，剩余 %d 积分", bal)
	}
	return mustJSON(map[string]any{"ok": true, "message": msg}), nil
}

func (d *Daemon) accountCheckin(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := mergeOne(d.loadConfig(), parseConfig(p))
	uid := uidOf(p)
	list, _ := d.store.List()
	var targets []*oa.Auth
	for _, a := range list {
		if uid != "" && a.Name() != uid && a.UID != uid {
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "该渠道尚未登录，请先在面板完成登录")
	}
	var msgs []string
	failed := 0
	for _, a := range targets {
		c := d.client(cfg)
		if strings.TrimSpace(a.RefreshTokenValue()) != "" {
			// 临时凭据过期先续期（签到走 V11 签名，需要新鲜 AK/SK）。
			if err := c.RefreshToken(a); err == nil {
				if _, serr := d.store.Save(a); serr != nil && Log != nil {
					Log.Errorf("签到前写回凭据失败: %v", serr)
				}
			}
		}
		res, err := c.DailyCheckin(a)
		if err != nil {
			failed++
			if res != nil && res.Msg != "" {
				msgs = append(msgs, res.Msg)
			} else {
				msgs = append(msgs, oa.AsError(err, errkind.Server).Msg)
			}
			continue
		}
		if res != nil && res.Msg != "" {
			msgs = append(msgs, res.Msg)
		}
	}
	if failed == len(targets) {
		return nil, errf(errkind.Client, errkind.ScopeAccount, "签到失败: %s", strings.Join(msgs, "; "))
	}
	return mustJSON(map[string]any{"ok": true, "message": strings.Join(msgs, "; ")}), nil
}

// ---------- 模型 / 积分 / 统计 ----------

func (d *Daemon) modelsList(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := mergeOne(d.loadConfig(), parseConfig(p))
	a, aerr := d.pickAuth(cfg, "")
	if aerr != nil {
		return mustJSON(map[string]any{"models": prefixModels(oa.StaticModels())}), nil
	}
	ms, err := d.client(cfg).FetchModels(a)
	if err != nil || len(ms) == 0 {
		ms = oa.StaticModels()
	}
	return mustJSON(map[string]any{"models": prefixModels(ms)}), nil
}

func prefixModels(ms []meta.ModelInfo) []meta.ModelInfo {
	out := make([]meta.ModelInfo, 0, len(ms))
	for _, m := range ms {
		m.ID = oa.PrefixModel(m.ID)
		out = append(out, m)
	}
	return out
}

func (d *Daemon) creditsGet(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := mergeOne(d.loadConfig(), parseConfig(p))
	a, aerr := d.pickAuth(cfg, uidOf(p))
	if aerr != nil {
		return mustJSON(map[string]any{"balance": nil, "items": []meta.ResourceItem{}}), nil
	}
	balance, items, err := d.client(cfg).UserResourceDetail(a)
	if err != nil {
		return mustJSON(map[string]any{"balance": nil, "items": []meta.ResourceItem{}}), nil
	}
	if items == nil {
		items = []meta.ResourceItem{}
	}
	return mustJSON(map[string]any{"balance": balance, "items": items, "unit": "credits"}), nil
}

func (d *Daemon) statsGet(p Raw) (Raw, *Err) {
	var q struct {
		Days int `json:"days"`
	}
	_ = json.Unmarshal(p, &q)
	days := q.Days
	if days <= 0 {
		days = 7
	}
	if d.stat == nil {
		return mustJSON(stat.Summary{Days: []stat.Day{}}), nil
	}
	return mustJSON(stat.Summarize(d.stat.Query(days))), nil
}

// ---------- 账号解析 ----------

// pickAuth 按 uid / cfg.Auth / 列表顺序选取凭据（优先未过期）。
// 注意：officeace 的对话凭据（网关 Basic）不过期，这里不做自动续期——
// 控制面方法（积分/签到）内部会用 ensureCredential 按需续期。
func (d *Daemon) pickAuth(cfg oa.Config, uid string) (*oa.Auth, *oa.Error) {
	if uid == "" {
		uid = cfg.Auth
	}
	if uid != "" {
		if a, err := d.store.Load(uid); err == nil {
			return a, nil
		}
		if a, err := d.store.FindByUID(uid); err == nil {
			return a, nil
		}
		return nil, &oa.Error{Kind: errkind.Auth, Msg: fmt.Sprintf("未找到账号 %s，请先登录", uid)}
	}
	list, _ := d.store.List()
	var pick *oa.Auth
	for _, a := range list {
		if !a.Expired() {
			pick = a
			break
		}
	}
	if pick == nil && len(list) > 0 {
		pick = list[0]
	}
	if pick == nil {
		return nil, &oa.Error{Kind: errkind.Auth, Msg: "该渠道尚未登录，请先在面板完成登录"}
	}
	return pick, nil
}

// client 构造按配置定制的上游客户端。
func (d *Daemon) client(cfg oa.Config) *oa.Client {
	return oa.New().Configure(cfg)
}
