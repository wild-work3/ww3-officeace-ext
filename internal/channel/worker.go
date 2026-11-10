package channel

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"wild-work3/officeace-ext/internal/protocol/stat"

	"wild-work3/officeace-ext/internal/oa"
	"wild-work3/officeace-ext/internal/protocol/chat"
	"wild-work3/officeace-ext/internal/protocol/errkind"
	"wild-work3/officeace-ext/internal/protocol/plugin"
)

// emitError 标记「发给 core 失败」（与上游错误区分开 → Conn）。
type emitError struct{ err error }

func (e *emitError) Error() string { return e.err.Error() }
func (e *emitError) Unwrap() error { return e.err }

// generate 是会话面唯一入口（chat.generate，流式）。
//
// 顺序契约（port_spec §5.4）：
//  1. unmarshal → channel_config + mergeConfig（请求内嵌覆盖外层）
//  2. 模型归属校验（W3-24：officeace/x 与裸名 x 都接受，只拒外渠道命名空间）
//  3. 选凭据 → 构造上游请求体（RewriteBody 在 ChatStream 内做）
//  4. ChatStream；rc==nil（连接没建立）必须先于任何 emit 判定（陷阱21）
//  5. ParseStream 消费 SSE → emit text.delta / reasoning.delta / tool_call.delta
//  6. finish 空补 stop → emit finish_reason → usage → completed
//  7. 统计落盘 → 返回 usage JSON
func (d *Daemon) generate(ctx context.Context, raw Raw, emit plugin.Emit) (Raw, *Err) {
	var req chat.GenerateRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "解析请求失败: %v", err)
	}
	cfg := mergeConfig(d.loadConfig(), req)

	model, uerr := oa.UpstreamModel(req.Model)
	if uerr != nil {
		return nil, errf(errkind.ModelBlocked, errkind.ScopeModel, "%s", uerr.Error())
	}
	if model == "" {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "缺少 model")
	}

	a, aerr := d.pickAuth(cfg, req.AccountUID)
	if aerr != nil {
		return nil, errf(aerr.Kind, scopeOfKind(aerr.Kind), "%s", aerr.Msg)
	}

	body, berr := buildUpstreamBody(raw, model, req)
	if berr != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "%s", berr.Error())
	}

	ac := d.client(cfg)
	start := time.Now()
	rc, status, rb, cerr := ac.ChatStream(ctx, a, body)
	// 陷阱21：rc==nil 时连接根本没建立——必须先于任何 emit 判定，否则前端会
	// 先收到 completed 再收到 error。
	if cerr != nil {
		e := oa.AsError(cerr, errkind.Server)
		d.recordChat(&req, model, a, e.Kind, false, 0, 0, 0, 0, false, time.Since(start))
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "%s", e.Msg)
	}
	if rc == nil {
		e := oa.StatusErr(status, rb)
		d.recordChat(&req, model, a, e.Kind, false, 0, 0, 0, 0, false, time.Since(start))
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "%s", e.Msg)
	}
	defer rc.Close()

	// W3-22：emit 失败必须终止上游读取（ParseStream 会把 emit 错误原样返回）。
	wrapped := func(event string, payload any) error {
		if err := emit(event, payload); err != nil {
			return &emitError{err: err}
		}
		return nil
	}
	usage, finish, perr := oa.ParseStream(rc, wrapped, model)

	var ee *emitError
	switch {
	case perr == nil:
		// 正常结束。
	case ctx.Err() != nil && oa.KindOf(perr, errkind.Conn) == errkind.Cancel:
		p, cpt, tot, ca, caOK := us(usage)
		d.recordChat(&req, model, a, errkind.Cancel, false, p, cpt, tot, ca, caOK, time.Since(start))
		return nil, errf(errkind.Cancel, errkind.ScopeRequest, "会话已取消")
	default:
		kind := oa.KindOf(perr, errkind.Server)
		if asEmit(perr) {
			kind = errkind.Conn
		}
		p, cpt, tot, ca, caOK := us(usage)
		d.recordChat(&req, model, a, kind, false, p, cpt, tot, ca, caOK, time.Since(start))
		msg := perr.Error()
		if kind == errkind.Conn {
			msg = "发送事件到 core 失败: " + msg
		}
		return nil, errf(kind, scopeOfKind(kind), "%s", msg)
	}
	_ = ee

	if strings.TrimSpace(finish) == "" {
		finish = "stop" // 上游断了但没给 finish_reason：补 stop（W3-23）
	}
	if err := emit("finish_reason", map[string]any{"reason": finish}); err != nil {
		return nil, errf(errkind.Conn, errkind.ScopeRequest, "发送 finish_reason 失败: %v", err)
	}
	if usage != nil {
		if err := emit("usage", usage); err != nil {
			return nil, errf(errkind.Conn, errkind.ScopeRequest, "发送 usage 失败: %v", err)
		}
	}
	if err := emit("completed", map[string]any{}); err != nil {
		return nil, errf(errkind.Conn, errkind.ScopeRequest, "发送 completed 失败: %v", err)
	}

	p, cpt, tot, ca, caOK := us(usage)
	d.recordChat(&req, model, a, "", true, p, cpt, tot, ca, caOK, time.Since(start))
	out := map[string]any{}
	if usage != nil {
		b, _ := json.Marshal(usage)
		_ = json.Unmarshal(b, &out)
	}
	return mustJSON(out), nil
}

// asEmit 判断错误是否为 emit 失败。
func asEmit(err error) bool {
	var e *emitError
	for err != nil {
		if x, ok := err.(*emitError); ok {
			e = x
			break
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return e != nil
}

// us 提取统计用 token 数（nil → 全 0）。
//
// cachedOK 必须是**上游是否上报过该维度**，不能用「cached > 0」判定：
// 上游明确回「本轮零命中」时 cached=0 也是有效实报，按值判定会把它记成
// 「未上报」，面板显示「—」而不是 0%（W3-34 缺失 ≠ 0）。
func us(u *chat.Usage) (prompt, completion, total, cachedN int64, cachedOK bool) {
	if u == nil {
		return 0, 0, 0, 0, false
	}
	if u.Cache != nil {
		cachedN, cachedOK = int64(u.Cache.Cached), u.Cache.CachedReported
	}
	return int64(u.PromptTokens), int64(u.CompletionTokens), int64(u.TotalTokens), cachedN, cachedOK
}

// tokenStat：0 视为「上游未上报」→ -1（W3-9）。
func tokenStat(n int64) int {
	if n == 0 {
		return -1
	}
	return int(n)
}

// recordChat 落统计（全 0 token 记 -1 表示「未上报」，W3-9）。
func (d *Daemon) recordChat(req *chat.GenerateRequest, model string, a *oa.Auth, kind errkind.Kind, ok bool,
	prompt, completion, total, cached int64, cachedOK bool, dur time.Duration) {
	rec := stat.Record{
		Kind: "chat", Channel: PluginID, Region: a.RegionOf(),
		Model: model, TimeMs: int(dur.Milliseconds()),
		PromptTokens: tokenStat(prompt), CompletionTokens: tokenStat(completion),
		TotalTokens: tokenStat(total), CachedTokens: tokenStat(cached),
		CachedReported: cachedOK,
		OK:             ok,
	}
	if kind != "" {
		rec.ErrKind = string(kind)
	}
	if a.UID != "" {
		rec.Account = a.UID
	} else {
		rec.Account = a.Name()
	}
	_ = req
	if Log != nil && !ok {
		Log.Errorf("chat 失败 model=%s account=%s kind=%s dur=%s", model, rec.Account, rec.ErrKind, dur)
	}
	d.stat.Append(rec)
}

// buildUpstreamBody 从 chat.generate 参数构造上游请求体：
// 展开覆盖字段、删掉 IPC 专用键、写上游模型名（RewriteBody 在 ChatStream 里做）。
func buildUpstreamBody(raw Raw, model string, req chat.GenerateRequest) ([]byte, error) {
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	// 展开 extra（core 侧的透传口袋）。
	if len(req.Extra) > 0 {
		var ex map[string]any
		if err := json.Unmarshal(req.Extra, &ex); err == nil {
			for k, v := range ex {
				if _, exists := m[k]; !exists {
					m[k] = v
				}
			}
		}
	}
	delete(m, "channel_config")
	delete(m, "account_uid")
	delete(m, "conversation_id")
	m["model"] = model
	return json.Marshal(m)
}
