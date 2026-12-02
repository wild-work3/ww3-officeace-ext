package oa

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/meta"
)

// DefaultChatThrottleInterval 是对话端点默认最小间隔。
//
// 上游限 1 req/s（429 ModelArts.81101），超限会让 handler 把整个账号软冷却、
// 轮完所有账号后整条渠道 503。取 1.1s 而不是 1.0s：上游按自然秒分桶，
// 正好 1.0s 的间隔有机会把两个请求落进同一个桶。
const DefaultChatThrottleInterval = 1100 * time.Millisecond

// Client 是 officeace 上游客户端。
type Client struct {
	HTTP       *http.Client // 控制面/短请求
	StreamHTTP *http.Client // 流式对话（无总超时）

	// Base 是 base_url 覆盖（空则用凭据里的网关地址）。
	Base string
	// Proxy 是 HTTP(S) 代理。
	Proxy string
	// ChatThrottleInterval 是最小发送间隔；<0 关闭，0 用默认值。
	ChatThrottleInterval time.Duration
}

// New 构造客户端（流式请求不设总超时，靠空闲看门狗兜底）。
func New() *Client {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		ResponseHeaderTimeout: 90 * time.Second,
	}
	return &Client{
		HTTP:       &http.Client{Timeout: 120 * time.Second, Transport: tr},
		StreamHTTP: &http.Client{Transport: tr},
	}
}

// Configure 应用渠道配置（代理/超时/基址覆盖）。
func (c *Client) Configure(cfg Config) *Client {
	if cfg.Proxy != "" {
		c.Proxy = cfg.Proxy
		if pu, err := url.Parse(cfg.Proxy); err == nil && pu.Host != "" {
			if tr, ok := c.HTTP.Transport.(*http.Transport); ok {
				tr.Proxy = http.ProxyURL(pu)
			}
		}
	}
	if cfg.Timeout > 0 {
		c.HTTP.Timeout = cfg.TimeoutDur()
	}
	if cfg.BaseURL != "" {
		c.Base = trimSlash(cfg.BaseURL)
	}
	return c
}

// throttleInterval 归一最小间隔（负值 = 关闭）。
func (c *Client) throttleInterval() time.Duration {
	switch {
	case c.ChatThrottleInterval < 0:
		return 0
	case c.ChatThrottleInterval == 0:
		return DefaultChatThrottleInterval
	default:
		return c.ChatThrottleInterval
	}
}

// account 取运行期账号（应用 base_url 覆盖）。
func (c *Client) account(a *Auth) *Account {
	ac := accountFromAuth(a)
	if ac != nil && strings.TrimSpace(c.Base) != "" {
		ac.BaseURL = bareGateway(c.Base)
	}
	return ac
}

// ---- 对话数据面 ----

// ChatStream 发起一次流式对话。
//
// 返回 (响应体, 状态码, 错误响应体, error)：HTTP >= 400 时返回 nil 响应体 +
// 状态码 + 原始错误体（由调用方分类）；网络错误直接返回 error。
func (c *Client) ChatStream(ctx context.Context, a *Auth, body []byte) (io.ReadCloser, int, []byte, error) {
	ac := c.account(a)
	if ac == nil || ac.BaseURL == "" {
		return nil, 0, nil, newErr(errkind.Auth, 0, "officeace: missing base_url")
	}
	out := RewriteBody(body)
	// 限流按 base_url 共享：实测两个不同账号在同一秒各吃 429，
	// 说明限制维度是「网关 × 调用方」而不是每账号。
	throttleFor(ac.BaseURL, c.throttleInterval()).wait()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ac.ChatURL(), bytes.NewReader(out))
	if err != nil {
		return nil, 0, nil, newErr(errkind.BadParams, 0, "officeace: 构造请求失败: "+err.Error())
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("User-Agent", UserAgent)
	if ac.Authorization != "" {
		req.Header.Set("Authorization", ac.Authorization)
	}
	req, cancel := idleWithCancel(req)
	resp, err := c.StreamHTTP.Do(req)
	if err != nil {
		cancel()
		return nil, 0, nil, newErr(kindOfNetErr(err), 0, "officeace: 请求失败: "+err.Error())
	}
	if resp.StatusCode >= 400 {
		cancel()
		rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		return nil, resp.StatusCode, rb, nil
	}
	return NewIdleReader(resp.Body, 300*time.Second), http.StatusOK, nil, nil
}

// FetchModels 拉取模型目录（上游只返回 id，不声明能力）。
func (c *Client) FetchModels(a *Auth) ([]meta.ModelInfo, error) {
	ac := c.account(a)
	if ac == nil || ac.BaseURL == "" {
		return nil, newErr(errkind.Auth, 0, "officeace: missing base_url")
	}
	req, err := http.NewRequest(http.MethodGet, ac.ModelsURL(), nil)
	if err != nil {
		return nil, newErr(errkind.BadParams, 0, err.Error())
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	if ac.Authorization != "" {
		req.Header.Set("Authorization", ac.Authorization)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, newErr(kindOfNetErr(err), 0, err.Error())
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		kind := classifyUpstream(resp.StatusCode, string(rb))
		if kind == "" {
			kind = errkind.Server
		}
		return nil, newErr(kind, resp.StatusCode, "officeace: models HTTP "+strconv.Itoa(resp.StatusCode)+": "+truncate(rb, 300))
	}
	var doc struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rb, &doc); err != nil {
		return nil, newErr(errkind.Server, resp.StatusCode, "officeace: models 响应解析失败: "+err.Error())
	}
	out := make([]meta.ModelInfo, 0, len(doc.Data))
	for _, m := range doc.Data {
		if strings.TrimSpace(m.ID) == "" {
			continue
		}
		// 上游 /models 只给 id，没有能力声明：能力字段一律留零值（未知），
		// **不**臆造 SupportsTools/SupportsReasoning（R49 / ContextFromAPI）。
		out = append(out, meta.ModelInfo{ID: m.ID, Name: m.ID})
	}
	return out, nil
}
