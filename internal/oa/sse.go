package oa

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"wild-work3/officeace-ext/internal/protocol/chat"
	"wild-work3/officeace-ext/internal/protocol/errkind"
)

// Emitter 推送一个增量事件。
type Emitter func(event string, payload any) error

// ParseStream 解析 OpenAI 风格 SSE，把增量事件推给 emit，返回 (usage, finish_reason)。
//
// finish_reason / usage / completed 三个终结事件**不在这里发**，由调用方统一发，
// 这样两条路径（正常结束 / 异常结束）的事件顺序一致。
func ParseStream(r io.Reader, emit Emitter, model string) (*chat.Usage, string, error) {
	var usage *chat.Usage
	finish := ""
	sawDone := false

	// 回填 model：上游常返回裸模型名或 "auto"，改写成客户端请求名（同旧版 Stream）。
	if model != "" {
		r = rewriteModelReader(r, model)
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ":") {
			continue // 心跳/注释
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		if payload == "[DONE]" {
			sawDone = true
			break
		}
		var ch sseChunk
		if err := json.Unmarshal([]byte(payload), &ch); err != nil {
			continue // 非 JSON 心跳/噪声
		}
		// 流内错误帧（HTTP 200 + error）：必须报错，否则 handler 以为成功。
		if ch.Error != nil && ch.Error.Message != "" {
			status := ch.Error.StatusCode()
			return usage, finish, newErr(classifyUpstream(status, ch.Error.Message), status, ch.Error.Message)
		}
		if len(ch.Usage) > 0 {
			var raw map[string]any
			if json.Unmarshal(ch.Usage, &raw) == nil && len(raw) > 0 {
				usage = usageOf(raw)
			}
		}
		for _, c := range ch.Choices {
			if txt := reasoningTextOf(c.Delta.ReasoningContent, c.Delta.Reasoning, c.Delta.ReasoningDetails); txt != "" {
				if err := emit("reasoning.delta", map[string]any{"content": txt}); err != nil {
					return usage, finish, err
				}
			}
			if c.Delta.Content != "" {
				if err := emit("text.delta", map[string]any{"content": c.Delta.Content}); err != nil {
					return usage, finish, err
				}
			}
			for _, tc := range c.Delta.ToolCalls {
				fields := map[string]any{"index": float64(tc.Index)}
				if tc.ID != "" {
					fields["id"] = tc.ID
				}
				if tc.Type != "" {
					fields["type"] = tc.Type
				}
				if tc.Function.Name != "" {
					fields["name"] = tc.Function.Name
				}
				if tc.Function.Arguments != "" {
					fields["arguments_fragment"] = tc.Function.Arguments
				}
				if err := emit("tool_call.delta", fields); err != nil {
					return usage, finish, err
				}
			}
			if c.FinishReason != "" {
				finish = c.FinishReason
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, ErrIdleTimeout) {
			return usage, finish, newErr(errkind.IdleTimeout, 0, "上游流空闲超时（无数据）")
		}
		return usage, finish, newErr(errkind.Truncated, 0, "流读取中断: "+err.Error())
	}
	_ = sawDone
	return usage, finish, nil
}

// ---- SSE 结构 ----

type sseChunk struct {
	Error   *sseError   `json:"error"`
	Choices []sseChoice `json:"choices"`
	// Usage 保留原始对象（不解析成结构体）：缓存计量藏在 prompt_tokens_details /
	// cache_read_input_tokens / cache_creation_input_tokens 等**渠道族各异**的键里，
	// 用结构体接收未知键会被静默丢弃（面板缓存利用率恒为「—」）。
	Usage json.RawMessage `json:"usage"`
}

type sseError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    any    `json:"code"`
	Status  int    `json:"status"`
}

// StatusCode 取状态码（优先 status 字段，其次数字型 code）。
func (e *sseError) StatusCode() int {
	if e == nil {
		return 0
	}
	if e.Status > 0 {
		return e.Status
	}
	if n, ok := e.Code.(float64); ok && n > 0 {
		return int(n)
	}
	if s, ok := e.Code.(string); ok {
		if v := parseInt64(s); v > 0 {
			return int(v)
		}
	}
	// 无状态码时按错误体特征反推（81111 → 429 等）。
	return statusOfPayload(e.Message)
}

type sseChoice struct {
	Delta        sseDelta `json:"delta"`
	FinishReason string   `json:"finish_reason"`
}

type sseDelta struct {
	Content          string          `json:"content"`
	ReasoningContent string          `json:"reasoning_content"`
	Reasoning        string          `json:"reasoning"`
	ReasoningDetails []reasoningItem `json:"reasoning_details"` // OpenRouter 式结构化思考块
	ToolCalls        []sseTool       `json:"tool_calls"`
}

// reasoningItem 是 reasoning_details 数组条目：type=reasoning.text 带全文，type=reasoning.summary 带摘要。
type reasoningItem struct {
	Type    string `json:"type"`
	Text    string `json:"text"`
	Summary string `json:"summary"`
}

// reasoningTextOf：reasoning_content > reasoning > reasoning_details（text 全文优先于 summary 摘要，旧版 D-口径）。
func reasoningTextOf(rc, r string, details []reasoningItem) string {
	if rc != "" {
		return rc
	}
	if r != "" {
		return r
	}
	var full, summary strings.Builder
	for _, it := range details {
		switch it.Type {
		case "reasoning.text":
			full.WriteString(it.Text)
		case "reasoning.summary":
			summary.WriteString(it.Summary)
		}
	}
	if full.Len() > 0 {
		return full.String()
	}
	return summary.String()
}

type sseTool struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// usageOf 把上游原始 usage 对象转成协议用量（W3-34 统一口径）。
//
// 上游是 OpenAI 兼容形态，但**缓存字段渠道族各异**（prompt_tokens_details.cached_tokens /
// cache_read_input_tokens / cache_creation_input_tokens…），取数统一走 chat.CacheFromMap，
// 与 main/protocol 的优先级逐条一致。三维 token 带 reported 标记：值来自上游同一对象，
// 明确 0 也是有效实报（区分「上游说 0」与「上游没说」）。
func usageOf(raw map[string]any) *chat.Usage {
	u := &chat.Usage{
		PromptTokens:     usageInt(raw["prompt_tokens"]),
		CompletionTokens: usageInt(raw["completion_tokens"]),
		TotalTokens:      usageInt(raw["total_tokens"]),
	}
	// 上游没给 total 时本地相加——那是推导值，不能标成实报（W3-34）。
	derived := u.TotalTokens == 0 && (u.PromptTokens > 0 || u.CompletionTokens > 0)
	if derived {
		u.TotalTokens = u.PromptTokens + u.CompletionTokens
	}
	u.Cache = chat.CacheFromMap(raw)
	u.MarkReported()
	if derived {
		u.TotalReported = false
	}
	return u
}

// usageInt 取数值字段（JSON 数字统一是 float64）；缺失/非数值按 0。
func usageInt(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return int(n)
		}
	}
	return 0
}
