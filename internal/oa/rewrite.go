package oa

import (
	"encoding/json"
	"strings"
)

// 出站请求体改写。每一步都有事故背景，顺序不能乱。

const (
	// tinyMaxTokens 以下的 max_tokens 视为「用户明确只要一两个 token」，原样透传。
	tinyMaxTokens = 16
	// defaultMinMax 是给推理链追加的预算。
	defaultMinMax = 1024
	// maxTokensCeil 是上游允许的最大 max_tokens。
	maxTokensCeil = 393216
)

// glm53NoThinking 是明确不支持 thinking 系参数的模型（传了会 400）。
var glm53NoThinking = map[string]bool{
	"glm-5.3":      true,
	"glm-5.3-test": true,
	"glm-5.3-zx":   true,
	"glm-5-test":   true,
}

// stripWhenUnsupported 是这些模型必须剥掉的参数。
//
// 注意**不包含** stream_options：那是 include_usage 的载体，剥掉后该模型的
// token 流水会永远是 0（记账失真）。
var stripWhenUnsupported = []string{"thinking", "enable_thinking", "reasoning_effort"}

// isReasoningModel 判断是否推理模型（已知非推理的是 qwen3-32b / qwen3-30b-a3b）。
//
// 上游把 max_tokens 当「推理链 + 正文」的总预算，推理链会把它吃干净 →
// 正文为空。所以推理模型要追加预算（与 officeace2api/src/config.mjs 对齐）。
func isReasoningModel(model string) bool {
	return !strings.HasPrefix(strings.ToLower(model), "qwen3")
}

// RewriteBody 按上游要求改写请求体；解析失败时原样返回。
func RewriteBody(body []byte) []byte {
	m := map[string]any{}
	if err := json.Unmarshal(body, &m); err != nil {
		return body
	}
	// 1) 本渠道只走流式。
	m["stream"] = true

	model, _ := m["model"].(string)
	// 2) 不支持 thinking 的模型剥掉相关参数。
	if glm53NoThinking[model] {
		for _, k := range stripWhenUnsupported {
			delete(m, k)
		}
	}
	// 3) 注入 include_usage（必须在剥离之后，保证 glm-5.3 也能拿到 usage）。
	if _, ok := m["stream_options"]; !ok {
		m["stream_options"] = map[string]any{"include_usage": true}
	}
	// 4) 推理模型追加推理预算。
	if v, ok := m["max_tokens"].(float64); ok && v >= tinyMaxTokens && isReasoningModel(model) {
		n := int64(v) + defaultMinMax
		if n > maxTokensCeil {
			n = maxTokensCeil
		}
		m["max_tokens"] = n
	}
	// 5) 温度/top_p 夹到合法区间。
	if v, ok := m["temperature"].(float64); ok {
		if v < 0 {
			v = 0
		}
		if v > 2 {
			v = 2
		}
		m["temperature"] = v
	}
	if v, ok := m["top_p"].(float64); ok {
		if v < 0 {
			v = 0
		}
		if v > 1 {
			v = 1
		}
		m["top_p"] = v
	}
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

