package oa

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// 华为网关有时返回 **HTTP 200 + 流内错误帧**（如 data:{"error":{"code":"81111",...}}）。
// 通用流处理只会把这帧透传下去，handler 拿不到错误类别 → 无法分类/冷却账号（R40）。
// 本渠道自己嗅探错误帧。

// StreamError 是流内错误帧对应的错误（带状态码与原始体）。
type StreamError struct {
	Status int
	Body   string
}

func (e *StreamError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("upstream stream error (http %d): %s", e.Status, truncate([]byte(e.Body), 300))
}

// Kind 返回错误分类（core 据此决定冷却/换号）。
func (e *StreamError) Kind() errkind.Kind { return classifyUpstream(e.Status, e.Body) }

// errorSniffer 是透传读端：逐行检查是否出现顶层 error 字段。
type errorSniffer struct {
	src     io.Reader
	buf     bytes.Buffer
	line    []byte
	payload string
}

// NewErrorSniffer 包装读端；Payload 在流结束后给出捕获到的错误帧原文。
func NewErrorSniffer(r io.Reader) *errorSniffer {
	return &errorSniffer{src: r}
}

// Payload 返回捕获到的错误帧原文（空 = 未发现错误）。
func (s *errorSniffer) Payload() string { return s.payload }

func (s *errorSniffer) Read(p []byte) (int, error) {
	if s.buf.Len() > 0 {
		return s.buf.Read(p)
	}
	n, err := s.src.Read(p)
	if n > 0 {
		s.scan(p[:n])
	}
	return n, err
}

// scan 按行累积并检查错误帧（行不完整时留到下次）。
func (s *errorSniffer) scan(b []byte) {
	s.line = append(s.line, b...)
	for {
		i := bytes.IndexByte(s.line, '\n')
		if i < 0 {
			return
		}
		s.procLine(s.line[:i])
		s.line = s.line[i+1:]
	}
}

// procLine 检查单行是否为错误帧。
//
// 必须 JSON 解析后看**顶层 error 键**，不能用 strings.Contains(line,"error")：
// 模型正文里出现 "error" 字样会被误判成 StreamError → statusOfPayload 默认 502
// → ErrServer（可换号）→ handler 把健康账号冷却掉（实测踩过）。
func (s *errorSniffer) procLine(raw []byte) {
	line := strings.TrimRight(string(raw), "\r")
	payload := ""
	switch {
	case strings.HasPrefix(line, "data:"):
		payload = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
	case strings.HasPrefix(strings.TrimSpace(line), "{"):
		payload = strings.TrimSpace(line)
	default:
		return
	}
	if payload == "" || payload == "[DONE]" {
		return
	}
	m := map[string]any{}
	if err := json.Unmarshal([]byte(payload), &m); err != nil {
		return
	}
	if _, ok := m["error"]; !ok {
		return
	}
	if v, ok := m["error"]; ok && v != nil {
		s.payload = payload
	}
}
