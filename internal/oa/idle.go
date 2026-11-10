package oa

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrIdleTimeout 是流空闲看门狗超时。
var ErrIdleTimeout = errors.New("idle timeout: 上游流空闲超时")

// NewIdleReader 给读端套一层空闲看门狗：idle 内没有新数据就关闭底层读端，
// 让阻塞的 Read 返回 ErrIdleTimeout（否则上游断流后 handler 会永久挂住）。
func NewIdleReader(rc io.ReadCloser, idle time.Duration) io.ReadCloser {
	if rc == nil {
		return nil
	}
	if idle <= 0 {
		return rc
	}
	r := &idleReader{rc: rc, idle: idle}
	r.timer = time.AfterFunc(idle, r.fire)
	return r
}

type idleReader struct {
	rc    io.ReadCloser
	idle  time.Duration
	mu    sync.Mutex
	timer *time.Timer
	fired bool
}

func (r *idleReader) fire() {
	r.mu.Lock()
	r.fired = true
	r.mu.Unlock()
	_ = r.rc.Close()
}

func (r *idleReader) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	r.mu.Lock()
	if r.fired {
		r.mu.Unlock()
		return n, ErrIdleTimeout
	}
	if n > 0 && r.timer != nil {
		r.timer.Reset(r.idle)
	}
	r.mu.Unlock()
	return n, err
}

func (r *idleReader) Close() error {
	if r.timer != nil {
		r.timer.Stop()
	}
	return r.rc.Close()
}

// idleWithCancel 给请求挂一个可取消 context（响应体由 NewIdleReader 看门狗兜底关闭）。
func idleWithCancel(req *http.Request) (*http.Request, func()) {
	ctx, cancel := context.WithCancel(req.Context())
	return req.WithContext(ctx), cancel
}

// ---- 工具 ----

// trimSlash 去掉首尾空白与尾部斜杠。
func trimSlash(u string) string {
	return strings.TrimRight(strings.TrimSpace(u), "/")
}

// firstNonEmpty 返回第一个非空串。
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// truncate 截断字符串用于错误信息（不泄露大段响应体）。
func truncate(b []byte, n int) string {
	s := string(b)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// parseISO 解析多种时间格式，返回 Unix 毫秒。
func parseISO(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000Z",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UnixMilli(), true
		}
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return normalizeSec(v) * 1000, true
	}
	return 0, false
}

// atoiSafe 宽容解析整数（失败返回 0）。
func atoiSafe(s string) int64 { return parseInt64(s) }

// atofSafe 宽容解析浮点（失败返回 0）。
func atofSafe(s string) float64 {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0
	}
	return f
}

// maxInt64 取较大值。
func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// expireLoc 是上游计费口径的时区（UTC+8）。
var expireLoc = time.FixedZone("UTC+8", 8*60*60)

// ---- 模型名回写 ----

// rewriteModelReader 把上游返回的 model 字段改写回客户端可见的渠道全名。
//
// 上游经常返回裸模型名或 "auto"，不回写会让下游把它当成另一个模型。
func rewriteModelReader(r io.Reader, model string) io.Reader {
	if strings.TrimSpace(model) == "" {
		return r
	}
	return &modelRewriter{src: bufio.NewReaderSize(r, 64*1024), model: model}
}

type modelRewriter struct {
	src     *bufio.Reader
	model   string
	pending []byte
}

func (m *modelRewriter) Read(p []byte) (int, error) {
	for len(m.pending) == 0 {
		line, err := m.src.ReadBytes('\n')
		if len(line) > 0 {
			m.pending = rewriteModelLine(line, m.model)
		}
		if err != nil {
			if len(m.pending) == 0 {
				return 0, err
			}
			break
		}
	}
	n := copy(p, m.pending)
	m.pending = m.pending[n:]
	return n, nil
}

// rewriteModelLine 在单行 SSE 里替换 "model":"..." 的值。
func rewriteModelLine(line []byte, model string) []byte {
	const needle = `"model":"`
	i := bytes.Index(line, []byte(needle))
	if i < 0 {
		return line
	}
	start := i + len(needle)
	rest := line[start:]
	j := bytes.IndexByte(rest, '"')
	if j < 0 {
		return line
	}
	out := make([]byte, 0, len(line)+len(model))
	out = append(out, line[:start]...)
	out = append(out, model...)
	out = append(out, rest[j:]...)
	return out
}
