package oa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// Error 是带错误分类的上游错误（旧版 provider.Error 的替代）。
type Error struct {
	Kind   errkind.Kind
	Status int
	Msg    string
}

// Error 实现 error（nil 安全）。
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Msg
}

// errkindBadParams 是高频错误分类的包内简写。
var errkindBadParams = errkind.BadParams

// newErr 构造带分类的上游错误。
func newErr(kind errkind.Kind, status int, msg string) *Error {
	return &Error{Kind: kind, Status: status, Msg: msg}
}

// AsError 把任意 error 归一为 *Error。
func AsError(err error, fallback errkind.Kind) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	if errors.Is(err, context.Canceled) {
		return newErr(errkind.Cancel, 0, err.Error())
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return newErr(errkind.IdleTimeout, 0, err.Error())
	}
	return newErr(fallback, 0, err.Error())
}

// KindOf 取错误分类（非 *Error 用 fallback）。
func KindOf(err error, fallback errkind.Kind) errkind.Kind {
	if e := AsError(err, fallback); e != nil {
		return e.Kind
	}
	return fallback
}

// 上游错误体特征（全部对小写 body 匹配）。
var (
	reTooLarge      = regexp.MustCompile(`81113|exceeds the maximum size|RequestEntityTooLarge|payload too large|request body is too (large|long)`)
	reRateLimited   = regexp.MustCompile(`81111|81112|81114|0308|TooManyRequests|rate limit|too many requests|\bTPM\b`)
	reModelRejected = regexp.MustCompile(`81004|81009|Insufficient permission|Invalid model`)
	reAuthFailed    = regexp.MustCompile(`APIG\.1009|APIG\.1001|APIG\.1002|AppKey or AppSecret is invalid|invalid api key|unauthorized`)
	reBadRequest    = regexp.MustCompile(`81001|validation error|BadRequest`)
)

// classifyUpstream 把上游 HTTP 状态 + 错误体归一为错误分类。
//
// 关键判定（与旧版一致，逐条都有事故背景）：
//   - 81113（请求体过大）是**请求级**问题，不能罚账号 → Passthrough；
//   - 401/403 → **AccountFault 而不是 SessionDead**：网关 Basic 凭据本身不会过期，
//     401/403 更可能是配置错/AK-SK 被吊销/区域选错；SessionDead 会让 pool 永久
//     Disable，普通用户永远等不到自动恢复；
//   - 81001 与 400 都是参数不被接受 → BadParams（请求级，透传原文）。
func classifyUpstream(status int, body string) errkind.Kind {
	low := strings.ToLower(body)
	switch {
	case reTooLarge.MatchString(low):
		return errkind.Passthrough
	case status == 429 || reRateLimited.MatchString(low):
		return errkind.SoftRate
	case reModelRejected.MatchString(low):
		return errkind.ModelBlocked
	case status == 401 || status == 403 || reAuthFailed.MatchString(low):
		return errkind.AccountFault
	case reBadRequest.MatchString(low) || status == 400:
		return errkind.BadParams
	case status >= 500:
		return errkind.Server
	case status == 404:
		return errkind.NotFound
	case status >= 400:
		return errkind.Client
	}
	return ""
}

// statusOfPayload 为「HTTP 200 + 流内错误帧」反推一个等价状态码，
// 让分类器能按同一套规则判断（81111/81112/81113/81114/0308 → 429 等）。
func statusOfPayload(body string) int {
	low := strings.ToLower(body)
	switch {
	case strings.Contains(low, "81111"), strings.Contains(low, "81112"),
		strings.Contains(low, "81113"), strings.Contains(low, "81114"),
		strings.Contains(low, "0308"):
		return 429
	case strings.Contains(low, "apig.1009"), strings.Contains(low, "apig.1001"),
		strings.Contains(low, "apig.1002"):
		return 401
	case strings.Contains(low, "81001"):
		return 400
	}
	return 502
}

// kindOfNetErr 归类传输层错误。
func kindOfNetErr(err error) errkind.Kind {
	if err == nil {
		return errkind.Server
	}
	if errors.Is(err, context.Canceled) {
		return errkind.Cancel
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errkind.IdleTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errkind.IdleTimeout
	}
	return errkind.Conn
}

// StatusErr 把非 2xx 上游响应归一为 *Error（取 message/msg 字段做文案）。
func StatusErr(status int, body []byte) *Error {
	msg := string(body)
	var w struct {
		Message string `json:"message"`
		Msg     string `json:"msg"`
		Error   *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := jsonUnmarshal(body, &w); err == nil {
		switch {
		case w.Message != "":
			msg = w.Message
		case w.Msg != "":
			msg = w.Msg
		case w.Error != nil && w.Error.Message != "":
			msg = w.Error.Message
		}
	}
	if strings.TrimSpace(msg) == "" {
		msg = fmt.Sprintf("上游返回 HTTP %d", status)
	}
	return newErr(classifyUpstream(status, string(body)), status, msg)
}
