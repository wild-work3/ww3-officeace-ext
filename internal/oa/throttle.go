package oa

import (
	"sync"
	"time"
)

// 上游限流器。
//
// 实测（2026-10-18）：ModelArts 对 officeace 对话端点限 1 req/s，超限返回
// 429 ModelArts.81101 "Too many requests, the rate limit is 1 per second."。
// 本渠道原先没有任何节流，并发一来就 429 → handler 按 ErrSoftRate 把**整个账号**
// 软冷却 → 轮完全部账号 → 整条渠道 503 no_healthy_account（「整条渠道一抖就没」）。
//
// 限流维度证据：两个**不同账号**在同一秒各自吃到 429（日志 03:47:10 与 03:47:11、
// 13:29:58 与 13:29:59），而三个凭据共用同一个 base_url ⇒ 限制是
// 「网关 × 调用方」而不是「每账号」，因此限流器必须按 base_url 共享
// （按账号各建一个仍然会合计 3 req/s）。
//
// 实现是最小间隔串行化而不是令牌桶：对「1 req/s、桶容量 1」的约束两者等价，逻辑更少。

// upstreamRateLimiter 是单槽最小间隔限流器。
type upstreamRateLimiter struct {
	interval time.Duration
	mu       sync.Mutex
	next     time.Time
}

var (
	throttleMu sync.Mutex
	// throttles 是进程级共享表（刻意如此：网关限流是上游全局属性，
	// 不能因为 Client 被重新构造就重置）。
	throttles = map[string]*upstreamRateLimiter{}
)

// throttleFor 取（必要时新建）某个 base_url 的限流器；interval 变化时重建。
func throttleFor(baseURL string, interval time.Duration) *upstreamRateLimiter {
	throttleMu.Lock()
	defer throttleMu.Unlock()
	if l, ok := throttles[baseURL]; ok && l.interval == interval {
		return l
	}
	l := &upstreamRateLimiter{interval: interval}
	throttles[baseURL] = l
	return l
}

// wait 预约一个发送槽位并睡到该时刻，返回实际等待时长。
func (l *upstreamRateLimiter) wait() time.Duration {
	if l == nil || l.interval <= 0 {
		return 0
	}
	l.mu.Lock()
	now := time.Now()
	slot := l.next
	if slot.Before(now) {
		slot = now
	}
	l.next = slot.Add(l.interval)
	l.mu.Unlock()
	d := slot.Sub(now)
	if d > 0 {
		time.Sleep(d)
		return d
	}
	return 0
}
