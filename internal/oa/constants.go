// Package oa 实现 OfficeAce（华为云 AgentArts 桌面端）渠道的上游协议适配。
//
// 上游有两层完全不同的东西，混淆会直接 404/403：
//
//	模型数据面   {gateway}/v2/chat/completions、{gateway}/v2/models
//	            鉴权 = Authorization: Basic base64(AK:SK)（网关凭据，不过期）
//	订阅控制面   {gateway}/v1/subscription、/v1/subscription/bonus/claim
//	            鉴权 = V11-HMAC-SHA256 签名（临时 AK/SK + security_token）
//	云控制面     {agentarts}/v1/claw/*（登录、权限校验）
//	            鉴权 = SDK-HMAC-SHA256 签名（V4）
//
// 因此 Account.BaseURL 必须存**裸网关地址（不带 /v2）**，两条端点族各自拼自己的前缀。
package oa

import (
	"strings"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// 渠道常量。
const (
	// ChannelName 是渠道 ID，同时也是模型名前缀。
	ChannelName = "officeace"
	// AuthPrefix 是凭据文件名前缀：<data>/auths/officeace-<uid>.json。
	AuthPrefix = "officeace"
	// DefaultRegion 是默认区域。
	DefaultRegion = "cn-southwest-2"
	// DefaultModel 是面板默认选中的模型。
	DefaultModel = "glm-5.3"
	// UserAgent 是上游请求标识。
	UserAgent = "WildWork/1.0 (officeace)"
)

// 生产上游地址（**禁止**在真实环境里改写）。
const (
	productionAgentartsBase = "https://agentarts.cn-southwest-2.myhuaweicloud.com"
	productionStsTokenURL   = "https://sts.cn-north-4.myhuaweicloud.com/v1/oauth2/tokens"
	productionAuthBase      = "https://auth.huaweicloud.com"
	// defaultGateway 是权限校验拿不到地址时的兜底网关。
	defaultGateway = "https://modelgw-0004.officeace.cn-southwest-2.huaweicloud-agentarts.com"
)

// 这三个是 var 而不是 const **只为可测**：登录链（state → code → STS → validate）
// 必须能在 httptest 假上游上端到端回归，否则「新增账号不成功」只能靠真华为账号复现，
// 会消耗真实 state/token 并触发风控（AGENTS.md §0.1）。生产代码路径**从不**改写它们，
// 只有 *_test.go 会临时替换。
var (
	agentartsBase = productionAgentartsBase
	stsTokenURL   = productionStsTokenURL
	authBaseURL   = productionAuthBase
)

// TrimModel 去掉模型 ID 的第一段前缀（officeace/glm-5.3 → glm-5.3）。
// 只剥**第一段**：上游 ID 自身可能带斜杠（LastIndex 会误伤，W3-24 同款问题）。
func TrimModel(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "/"); i >= 0 {
		return strings.TrimSpace(s[i+1:])
	}
	return s
}

// PrefixModel 给模型 ID 补上渠道前缀（幂等）。
func PrefixModel(id string) string {
	if id == "" {
		return id
	}
	if strings.HasPrefix(id, ChannelName+"/") {
		return id
	}
	return ChannelName + "/" + id
}

// HasPrefix 判断模型 ID 是否属于本渠道（无前缀视为属于本渠道）。
func HasPrefix(model string) bool {
	m := strings.TrimSpace(model)
	if m == "" {
		return true
	}
	i := strings.Index(m, "/")
	if i < 0 {
		return true
	}
	return m[:i] == ChannelName
}

// foreignPrefixes 是其它 ww3 渠道的模型命名空间前缀。
//
// 为什么需要这张表而不是「任何非 officeace 前缀都拒绝」：core 渠道路由①级命中
// （渠道 ID == 前缀）时会剥掉前缀下发**裸名**（W3-24），且上游自身模型 ID 可能带斜杠，
// 首段并不是渠道名；只认带前缀形态会把全渠道模型误杀（本批 4 个插件刚踩过的坑）。
var foreignPrefixes = map[string]bool{
	"oczen": true, "cline": true, "raccoon": true, "workbuddy": true,
	"workbuddyai": true, "qoder": true, "qwenwork": true, "traework": true,
	"glm": true, "minimax": true, "loomy": true, "monkeycode": true,
	"lobsterai": true, "zcode": true, "gemini": true, "codearts": true,
	"kilo": true, "custom-api": true,
}

// UpstreamModel 剥掉本渠道前缀并校验归属，返回真正发给上游的模型 ID。
//
// 三种接受形态：
//   - "officeace/glm-5.3"：剥前缀 → "glm-5.3"；
//   - "glm-5.3"（裸名，core ①级命中剥前缀后下发，W3-24）：原样透传；
//   - "deepseek-ai/x"（首段不是任何渠道命名空间）：视为上游自身命名空间，原样透传。
//
// 只有首段命中**其它渠道**命名空间才拒绝（errkind.ModelBlocked）。
func UpstreamModel(full string) (string, error) {
	m := strings.TrimSpace(full)
	if m == "" {
		return "", newErr(errkindBadParams, 0, "请求缺 model 字段")
	}
	i := strings.Index(m, "/")
	if i < 0 {
		return m, nil // 裸名：core 已剥前缀或 CLI 直调
	}
	pfx := m[:i]
	if pfx == ChannelName {
		m = strings.TrimSpace(m[i+1:])
		if m == "" {
			return "", newErr(errkindBadParams, 0, "模型名为空")
		}
		return m, nil
	}
	if foreignPrefixes[pfx] {
		return "", newErr(errkind.ModelBlocked, 0,
			"模型 "+full+" 属于 "+pfx+" 命名空间，不属于本渠道（"+ChannelName+"）")
	}
	return m, nil
}
