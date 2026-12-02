package oa

import (
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/meta"
)

// 订阅/配额/签到（网关控制面，V11 签名，**不带 /v2**）。
//
// 注意：查配额失败**必须**返回错误而不是 (0,nil)——否则上层会把「查询失败」
// 当成「余额为零」，给所有凭据写假的 expire 事件、污染账本 diff（R17），
// 并把账号排到池子最底下。

const (
	// oauthClientID 是华为云授权码流程的 client_id。
	oauthClientID = "pdp5_for_agentarts"
	// pointsAttrCode 是积分 SKU 的 attr code。
	pointsAttrCode = "officeace_points"
	// usageAggregationDay 是用量聚合维度。
	usageAggregationDay = "day"
)

// ---- 签到结果 ----

// 签到状态。
const (
	CheckinClaimed = "claimed"
	CheckinAlready = "already"
	CheckinFailed  = "failed"
)

// CheckinResult 是签到上报结果。
type CheckinResult struct {
	Status  string `json:"status"`
	Claimed bool   `json:"claimed"`
	Amount  int64  `json:"amount"`
	Remain  int64  `json:"remain"`
	Msg     string `json:"msg"`
}

// ---- 账号级入口 ----

// UserResource 返回剩余积分（查询失败返回错误，见文件头注释）。
func (c *Client) UserResource(a *Auth) (int64, error) {
	ac := c.ensureCredential(a)
	remain, _, err := c.subscriptionRemain(ac)
	return remain, err
}

// UserResourceDetail 返回剩余积分 + 额度明细。
func (c *Client) UserResourceDetail(a *Auth) (int64, []meta.ResourceItem, error) {
	ac := c.ensureCredential(a)
	return c.subscriptionRemain(ac)
}

// DailyCheckin 领取每日签到奖励（上游 bonus/claim）。
func (c *Client) DailyCheckin(a *Auth) (*CheckinResult, error) {
	ac := c.ensureCredential(a)
	gw, err := c.gatewayBase(ac)
	if err != nil {
		return &CheckinResult{Status: CheckinFailed, Msg: "签到失败: " + err.Error()}, err
	}
	if ac.AccessKeyID == "" || ac.SecretAccessKey == "" {
		e := newErr(errkind.Auth, 0, "无临时凭据，需先续期/登录")
		return &CheckinResult{Status: CheckinFailed, Msg: "签到失败: " + e.Msg}, e
	}
	u := trimSlash(gw) + "/v1/subscription/bonus/claim"
	// 上游对「无 body 的 POST」返回 500 OfficeAce.11020001，所以
	// Content-Type + "{}" 两个都必须给。
	body, status, err := c.doV11(ac, http.MethodPost, u, "{}", "application/json;charset=utf8")
	if err != nil {
		e := AsError(err, errkind.AccountFault)
		return &CheckinResult{Status: CheckinFailed, Msg: "签到失败: " + e.Msg}, err
	}
	if status != http.StatusOK {
		e := newErr(classifyUpstream(status, string(body)), status, "签到被拒 HTTP "+itoa(status)+"："+truncate(body, 200))
		return &CheckinResult{Status: CheckinFailed, Msg: e.Msg}, e
	}
	var doc struct {
		BonusSKUs []bonusSKU `json:"bonus_skus"`
	}
	_ = jsonUnmarshal(body, &doc)
	var gained int64
	for _, b := range doc.BonusSKUs {
		d := atoiSafe(b.Points) - atoiSafe(b.CurrentValue)
		if d > 0 {
			gained += d
		}
	}
	res := &CheckinResult{Remain: remainOf(doc.BonusSKUs)}
	if gained > 0 {
		res.Status = CheckinClaimed
		res.Claimed = true
		res.Amount = gained
		res.Msg = "签到成功，剩余奖励 " + itoa64(gained)
		return res, nil
	}
	// 上游对「今天已领过」不报错，返回同一份列表；用差值是否为正判定，
	// 天然幂等，不会重复发放。
	res.Status = CheckinAlready
	res.Msg = "今日已领取或暂无奖励"
	return res, nil
}

func remainOf(list []bonusSKU) int64 {
	var total, used int64
	for _, b := range list {
		total += atoiSafe(b.Points)
		used += atoiSafe(b.CurrentValue)
	}
	return maxInt64(0, total-used)
}

// ---- 订阅查询 ----

func (c *Client) subscriptionRemain(ac *Account) (int64, []meta.ResourceItem, error) {
	sub, err := c.fetchSubscription(ac)
	if err != nil {
		return 0, nil, err
	}
	now := time.Now().UnixMilli()
	var total, used int64
	items := make([]meta.ResourceItem, 0, len(sub.SKUs)+len(sub.BonusSKUs))
	for _, sku := range sub.SKUs {
		for _, q := range sku.Quotas {
			exp := ""
			if t, ok := parseISO(q.ExpiredTime); ok {
				if t <= now {
					continue // 已过期
				}
				exp = time.UnixMilli(t).In(expireLoc).Format(time.RFC3339)
			}
			if q.SKUAttrCode != pointsAttrCode {
				continue
			}
			tv := atoiSafe(q.SKUValue)
			cv := atoiSafe(q.CurrentValue)
			total += tv
			used += cv
			items = append(items, meta.ResourceItem{
				Name:     sku.SKUName + "·套餐",
				Total:    f64p(float64(tv)),
				Used:     f64p(float64(cv)),
				Remain:   f64p(float64(maxInt64(0, tv-cv))),
				Unit:     "credits",
				Usable:   true,
				Key:      pointsAttrCode,
				ExpireAt: exp,
			})
		}
	}
	// 奖励包（签到/活动）：只读展示，不参与可调度额度。
	for _, b := range sub.BonusSKUs {
		exp := ""
		if t, ok := parseISO(b.ExpiredTime); ok {
			if t <= now {
				continue
			}
			exp = time.UnixMilli(t).In(expireLoc).Format(time.RFC3339)
		}
		tv := atoiSafe(b.Points)
		cv := atoiSafe(b.CurrentValue)
		items = append(items, meta.ResourceItem{
			Name:     firstNonEmpty(b.ActivityName, "奖励"),
			Total:    f64p(float64(tv)),
			Used:     f64p(float64(cv)),
			Remain:   f64p(float64(maxInt64(0, tv-cv))),
			Unit:     "credits",
			Usable:   false,
			InfoOnly: true,
			Key:      "bonus",
			ExpireAt: exp,
		})
	}
	return maxInt64(0, total-used), items, nil
}

func (c *Client) fetchSubscription(ac *Account) (*subscription, error) {
	gw, err := c.gatewayBase(ac)
	if err != nil {
		return nil, err
	}
	u := trimSlash(gw) + "/v1/subscription"
	body, status, err := c.doV11(ac, http.MethodGet, u, "", "")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		kind := classifyUpstream(status, string(body))
		if kind == "" {
			kind = errkind.Server
		}
		return nil, newErr(kind, status, "officeace: subscription HTTP "+itoa(status)+": "+truncate(body, 300))
	}
	var sub subscription
	if err := jsonUnmarshal(body, &sub); err != nil {
		return nil, newErr(errkind.Server, status, "officeace: subscription 解析失败: "+err.Error())
	}
	return &sub, nil
}

// gatewayBase 返回裸网关基址（订阅/签到端点直接拼 /v1/subscription，不能带 /v2）。
func (c *Client) gatewayBase(ac *Account) (string, error) {
	if ac == nil {
		return "", newErr(errkind.Auth, 0, "officeace: 缺少账号")
	}
	if base := firstNonEmpty(c.Base, ac.BaseURL); base != "" {
		return bareGateway(base), nil
	}
	if base, _, err := c.clientPermissionValidate(ac); err == nil && base != "" {
		return base, nil
	}
	// 兜底：默认网关（区域固定）。
	return bareGateway(defaultGateway), nil
}

// clientPermissionValidate 用临时凭据换网关地址与模型 AppKey/Secret（V4 签名）。
func (c *Client) clientPermissionValidate(ac *Account) (string, map[string]string, error) {
	if ac == nil || ac.AccessKeyID == "" || ac.SecretAccessKey == "" {
		return "", nil, newErr(errkind.Auth, 0, "officeace: no temp credential")
	}
	u := agentartsBase + "/v1/claw/client-permission-validate"
	body, status, err := c.doV4(ac, http.MethodGet, u, "", "application/json;charset=utf8")
	if err != nil {
		return "", nil, err
	}
	if status != http.StatusOK {
		return "", nil, newErr(classifyUpstream(status, string(body)), status, "校验凭据失败 HTTP "+itoa(status)+": "+truncate(body, 300))
	}
	return parsePermissionBody(body)
}

// ---- 签名请求 ----

// doV11 发一个 V11-HMAC-SHA256 签名的请求（网关订阅控制面）。
func (c *Client) doV11(ac *Account, method, rawURL, bodyText, contentType string) ([]byte, int, error) {
	extra := map[string]string{"x-subscription-type": "v2"}
	h, err := SignV11(ac.AccessKeyID, ac.SecretAccessKey, ac.SecurityToken, ac.ProjectID,
		method, rawURL, bodyText, contentType, extra, time.Now())
	if err != nil {
		return nil, 0, newErr(errkind.BadParams, 0, "officeace: 签名失败: "+err.Error())
	}
	return c.doReq(method, rawURL, bodyText, h)
}

// doV4 发一个 SDK-HMAC-SHA256 签名的请求（云控制面）。
func (c *Client) doV4(ac *Account, method, rawURL, bodyText, contentType string) ([]byte, int, error) {
	h, err := SignV4(ac.AccessKeyID, ac.SecretAccessKey, ac.SecurityToken, ac.ProjectID,
		method, rawURL, bodyText, contentType, nil, time.Now())
	if err != nil {
		return nil, 0, newErr(errkind.BadParams, 0, "officeace: 签名失败: "+err.Error())
	}
	return c.doReq(method, rawURL, bodyText, h)
}

// doReq 发送已签名的请求（响应体上限 1MB）。
func (c *Client) doReq(method, rawURL, bodyText string, hdrs map[string]string) ([]byte, int, error) {
	var rdr io.Reader
	if bodyText != "" {
		rdr = strings.NewReader(bodyText)
	}
	req, err := http.NewRequest(method, rawURL, rdr)
	if err != nil {
		return nil, 0, newErr(errkind.BadParams, 0, "officeace: 构造请求失败: "+err.Error())
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if bodyText != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, newErr(kindOfNetErr(err), 0, "officeace: 请求失败: "+err.Error())
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return body, resp.StatusCode, nil
}

// ---- 响应结构 ----

type subscription struct {
	SKUs      []sku      `json:"skus"`
	BonusSKUs []bonusSKU `json:"bonus_skus"`
}

type sku struct {
	SKUName     string  `json:"sku_name"`
	ExpiredTime string  `json:"expired_time"`
	Quotas      []quota `json:"quotas"`
}

type quota struct {
	SKUAttrCode  string `json:"sku_attr_code"`
	SKUValue     string `json:"sku_value"`
	CurrentValue string `json:"current_value"`
	ExpiredTime  string `json:"expired_time"`
}

type bonusSKU struct {
	ActivityName string `json:"activity_name"`
	Points       string `json:"points"`
	CurrentValue string `json:"current_value"`
	ExpiredTime  string `json:"expired_time"`
}

func f64p(v float64) *float64 { return &v }
