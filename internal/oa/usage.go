package oa

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// 云侧按天消耗（积分 + token）。
//
// 背景：/v1/subscription 返回的是**套餐库存快照**（总量/已用），不跟随实时消耗，
// 所以看不到「今天烧了多少」。真正的消耗明细在
// GET {gateway}/v1/subscription/usage?sku_attr_code=officeace_points&aggregation=day
// ——同一套订阅控制面（**不带 /v2**）、同样 V11 签名，且需要 x-subscription-type: v2
// （由 doV11 注入）。
//
// 响应形如：
//
//	{"items":[{"sku_attr_code":"officeace_points","consumed_amount":"1220.57",
//	           "total_token":"52013762","created_at":"2026-10-20T16:00:00.000Z"}]}
//
// **注意 created_at 是北京零点对应的 UTC 表示**（2026-10-20T16:00:00.000Z = 北京 10-21），
// 必须先转 +08 再取日期，否则整个桶会错一天。

// UsageBucket 是北京自然日的消耗。
type UsageBucket struct {
	Day    string  `json:"day"`
	Points float64 `json:"points"`
	Tokens int64   `json:"tokens"`
}

// SubscriptionUsageDaily 返回按天消耗（升序，同一自然日已合并）。
func (c *Client) SubscriptionUsageDaily(a *Auth) ([]UsageBucket, error) {
	return c.subscriptionUsageDaily(c.ensureCredential(a))
}

// SubscriptionUsageToday 返回今天的消耗（无数据时返回 Day 已填的零值桶）。
func (c *Client) SubscriptionUsageToday(a *Auth) (UsageBucket, error) {
	buckets, err := c.SubscriptionUsageDaily(a)
	if err != nil {
		return UsageBucket{}, err
	}
	return pickUsageDay(buckets, time.Now().In(expireLoc).Format("2006-01-02")), nil
}

func (c *Client) subscriptionUsageDaily(ac *Account) ([]UsageBucket, error) {
	if ac == nil {
		return nil, newErr(errkind.Auth, 0, "officeace: 缺少账号")
	}
	gw, err := c.gatewayBase(ac)
	if err != nil {
		return nil, err
	}
	u := trimSlash(gw) + "/v1/subscription/usage?sku_attr_code=" + pointsAttrCode +
		"&aggregation=" + usageAggregationDay
	body, status, err := c.doV11(ac, "GET", u, "", "")
	if err != nil {
		return nil, err
	}
	if status != 200 {
		kind := classifyUpstream(status, string(body))
		if kind == "" {
			kind = errkind.Server
		}
		// 上游 >=400 必须返回带分类的错误（不变量 19），否则上层无法判断是否可轮换。
		return nil, newErr(kind, status, "officeace: usage HTTP "+itoa(status)+": "+truncate(body, 300))
	}
	var doc usageResponse
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, newErr(errkind.Server, status, "officeace: usage 解析失败: "+err.Error())
	}
	out := make([]UsageBucket, 0, len(doc.Items))
	for _, it := range doc.Items {
		if code := strings.TrimSpace(string(it.SKUAttrCode)); code != "" && code != pointsAttrCode {
			continue
		}
		b := UsageBucket{
			Day:    usageDayOf(string(it.CreatedAt)),
			Points: atofSafe(string(it.ConsumedAmount)),
			Tokens: atoiSafe(string(it.TotalToken)),
		}
		if b.Day == "" {
			// 无法归属到某一天，丢弃（不要塞进今天）。
			continue
		}
		out = append(out, b)
	}
	return mergeUsageBuckets(out), nil
}

// mergeUsageBuckets 按天合并并升序排序。
func mergeUsageBuckets(in []UsageBucket) []UsageBucket {
	idx := map[string]*UsageBucket{}
	for _, b := range in {
		if cur, ok := idx[b.Day]; ok {
			cur.Points += b.Points
			cur.Tokens += b.Tokens
			continue
		}
		cp := b
		idx[b.Day] = &cp
	}
	out := make([]UsageBucket, 0, len(idx))
	for _, b := range idx {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Day < out[j].Day })
	return out
}

// pickUsageDay 取某天的桶（没有则返回 Day 已填的零值）。
func pickUsageDay(buckets []UsageBucket, day string) UsageBucket {
	for _, b := range buckets {
		if b.Day == day {
			return b
		}
	}
	return UsageBucket{Day: day}
}

// usageDayOf 把上游 created_at 转成北京自然日（YYYY-MM-DD）。
func usageDayOf(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if ms, ok := parseISO(s); ok {
		return time.UnixMilli(ms).In(expireLoc).Format("2006-01-02")
	}
	if v := parseInt64(s); v > 0 {
		switch {
		case v >= 1e12:
			return time.UnixMilli(v).In(expireLoc).Format("2006-01-02")
		case v >= 1e9:
			return time.Unix(v, 0).In(expireLoc).Format("2006-01-02")
		}
	}
	return ""
}

type usageResponse struct {
	Items []usageItem `json:"items"`
}

type usageItem struct {
	SKUAttrCode    numStr `json:"sku_attr_code"`
	ConsumedAmount numStr `json:"consumed_amount"`
	TotalToken     numStr `json:"total_token"`
	CreatedAt      numStr `json:"created_at"`
}

// numStr 容忍字符串与数字两种编码（同族端点有时给数字）。
type numStr string

func (n *numStr) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	s = strings.Trim(s, `"`)
	if s == "" || s == "null" {
		*n = ""
		return nil
	}
	*n = numStr(s)
	return nil
}
