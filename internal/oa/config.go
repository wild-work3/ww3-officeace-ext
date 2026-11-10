package oa

import (
	"encoding/json"
	"strings"
	"time"
)

// Config 是渠道配置（core 侧 channel_config）。
// DefaultTimeoutSeconds 是 config.schema 里 timeout 的默认值（秒）。
const DefaultTimeoutSeconds = 300

type Config struct {
	Region  string `json:"region,omitempty"`
	Proxy   string `json:"proxy,omitempty"`
	Timeout int    `json:"timeout,omitempty"`
	// BaseURL 覆盖网关基址（联调/自建反代用），裸 host，不带 /v2。
	BaseURL string `json:"base_url,omitempty"`
	Auth    string `json:"auth,omitempty"`
}

// ParseConfig 宽容解析渠道配置（空/坏 JSON 都返回零值）。
func ParseConfig(raw json.RawMessage) Config {
	var c Config
	if len(raw) == 0 {
		return c
	}
	_ = json.Unmarshal(raw, &c)
	c.Region = strings.TrimSpace(c.Region)
	c.BaseURL = trimSlash(c.BaseURL)
	return c
}

// TimeoutDur 返回上游请求超时（默认 300s）。
func (c Config) TimeoutDur() time.Duration {
	if c.Timeout <= 0 {
		return 300 * time.Second
	}
	return time.Duration(c.Timeout) * time.Second
}

// RegionOf 返回区域（默认 cn-southwest-2）。
func (c Config) RegionOf() string {
	if strings.TrimSpace(c.Region) == "" {
		return DefaultRegion
	}
	return c.Region
}
