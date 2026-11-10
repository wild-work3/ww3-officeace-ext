package oa

import (
	"encoding/json"
	"strconv"
)

// 小工具（避免在业务文件里散落 strconv/encoding/json 的样板）。

func itoa(v int) string     { return strconv.Itoa(v) }
func itoa64(v int64) string { return strconv.FormatInt(v, 10) }

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
