package oa

import "github.com/wild-work3/ww3-protocol/meta"

// knownModels 是本渠道实测/目录里出现过的模型 ID。
//
// 来源：officeace2api 实测「11 个可用」+ 其目录里其余条目。上游 /v2/models
// **只返回 id**，不声明任何能力（tools/vision/reasoning）与上下文长度，
// 所以这里只暴露 ID/Name，其余字段一律留空——**不臆造**（R49）。
var knownModels = []string{
	"glm-5.3",
	"glm-5.2",
	"glm-5.1",
	"deepseek-v4.1-flash",
	"deepseek-v4.1-flash-0930",
	"deepseek-v4-flash",
	"deepseek-v4-flash-0731",
	"deepseek-v4-pro",
	"deepseek-v4-flash-A3",
	"deepseek-v3.2",
	"deepseek-r1-250528",
	"Kimi-K2.6",
	"kimi-k2.6",
	"qwen3-32b",
	"qwen3-30b-a3b",
	"glm-5.3-test",
	"glm-5.3-zx",
	"glm-5-test",
	"glm-5.2-a3",
	"glm-5.2-zx",
	"glm-5.2-test",
	"glm-5.2-exercise",
	"glm-5.2-harmony",
	"glm-5.1-test",
	"glm-5.1-exercise",
	"glm.5.2-arkts-spark",
	"deepseek-v3-test",
}

// StaticModels 返回静态模型目录（裸 ID，前缀由 channel 层统一加）。
func StaticModels() []meta.ModelInfo {
	out := make([]meta.ModelInfo, 0, len(knownModels))
	for _, id := range knownModels {
		out = append(out, meta.ModelInfo{ID: id, Name: id})
	}
	return out
}

// KnownModel 判断是否已知模型（先剥渠道前缀）。
func KnownModel(id string) bool {
	id = TrimModel(id)
	for _, m := range knownModels {
		if m == id {
			return true
		}
	}
	return false
}
