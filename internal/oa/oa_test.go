package oa

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// ---------- W3-24 模型前缀校验（本批踩坑重点） ----------

func TestUpstreamModel(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"officeace/glm-5.3", "glm-5.3", false},     // 带前缀
		{"glm-5.3", "glm-5.3", false},               // 裸名：core ①级路由剥前缀后下发
		{"deepseek-ai/x", "deepseek-ai/x", false},   // 上游自身命名空间透传
		{"officeace/qwen3-32b", "qwen3-32b", false}, // 只剥第一段
		{"", "", true},                            // 空
		{"raccoon/claude-4", "", true},            // 外渠道命名空间 → 拒绝
		{"kilo/kimi", "", true},                   // 外渠道（样板渠道也在表内）
		{"codearts/x", "", true},                  // 华为系兄弟渠道
		{"officeace/glm-5.3  ", "glm-5.3", false}, // 容忍空白
	}
	for _, c := range cases {
		got, err := UpstreamModel(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("UpstreamModel(%q) 期望报错，得到 %q", c.in, got)
			} else if c.in != "" && KindOf(err, errkind.Client) != errkind.ModelBlocked {
				t.Errorf("UpstreamModel(%q) 错误分类 = %v，期望 ModelBlocked", c.in, KindOf(err, errkind.Client))
			}
			continue
		}
		if err != nil {
			t.Errorf("UpstreamModel(%q) 意外错误: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("UpstreamModel(%q) = %q，期望 %q", c.in, got, c.want)
		}
	}
}

func TestHasPrefixAndTrim(t *testing.T) {
	if !HasPrefix("glm-5.3") || !HasPrefix("officeace/glm-5.3") || HasPrefix("kilo/x") {
		t.Fatal("HasPrefix 判定不对")
	}
	if TrimModel("officeace/deepseek-ai/x") != "deepseek-ai/x" {
		t.Fatal("TrimModel 只应剥第一段")
	}
}

// ---------- RewriteBody（顺序敏感，见事故注释） ----------

func oaBody(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(RewriteBody([]byte(s)), &m); err != nil {
		t.Fatalf("RewriteBody 输出不可解析: %v", err)
	}
	return m
}

func TestRewriteBodyGlm53StripsThinking(t *testing.T) {
	m := oaBody(t, `{"model":"glm-5.3","thinking":{"type":"enabled"},"enable_thinking":true,
		"reasoning_effort":"high","stream_options":{"include_usage":true}}`)
	if _, ok := m["thinking"]; ok {
		t.Error("glm-5.3 应剥 thinking")
	}
	if _, ok := m["enable_thinking"]; ok {
		t.Error("glm-5.3 应剥 enable_thinking")
	}
	if _, ok := m["reasoning_effort"]; ok {
		t.Error("glm-5.3 应剥 reasoning_effort")
	}
	so, _ := m["stream_options"].(map[string]any)
	if so == nil || so["include_usage"] != true {
		t.Error("stream_options.include_usage 必须保留（剥参数不含 stream_options）")
	}
}

func TestRewriteBodyReasoningModelBudget(t *testing.T) {
	m := oaBody(t, `{"model":"glm-5.3","max_tokens":100000}`)
	if mt := int(m["max_tokens"].(float64)); mt != 101024 {
		t.Errorf("推理模型 max_tokens 应 +1024，得 %v", m["max_tokens"])
	}
	m = oaBody(t, `{"model":"glm-5.3","max_tokens":999999999}`)
	if mt := int(m["max_tokens"].(float64)); mt != maxTokensCeil {
		t.Errorf("应封顶 %d，得 %v", maxTokensCeil, m["max_tokens"])
	}
	m = oaBody(t, `{"model":"qwen3-32b","max_tokens":500}`)
	if mt := int(m["max_tokens"].(float64)); mt != 500 {
		t.Errorf("qwen3 非推理模型，max_tokens 应原样，得 %v", m["max_tokens"])
	}
	// tinyMaxTokens 以下用户明确只要一两个 token，原样透传
	m = oaBody(t, `{"model":"glm-5.3","max_tokens":8}`)
	if mt := int(m["max_tokens"].(float64)); mt != 8 {
		t.Errorf("tiny max_tokens 应透传，得 %v", m["max_tokens"])
	}
}

func TestRewriteBodyClamps(t *testing.T) {
	m := oaBody(t, `{"model":"glm-5.3","temperature":5,"top_p":-1,
		"messages":[{"role":"developer","content":"hi"},{"role":"user","content":"yo"}]}`)
	if m["temperature"].(float64) != 2 {
		t.Errorf("temperature 应夹取到 [0,2]，得 %v", m["temperature"])
	}
	if m["top_p"].(float64) != 0 {
		t.Errorf("top_p 应夹取到 [0,1]，得 %v", m["top_p"])
	}
	if m["stream"] != true {
		t.Error("本渠道只走流式，stream 必须为 true")
	}
	// developer→system 已上提到网关统一规则（AGENTS W3-35 的 role.developer），
	// 插件不再自己实现，故此处不断言 role。
}

// ---------- bareGateway / URL 组装（APIG.0101 陷阱） ----------

func TestBareGateway(t *testing.T) {
	g := "modelgw-0004.officeace.cn-southwest-2.huaweicloud-agentarts.com"
	if got := bareGateway(g + "/v2"); got != g {
		t.Errorf("bareGateway 应剥末段 /v2，得 %q", got)
	}
	if got := bareGateway(g + "/V2"); got != g {
		t.Errorf("剥 /v2 应大小写不敏感，得 %q", got)
	}
	if got := bareGateway("https://" + g); got != "https://"+g {
		t.Errorf("非 /v2 结尾应原样，得 %q", got)
	}
	if got := bareGateway("/v2"); got != "/v2" {
		t.Errorf("剥空则原样，得 %q", got)
	}
}

func TestAccountURLs(t *testing.T) {
	a := &Auth{ApiHost: "https://gw.example.com/v2"}
	ac := accountFromAuth(a)
	if ac.ChatURL() != "https://gw.example.com/v2/chat/completions" {
		t.Errorf("ChatURL = %q", ac.ChatURL())
	}
	if ac.ModelsURL() != "https://gw.example.com/v2/models" {
		t.Errorf("ModelsURL = %q（必须带 /v2，否则 APIG.0101）", ac.ModelsURL())
	}
}

// ---------- classifyUpstream（401/403 不能 SessionDead，网关 Basic 不过期） ----------

func TestClassifyUpstream(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   errkind.Kind
	}{
		{http.StatusUnauthorized, `{"error_code":"APIG.1002"}`, errkind.AccountFault},
		{http.StatusForbidden, "forbidden", errkind.AccountFault},
		{http.StatusTooManyRequests, `{"error_code":"ModelArts.81111"}`, errkind.SoftRate},
		{429, `{"error_code":"ModelArts.81101"}`, errkind.SoftRate},
		{400, `{"error_code":"ModelArts.81001"}`, errkind.BadParams},
		{400, `{"error_code":"ModelArts.81004"}`, errkind.ModelBlocked},
		{400, `{"error_code":"ModelArts.81009"}`, errkind.ModelBlocked},
		{500, "oops", errkind.Server},
		{404, "nope", errkind.NotFound},
		{418, `{"error_code":"ModelArts.81113"}`, errkind.Passthrough},
		{418, `{"error_code":"APIG.0101"}`, errkind.Client},
	}
	for _, c := range cases {
		if got := classifyUpstream(c.status, c.body); got != c.want {
			t.Errorf("classifyUpstream(%d, %s) = %v，期望 %v", c.status, c.body, got, c.want)
		}
	}
	if e := StatusErr(502, []byte(`{"message":"bad gateway"}`)); e.Kind != errkind.Server || e.Msg != "bad gateway" {
		t.Errorf("StatusErr 解析 message 失败: %+v", e)
	}
}

// ---------- ParseStream：usage / cached / tool_calls / 流内错误 ----------

type emitSink struct {
	events []string
	last   map[string]any
}

func (s *emitSink) emit(event string, payload any) error {
	s.events = append(s.events, event)
	if m, ok := payload.(map[string]any); ok && event != "error" {
		s.last = m
	} else if m, ok := payload.([]byte); ok {
		var w map[string]any
		_ = json.Unmarshal(m, &w)
		s.last = w
	}
	return nil
}

func TestParseStreamHappyPath(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(`data: {"choices":[{"delta":{"role":"assistant","content":"你"}}]}` + "\n\n")
	buf.WriteString(`data: {"choices":[{"delta":{"content":"好"}}]}` + "\n\n")
	buf.WriteString(`data: {"choices":[{"delta":{"reasoning_content":"想"}}]}` + "\n\n")
	buf.WriteString(`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"t1","type":"function","function":{"name":"ls","arguments":"{}"}}]}}]}` + "\n\n")
	buf.WriteString(`data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}` + "\n\n")
	buf.WriteString(`data: {"usage":{"prompt_tokens":10,"completion_tokens":3,"total_tokens":13,"prompt_tokens_details":{"cached_tokens":6}}}` + "\n\n")
	buf.WriteString("data: [DONE]\n\n")
	s := &emitSink{}
	u, finish, err := ParseStream(&buf, s.emit, "")
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if finish != "tool_calls" {
		t.Errorf("finish = %q", finish)
	}
	if u.PromptTokens != 10 || u.CompletionTokens != 3 || u.TotalTokens != 13 {
		t.Errorf("usage = %+v", u)
	}
	if u.Cache.Cached != 6 || !u.Cache.CachedReported {
		t.Errorf("cache = %+v", u.Cache)
	}
	joined := strings.Join(s.events, ",")
	// finish_reason/usage/completed 是 worker 层的职责，ParseStream 只发 delta
	for _, want := range []string{"text.delta", "reasoning.delta", "tool_call.delta"} {
		if !strings.Contains(joined, want) {
			t.Errorf("缺少事件 %s，实际 %s", want, joined)
		}
	}
}

func TestParseStreamInlineErrorFrame(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(`data: {"choices":[{"delta":{"content":"ok"}}]}` + "\n\n")
	buf.WriteString(`data: {"error":{"code":"ModelArts.81101","message":"rate limited"}}` + "\n\n")
	s := &emitSink{}
	u, finish, err := ParseStream(&buf, s.emit, "")
	if err == nil {
		t.Fatalf("流内错误帧应向上返回错误（got finish=%q usage=%+v）", finish, u)
	}
	if KindOf(err, errkind.Client) != errkind.SoftRate {
		t.Errorf("分类 = %v，期望 SoftRate", KindOf(err, errkind.Client))
	}
}

// ---------- parseTokenBody：上游实测返回驼峰 authorizationCode ----------

func TestNormalizeSec(t *testing.T) {
	now := time.Now().Unix()
	if got := normalizeSec(now * 1000); got != now {
		t.Errorf("毫秒应转秒: %d → %d", now*1000, got)
	}
	if got := normalizeSec(now); got != now {
		t.Errorf("秒应原样: %d → %d", now, got)
	}
}

// ---------- 凭据文件：嵌套形写入 + 扁平形兼容读取 ----------

func TestAuthStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(dir)
	a := &Auth{
		AccessToken: "Basic-Zm9vOmJhcg==", RefreshToken: "rt-1", ExpiresAt: time.Now().Add(3600e9).Unix(),
		UID: "acct1:user9", Nickname: "张三", Region: "cn-southwest-2", ApiHost: "https://gw.example.com",
		Extra: map[string]string{"account_id": "acct1", "user_id": "user9"},
	}
	name, err := st.Save(a)
	if err != nil {
		t.Fatal(err)
	}
	if name != "officeace-acct1_user9" {
		t.Errorf("AuthName 应为 officeace-acct1_user9（: 映射为 _，Windows 文件名限制），得 %q", name)
	}
	got, err := st.FindByUID("acct1:user9")
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessToken != a.AccessToken || got.Nickname != "张三" || got.Extra["user_id"] != "user9" {
		t.Errorf("往返失真: %+v", got)
	}
	if got.Name() != a.Name() {
		t.Errorf("Name 不一致: %q vs %q", got.Name(), a.Name())
	}
	list, _ := st.List()
	if len(list) != 1 {
		t.Errorf("List = %d 项", len(list))
	}
	if err := st.Delete(a.Name()); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.List(); len(list) != 0 {
		t.Error("Delete 后应列表为空")
	}
}

func TestParseAuthFileFlatCompat(t *testing.T) {
	// 桌面端/旧版扁平形（probe accessToken 顶层判断）也必须能读回来
	flat := []byte(`{"accessToken":"tok","refreshToken":"rt","uid":"a:b","nickname":"n",
		"expires_at": 4102444800, "extra":{"account_id":"a"}}`)
	a, err := parseAuthFile(flat, "x.json")
	if err != nil {
		t.Fatal(err)
	}
	if a.AccessToken != "tok" || a.UID != "a:b" || a.Extra["account_id"] != "a" {
		t.Errorf("扁平形解析失真: %+v", a)
	}
}

// ---------- SubmitCallbackURL：解析 code / authorization_code / authorizationCode ----------

func TestSubmitCallbackURL(t *testing.T) {
	for _, c := range []struct{ url, want string }{
		{"https://cb/?code=abc", "abc"},
		{"https://cb/?authorization_code=xyz", "xyz"},
		{"https://cb/?authorizationCode=hhh", "hhh"}, // 上游实测驼峰
	} {
		got, err := SubmitCallbackURL(c.url)
		if err != nil || got != c.want {
			t.Errorf("SubmitCallbackURL(%q) = %q, %v", c.url, got, err)
		}
	}
	if _, err := SubmitCallbackURL("https://cb/?error=access_denied&error_description=no"); err == nil {
		t.Error("回调带 error 参数应报错")
	}
	if _, err := SubmitCallbackURL("https://cb/?nope=1"); err == nil {
		t.Error("回调无 code 应报错")
	}
}

// ---------- flow 落盘与状态推进（跨进程 W3-20 契约） ----------

func TestFlowStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	fs := NewFlowStore(dir)
	f := &LoginFlow{ID: "fl-1", State: "st-1", Verifier: "v", Status: "starting",
		CreatedAt: time.Now().Unix(), Base: "http://127.0.0.1:1"}
	if err := fs.Save(f); err != nil {
		t.Fatal(err)
	}
	got, err := fs.Load("fl-1")
	if err != nil || got.State != "st-1" {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	if _, err := fs.Load("../escape"); err == nil {
		t.Error("路径穿越必须被拒")
	}
	got.Status = "cancelled"
	if err := fs.Save(got); err != nil {
		t.Fatal(err)
	}
	fs2 := NewFlowStore(dir) // 新进程续接同一 flow（W3-20）
	if g2, err := fs2.Load("fl-1"); err != nil || g2.Status != "cancelled" {
		t.Errorf("跨进程续接失败: %+v, %v", g2, err)
	}
}

// ---------- config ----------

func TestParseConfig(t *testing.T) {
	c := ParseConfig([]byte(`{"timeout":7,"base_url":"http://127.0.0.1:9","proxy":"socks5://x"}`))
	if c.Timeout != 7 || c.BaseURL != "http://127.0.0.1:9" || c.Proxy != "socks5://x" {
		t.Errorf("ParseConfig = %+v", c)
	}
	if c.TimeoutDur() != 7*time.Second {
		t.Errorf("TimeoutDur = %v", c.TimeoutDur())
	}
	d := ParseConfig([]byte(`{}`))
	if d.TimeoutDur() != 300*time.Second {
		t.Errorf("默认 TimeoutDur = %v，期望 300s", d.TimeoutDur())
	}
}

// ---------- 模型表 ----------

func TestStaticModelsKnown(t *testing.T) {
	if len(StaticModels()) == 0 {
		t.Fatal("静态模型表为空")
	}
	if KnownModel("glm-5.3") != true {
		t.Error("glm-5.3 应在已知表")
	}
}

// ---------- 工具函数 ----------

func TestUtilFns(t *testing.T) {
	if atoiSafe("42") != 42 || atoiSafe("x") != 0 {
		t.Error("atoiSafe")
	}
	if atofSafe("1.5") != 1.5 || atofSafe("") != 0 {
		t.Error("atofSafe")
	}
	if maxInt64(1, 2) != 2 || maxInt64(3, 2) != 3 {
		t.Error("maxInt64")
	}
	if v, ok := parseISO("2025-01-01T00:00:00.000Z"); !ok || v == 0 {
		t.Error("parseISO ISO 格式应能解析")
	}
}
